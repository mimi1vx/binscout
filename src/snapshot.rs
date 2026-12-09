//! Owned analysis snapshot: binary plus its cached analysis and annotations.
//!
//! [`Snapshot`] holds every open's shared state (identity, mapping, analysis,
//! annotations, seeds) and serves all reads and writes. [`crate::Project`] is
//! the thin public wrapper over one snapshot plus the open constructors.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::analysis::{
    Analysis, AnalysisSummary, BlockSummary, DiagnosticKind, DiagnosticRow, StringsFilter, Xref,
    XrefKind, analyze_with_seeds, diagnostic_detail, import_index, import_slots,
};
use crate::db::{Annotation, BinaryMeta, ProjectInfo};
use crate::disasm::{Disassembler, Insn, PartialDisasm, resolve_const_pair};
use crate::error::{Error, Result};
use crate::flirt::FlirtHint;
use crate::loader::strings::{Encoding, StringHit};
use crate::loader::{LoadedBinary, RawOptions, load_raw_vec};
use crate::protocol::{MAX_ROWS, Page, page_envelope};
use crate::query::{
    BytesAs, BytesEndian, BytesView, CallNode, FuncMeta, MAX_COVERAGE_MNEMONICS, MAX_STRING_XREFS,
    SliceNode, StringRow, StringXref, XrefRow, bytes_at_in, bytes_view_as_type_of, bytes_view_of,
    file_off_of_in, section_of_in,
};
use crate::search::{ByteMatch, BytePattern};
use crate::{
    DebugOptions, EnrichCtx, FunctionFilter, OpenDebug, OpenInputs, WIRE_PROTOCOL,
    active_user_seeds, addr_pair, cache_sha256, db, load_or_raw, mapping_for, read_input_bytes,
    read_open_inputs, reload_binary, version,
};

/// Opened analysis project: binary plus its cached analysis and annotations.
///
/// The binary file is only ever read; all persistence (analysis snapshot,
/// renames, comments, function seeds) goes to the `redb` sidecar at
/// [`Snapshot::db_path`], written solely by [`Snapshot::save`] and the
/// annotation/seed setters.
#[derive(Debug)]
pub struct Snapshot {
    path: PathBuf,
    db_path: PathBuf,
    content_hash: u64,
    content_sha256: OnceLock<String>,
    size: u64,
    binary: LoadedBinary,
    analysis: Analysis,
    /// Seed identity the in-memory analysis was taken over (see
    /// [`db::seeds_hash`]): the fallback writers re-analyze when merged
    /// seeds diverge from this instead of saving stale layouts.
    analysis_seeds_hash: u64,
    annotations: BTreeMap<u64, Annotation>,
    func_seeds: BTreeMap<u64, crate::db::FuncSeed>,
    mapping: db::StoredMapping,
    /// Debug inputs the in-memory analysis was taken over (see
    /// [`crate::db::DebugId`]): persisted with the snapshot so a later open
    /// with different inputs re-analyzes instead of replaying stale layouts.
    debug_id: db::DebugId,
    stale_annotations_dropped: usize,
    stale_warning: Option<String>,
    /// Whether the sidecar already holds this exact snapshot: set when the
    /// open replayed a cache hit, or after a full rewrite (see
    /// [`Snapshot::snapshot_fresh`]). Atomic so [`Snapshot::save`] can mark
    /// the snapshot fresh through `&self` while `Snapshot` stays `Send + Sync`.
    snapshot_fresh: AtomicBool,
}

impl Snapshot {
    /// [`Snapshot::open`] with an optional explicit DB path (`None` = sidecar).
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_any(binary: &Path, db: Option<&Path>) -> Result<Self> {
        match db {
            Some(d) => Self::open_with_db(binary, d),
            None => Self::open(binary),
        }
    }

    /// Open a supported container binary (ELF/PE/Mach-O/COFF/LE) with the default
    /// sidecar DB.
    ///
    /// LE images analyze as x86_32; force raw mapping of any bytes
    /// through [`Snapshot::open_raw`]. Unrecognized bytes fall back to raw
    /// x86-64 at base 0 so fixture blobs and shellcode open without options;
    /// explicit bases/arches go through [`Snapshot::open_raw`]. Reads the
    /// sidecar when present: a matching content hash plus SHA-256 and size,
    /// loader mapping, explicit debug inputs, and analysis revision loads
    /// the cached snapshot, a mismatch re-analyzes
    /// while keeping stored annotations only when
    /// [`db::stale_carry_plausible`] holds
    /// (same path or same arch/format/entry). An unrelated sidecar's rows
    /// are dropped and reported via [`Snapshot::stale_warning`]. A populated
    /// sidecar
    /// under an incompatible mapping errors with a separate-DB message
    /// instead of reusing layouts. A stale sidecar's derived rows are never
    /// decoded (only its metadata and annotations are read), so a large
    /// obsolete snapshot costs no decoding proportional to its discarded
    /// rows. Never writes; call [`Snapshot::save`].
    ///
    /// Input policy: at most 512 MiB are read (single open, chunked with
    /// checked growth); containers with large unmapped overlays still open
    /// while mapped/name/demangled/snapshot budgets may reject with
    /// [`Error::Limit`]. Budget rejections are intentional behavior changes,
    /// never raw fallback: only [`Error::Invalid`] falls back.
    ///
    /// # Errors
    /// [`Error::NotFound`] if the path does not exist, [`Error::Unsupported`]
    /// if it is not a file or the arch has no disassembler,
    /// [`Error::Invalid`] on undecodable input,
    /// [`Error::Limit`] on input/name/metadata/snapshot budget overrun,
    /// [`Error::Storage`] on DB failure, [`Error::Io`] on I/O failure.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_db(path, &db::default_db_path(path))
    }

    /// [`Snapshot::open`] with an explicit DB path (keeps fixture dirs clean).
    ///
    /// Opens without explicit debug files; use [`crate::open_mapped`] for `--pdb`
    /// / `--debug-file` inputs.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_with_db(binary: &Path, db_path: &Path) -> Result<Self> {
        Self::open_inner(binary, db_path, None, None, &DebugOptions::default())
    }

    /// [`Snapshot::open_with_db`] with explicit debug inputs.
    ///
    /// [`crate::open_mapped`] is the caller-facing entry; this is its
    /// auto-detection arm, split out so tests and embedders can pass
    /// [`DebugOptions`] without CLI flags.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`], plus [`Error::Io`]/[`Error::NotFound`]
    /// when a debug file cannot be read.
    pub fn open_with_db_and_debug(
        binary: &Path,
        db_path: &Path,
        debug: &DebugOptions,
    ) -> Result<Self> {
        let inputs = read_open_inputs(binary, db_path, None, None, debug)?;
        Self::open_inner_from_inputs(binary, db_path, None, None, inputs)
    }

    /// Open a raw blob with explicit mapping options plus explicit DB path.
    ///
    /// The mapping is part of the cache identity: same bytes opened with
    /// different arch/base/entry (or auto vs explicit) never share cached
    /// layouts, and populated annotation sidecars under another mapping
    /// require a separate DB path. Opens without explicit debug files; use
    /// [`crate::open_mapped`] for `--pdb` / `--debug-file` inputs.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_raw(binary: &Path, db_path: &Path, opts: RawOptions) -> Result<Self> {
        Self::open_inner(binary, db_path, Some(opts), None, &DebugOptions::default())
    }

    /// Open the selected slice of a fat (universal) Mach-O binary plus
    /// explicit DB path.
    ///
    /// `fat_arch` is the caller-supplied slice selector, passed through
    /// unchanged to [`crate::loader::load_with_slice`] (canonical names
    /// `x86_64`/`x86_32`/`aarch64`/`arm32` case-insensitively, plus the
    /// `lipo` aliases); supplying it for thin input errors. The selection is
    /// part of the cache identity: each slice keeps its own snapshot, and
    /// populated annotation sidecars under another mapping require a
    /// separate DB path. Opens without explicit debug files; use
    /// [`crate::open_mapped`] for `--pdb` / `--debug-file` inputs.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`], plus [`Error::Invalid`] when fat input
    /// has no usable selection (missing, unknown, or ambiguous).
    pub fn open_fat(binary: &Path, db_path: &Path, fat_arch: &str) -> Result<Self> {
        Self::open_inner(
            binary,
            db_path,
            None,
            Some(fat_arch),
            &DebugOptions::default(),
        )
    }

    pub(crate) fn open_inner(
        binary: &Path,
        db_path: &Path,
        raw: Option<RawOptions>,
        fat_arch: Option<&str>,
        debug: &DebugOptions,
    ) -> Result<Self> {
        let inputs = read_open_inputs(binary, db_path, raw, fat_arch, debug)?;
        Self::open_inner_from_inputs(binary, db_path, raw, fat_arch, inputs)
    }

    /// [`open_inner`] over already-read inputs, so debug-aware callers
    /// share the snapshot replay path exactly.
    fn open_inner_from_inputs(
        binary: &Path,
        db_path: &Path,
        raw: Option<RawOptions>,
        fat_arch: Option<&str>,
        inputs: OpenInputs,
    ) -> Result<Self> {
        let bytes = inputs.bytes;
        let hash = inputs.hash;
        let sha256 = inputs.sha256;
        let size = inputs.size;
        let mapping = inputs.mapping;
        let cached = inputs.cached;
        let debug = inputs.debug;

        match cached {
            Some(db::Snapshot::Hit(hit)) => {
                let loaded = reload_binary(bytes, raw, fat_arch, &debug.inputs)?;
                let db::Loaded {
                    arch,
                    functions,
                    call_edges,
                    xrefs,
                    strings,
                    diagnostics,
                    annotations,
                    seeds,
                    meta,
                } = *hit;
                let analysis = crate::analysis::rebuild(
                    arch,
                    &loaded,
                    &functions,
                    &call_edges,
                    xrefs,
                    strings,
                    crate::analysis::Diagnostics {
                        records: diagnostics,
                        truncated: meta.diagnostics_truncated,
                        omitted: meta.diagnostics_omitted,
                        inferred_truncated: meta.inferred_truncated,
                        inferred_omitted: meta.inferred_omitted,
                    },
                )?;
                Ok(Self {
                    path: binary.to_path_buf(),
                    db_path: db_path.to_path_buf(),
                    content_hash: hash,
                    content_sha256: cache_sha256(sha256),
                    size,
                    binary: loaded,
                    analysis,
                    analysis_seeds_hash: meta.seeds_hash,
                    annotations,
                    func_seeds: seeds,
                    mapping,
                    debug_id: debug.id,
                    stale_annotations_dropped: 0,
                    stale_warning: None,
                    snapshot_fresh: AtomicBool::new(true),
                })
            }
            Some(db::Snapshot::Stale {
                meta: stale_meta,
                annotations,
                seeds,
            }) => Self::reanalyze(
                binary,
                db_path,
                bytes,
                raw,
                fat_arch,
                debug,
                hash,
                sha256,
                size,
                Some(stale_meta),
                annotations,
                seeds,
            ),
            Some(db::Snapshot::Miss) | None => Self::reanalyze(
                binary,
                db_path,
                bytes,
                raw,
                fat_arch,
                debug,
                hash,
                sha256,
                size,
                None,
                BTreeMap::new(),
                BTreeMap::new(),
            ),
        }
    }

    /// Re-analyze `bytes` from scratch, carrying user rows forward when plausible.
    ///
    /// Stale sidecars keep user renames, comments, and seeds by address only
    /// when [`db::stale_carry_plausible`] holds (same path or same
    /// arch/format/entry); otherwise the rows belong to an unrelated binary
    /// and are dropped with a stale warning. The derived analysis always
    /// comes from the current bytes, never from storage. A mapping mismatch
    /// over populated user rows never reaches this path:
    /// [`db::load_cached`] errors first.
    #[allow(
        clippy::too_many_arguments,
        reason = "open plumbing: paths plus raw/fat mapping, content, and user rows"
    )]
    pub(crate) fn reanalyze(
        binary: &Path,
        db_path: &Path,
        bytes: Vec<u8>,
        raw: Option<RawOptions>,
        fat_arch: Option<&str>,
        debug: OpenDebug,
        hash: u64,
        sha256: String,
        size: u64,
        stale_meta: Option<db::BinaryMeta>,
        annotations: BTreeMap<u64, Annotation>,
        seeds: BTreeMap<u64, crate::db::FuncSeed>,
    ) -> Result<Self> {
        let mapping = mapping_for(raw, fat_arch)?;
        let loaded = if let Some(opts) = raw {
            if let Some(pdb) = &debug.inputs.pdb {
                return Err(Error::Invalid(format!(
                    "{}: PDB input needs a container binary, not explicit --raw (no image base)",
                    pdb.label
                )));
            }
            // Move the read buffer into the raw segment: no second copy.
            let mut loaded = load_raw_vec(bytes, opts)?;
            if let Some(ext) = &debug.inputs.external {
                let mut meta_bytes: u64 = 0;
                let funcs = crate::loader::debuginfo::dwarf_funcs(
                    &ext.bytes,
                    &ext.label,
                    loaded.arch,
                    &mut meta_bytes,
                )?;
                loaded.debug_funcs =
                    crate::loader::filter_debug_funcs(funcs, &loaded.sections, &loaded.segments);
            }
            loaded
        } else {
            let loaded = load_or_raw(&bytes, fat_arch, &debug.inputs)?;
            // The loader owns its bytes from here on (segments hold the
            // file-backed ranges, sections are metadata over them); drop
            // the read buffer so containers hold the input once.
            drop(bytes);
            loaded
        };
        let user = active_user_seeds(&seeds);
        let analysis = analyze_with_seeds(&loaded, &user)?;
        let current_path = binary.display().to_string();
        let current_arch = db::arch_name(loaded.arch).to_string();
        let current_format = db::format_name(loaded.format).to_string();
        let current_entry = loaded.entry;
        let (annotations, seeds, stale_annotations_dropped, stale_warning) = match stale_meta {
            Some(stored)
                if !db::stale_carry_plausible(
                    &stored,
                    &current_path,
                    &current_arch,
                    &current_format,
                    current_entry,
                ) =>
            {
                let n = annotations.len() + seeds.len();
                let warning = if n > 0 {
                    Some(format!(
                        "dropped {n} stale annotation(s): sidecar was written for unrelated binary (path/arch/format/entry mismatch); not carried"
                    ))
                } else {
                    None
                };
                (BTreeMap::new(), BTreeMap::new(), n, warning)
            }
            _ => (annotations, seeds, 0, None),
        };
        Ok(Self {
            path: binary.to_path_buf(),
            db_path: db_path.to_path_buf(),
            content_hash: hash,
            content_sha256: cache_sha256(sha256),
            size,
            binary: loaded,
            analysis,
            analysis_seeds_hash: db::seeds_hash(&seeds),
            annotations,
            func_seeds: seeds,
            mapping,
            debug_id: debug.id,
            stale_annotations_dropped,
            stale_warning,
            snapshot_fresh: AtomicBool::new(false),
        })
    }

    /// Persist the analysis snapshot, annotations, and function seeds to the
    /// sidecar DB, then reclaim the free pages the full rewrite leaves behind.
    ///
    /// Only ever writes [`Snapshot::db_path`]; the binary is untouched.
    /// Rewriting every table and re-inserting identical rows still strands
    /// free pages, so the compaction runs on every full rewrite; repeat
    /// `load`s skip [`Snapshot::save`] entirely while
    /// [`Snapshot::snapshot_fresh`] holds.
    ///
    /// # Errors
    /// [`Error::Storage`] on any `redb`, encoding, or compaction failure.
    pub fn save(&self) -> Result<()> {
        let mut db = db::open_db(&self.db_path)?;
        self.persist_full(&mut db, &self.annotations, &self.func_seeds)
    }

    /// Rewrite the full snapshot through an open handle, compact, and mark
    /// the snapshot fresh.
    ///
    /// Shared by [`Snapshot::save`] and the seed/annotation-write fallbacks
    /// that must rewrite every table when the sidecar holds no matching
    /// snapshot. `db` stays open across the call so the single-handle rule
    /// holds, and the flag records that the sidecar now matches memory.
    fn persist_full(
        &self,
        db: &mut redb::Database,
        annotations: &BTreeMap<u64, Annotation>,
        seeds: &BTreeMap<u64, crate::db::FuncSeed>,
    ) -> Result<()> {
        db::save(db, &self.meta()?, &self.analysis, annotations, seeds)?;
        db.compact(redb::CompactionMode::Balanced)
            .map_err(|e| Error::Storage(format!("compact {}: {e}", self.db_path.display())))?;
        self.snapshot_fresh.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Snapshot identity for `seeds` under the current analysis counts.
    ///
    /// # Errors
    /// Same as [`Snapshot::ensure_sha256`].
    fn meta_for(
        &self,
        analysis: &Analysis,
        seeds: &BTreeMap<u64, crate::db::FuncSeed>,
    ) -> Result<BinaryMeta> {
        Ok(BinaryMeta {
            version: db::SCHEMA_VERSION,
            binary_path: self.path.display().to_string(),
            content_hash: self.content_hash,
            content_sha256: self.ensure_sha256()?.to_owned(),
            size: self.size,
            arch: db::arch_name(self.binary.arch).to_string(),
            format: db::format_name(self.binary.format).to_string(),
            entry: self.binary.entry,
            supported: true,
            reason: None,
            mapping: Some(self.mapping.clone()),
            analysis_rev: Some(db::ANALYSIS_REVISION),
            seeds_hash: db::seeds_hash(seeds),
            diagnostics_truncated: analysis.diagnostics.truncated,
            diagnostics_omitted: analysis.diagnostics.omitted,
            inferred_truncated: analysis.diagnostics.inferred_truncated,
            inferred_omitted: analysis.diagnostics.inferred_omitted,
            debug: self.debug_id,
        })
    }

    /// Snapshot identity for the in-memory analysis and seeds.
    ///
    /// # Errors
    /// Same as [`Snapshot::ensure_sha256`].
    fn meta(&self) -> Result<BinaryMeta> {
        self.meta_for(&self.analysis, &self.func_seeds)
    }

    /// Loader mapping this project was opened with (auto vs explicit raw).
    ///
    /// Part of the cache identity: snapshots replay layouts only when the
    /// stored mapping agrees with this value.
    #[must_use]
    pub fn mapping(&self) -> &db::StoredMapping {
        &self.mapping
    }

    /// Whether the sidecar already holds this exact snapshot.
    ///
    /// True when the open replayed a cache hit — [`db::load_cached`]
    /// matched content hash plus SHA-256 and size, loader mapping, and
    /// analysis revision before any layout replay, so the persisted rows
    /// equal the in-memory state — or after [`Snapshot::save`] rewrote and
    /// compacted it. `load` skips its `save` while this holds, so repeat
    /// loads on an unchanged binary neither rewrite tables nor grow free
    /// pages. Single-row annotation writes keep the sidecar in sync without
    /// clearing this; full-rewrite fallbacks re-mark it on commit.
    #[must_use]
    pub fn snapshot_fresh(&self) -> bool {
        self.snapshot_fresh.load(Ordering::Relaxed)
    }

    /// Persist one changed annotation row, falling back to a full snapshot.
    ///
    /// Tries [`db::save_annotation`](crate::db::save_annotation) first: when
    /// the sidecar holds a snapshot for this binary and mapping, only the
    /// `annotations` row changes. Otherwise (fresh DB or same-mapping
    /// content mismatch) rewrites the full snapshot, re-analyzing first
    /// when the seeds diverged. The fallback merges
    /// the single changed row onto the sidecar's current user rows when
    /// the stored lineage is plausible (see [`db::stale_carry_plausible`),
    /// so rows another process wrote in between are kept; an unrelated
    /// sidecar is replaced with the in-memory state instead. A populated
    /// sidecar under an incompatible mapping errors instead of
    /// overwriting.
    fn persist_annotation(&mut self, addr: u64) -> Result<()> {
        let ann = self.annotations.get(&addr).filter(|a| !a.is_empty());
        let fast = {
            let db = db::open_db(&self.db_path)?;
            db::save_annotation(&db, &self.meta()?, addr, ann)?
        };
        match fast {
            db::AnnotationSave::Fast => Ok(()),
            db::AnnotationSave::NeedsFull => {
                let changes = BTreeMap::from([(addr, ann.cloned())]);
                self.persist_merged(changes, BTreeMap::new())
            }
        }
    }

    /// Merge pending changes over the sidecar state, re-analyze when the
    /// seeds diverged, save, and adopt the merged seeds.
    ///
    /// Reads the sidecar's current user rows and, when the stored lineage
    /// is plausible for this project, applies `ann_changes` and
    /// `seed_changes` on top so concurrent rows survive. Otherwise (fresh
    /// DB or unrelated sidecar) falls back to the in-memory rows with the
    /// changes applied. When the merged seeds differ from the seeds the
    /// in-memory analysis was taken over
    /// ([`Snapshot`](Self::analysis_seeds_hash)), the analysis is rebuilt
    /// from the current bytes before saving, so derived rows always match
    /// the stored seeds. Memory adopts the merged seeds (and the rebuilt
    /// analysis, if any); annotations keep the existing apply-changes
    /// semantics. A populated sidecar under an incompatible mapping errors
    /// from the save instead of overwriting.
    fn persist_merged(
        &mut self,
        ann_changes: BTreeMap<u64, Option<Annotation>>,
        seed_changes: BTreeMap<u64, Option<crate::db::FuncSeed>>,
    ) -> Result<()> {
        let mut db = db::open_db(&self.db_path)?;
        let (merged_ann, merged_seeds) =
            self.merged_fallback_state(&db, &ann_changes, &seed_changes)?;
        let merged_hash = db::seeds_hash(&merged_seeds);
        let analysis = if merged_hash != self.analysis_seeds_hash {
            let user = active_user_seeds(&merged_seeds);
            analyze_with_seeds(&self.binary, &user)?
        } else {
            self.analysis.clone()
        };
        db::save(
            &db,
            &self.meta_for(&analysis, &merged_seeds)?,
            &analysis,
            &merged_ann,
            &merged_seeds,
        )?;
        db.compact(redb::CompactionMode::Balanced)
            .map_err(|e| Error::Storage(format!("compact {}: {e}", self.db_path.display())))?;
        crate::annotations::apply_changes(&mut self.annotations, &ann_changes);
        // Seeds adopt the merged map wholesale: the saved analysis was
        // taken over exactly these rows.
        self.func_seeds = merged_seeds;
        if merged_hash != self.analysis_seeds_hash {
            self.analysis = analysis;
            self.analysis_seeds_hash = merged_hash;
        }
        self.snapshot_fresh.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Merge fallback user rows for a full-snapshot rewrite.
    ///
    /// Reads the sidecar's current annotations and seeds and, when the
    /// stored lineage is plausible for this project, applies `ann_changes`
    /// (`None` deletes) and `seed_changes` on top so concurrent rows
    /// survive. Otherwise (fresh DB or unrelated sidecar) falls back to the
    /// in-memory rows with the changes applied. Annotation and seed write
    /// paths share this helper.
    fn merged_fallback_state(
        &self,
        db: &redb::Database,
        ann_changes: &BTreeMap<u64, Option<Annotation>>,
        seed_changes: &BTreeMap<u64, Option<crate::db::FuncSeed>>,
    ) -> Result<(
        BTreeMap<u64, Annotation>,
        BTreeMap<u64, crate::db::FuncSeed>,
    )> {
        let ours = self.meta()?;
        let base = match db::load_meta_and_annotations(db)? {
            Some((persisted_meta, annotations, seeds)) => {
                if persisted_meta.mapping != ours.mapping {
                    None
                } else {
                    let plausible = persisted_meta.fast_write_eq(&ours)
                        || db::stale_carry_plausible(
                            &persisted_meta,
                            &ours.binary_path,
                            &ours.arch,
                            &ours.format,
                            ours.entry,
                        );
                    plausible.then_some((annotations, seeds))
                }
            }
            None => None,
        };
        match base {
            Some((mut annotations, mut seeds)) => {
                crate::annotations::apply_changes(&mut annotations, ann_changes);
                crate::annotations::apply_seed_changes(&mut seeds, seed_changes);
                Ok((annotations, seeds))
            }
            None => {
                let mut annotations = self.annotations.clone();
                crate::annotations::apply_changes(&mut annotations, ann_changes);
                let mut seeds = self.func_seeds.clone();
                crate::annotations::apply_seed_changes(&mut seeds, seed_changes);
                Ok((annotations, seeds))
            }
        }
    }

    /// Agent-facing summary; always JSON-serializable.
    #[must_use]
    pub fn project_info(&self) -> ProjectInfo {
        let s = self.analysis.summary();
        let (mode, base) = match &self.mapping {
            db::StoredMapping::Auto => ("auto".to_string(), None),
            db::StoredMapping::Explicit { base, .. } => ("raw".to_string(), Some(*base)),
            db::StoredMapping::Fat { .. } => ("fat".to_string(), None),
        };
        ProjectInfo {
            binary: self.path.display().to_string(),
            db_path: self.db_path.display().to_string(),
            version: version().to_string(),
            protocol: WIRE_PROTOCOL,
            mode,
            base,
            arch: db::arch_name(self.binary.arch).to_string(),
            format: db::format_name(self.binary.format).to_string(),
            entry: self.binary.entry,
            content_hash: self.content_hash,
            size: self.size,
            supported: true,
            reason: None,
            functions: s.functions,
            blocks: s.blocks,
            insns: s.insns,
            xrefs: s.xrefs,
            strings: s.strings,
            annotations: self.annotations.values().filter(|a| !a.is_empty()).count(),
            diagnostics: self.analysis.diagnostics.records.len(),
            diagnostics_truncated: self.analysis.diagnostics.truncated,
            diagnostics_omitted: self.analysis.diagnostics.omitted,
            inferred_truncated: self.analysis.diagnostics.inferred_truncated,
            inferred_omitted: self.analysis.diagnostics.inferred_omitted,
            analysis_revision: crate::analysis::ANALYSIS_REVISION,
            debug_funcs: self.binary.debug_funcs.len(),
        }
    }

    /// Storage stats for the project: binary size plus sidecar DB size
    /// and the same analysis counts as [`Snapshot::project_info`].
    ///
    /// Opens without saving like the other read paths; `db_size` is `0`
    /// when no sidecar exists yet. The `stats` CLI/MCP surface reports
    /// this verbatim so operators see the cost of a cached snapshot.
    /// Includes the SHA-256 content identity plus the stale-annotation
    /// drop count and warning (see [`Snapshot::stale_warning`]).
    ///
    /// # Errors
    /// [`Error::Storage`] when the sidecar exists but cannot be statted.
    pub fn stats_json(&self) -> Result<serde_json::Value> {
        let s = self.analysis.summary();
        let db_size = db::db_file_size(&self.db_path)?;
        let (mode, (base, base_hex)) = match &self.mapping {
            db::StoredMapping::Auto => ("auto".to_string(), crate::opt_addr_pair(None)),
            db::StoredMapping::Explicit { base, .. } => {
                ("raw".to_string(), crate::opt_addr_pair(Some(*base)))
            }
            db::StoredMapping::Fat { .. } => ("fat".to_string(), crate::opt_addr_pair(None)),
        };
        let (entry, entry_hex) = crate::opt_addr_pair(self.binary.entry);
        Ok(serde_json::json!({
            "binary": self.path.display().to_string(),
            "db_path": self.db_path.display().to_string(),
            "version": version(),
            "protocol": WIRE_PROTOCOL,
            "mode": mode,
            "base": base,
            "base_hex": base_hex,
            "arch": db::arch_name(self.binary.arch),
            "format": db::format_name(self.binary.format),
            "entry": entry,
            "entry_hex": entry_hex,
            "content_hash": self.content_hash,
            "content_hash_hex": crate::addr_hex(self.content_hash),
            "content_sha256": self.ensure_sha256()?,
            "size": self.size,
            "db_size": db_size,
            "functions": s.functions,
            "blocks": s.blocks,
            "insns": s.insns,
            "xrefs": s.xrefs,
            "strings": s.strings,
            "annotations": self.annotations.values().filter(|a| !a.is_empty()).count(),
            "annotations_dropped": self.stale_annotations_dropped,
            "stale_warning": self.stale_warning,
            "diagnostics": self.analysis.diagnostics.records.len(),
            "diagnostics_truncated": self.analysis.diagnostics.truncated,
            "diagnostics_omitted": self.analysis.diagnostics.omitted,
            "inferred_truncated": self.analysis.diagnostics.inferred_truncated,
            "inferred_omitted": self.analysis.diagnostics.inferred_omitted,
            "analysis_revision": crate::analysis::ANALYSIS_REVISION,
            "debug_funcs": self.binary.debug_funcs.len(),
        }))
    }

    /// On-demand header metadata: triage staples plus file hashes.
    ///
    /// Re-reads the binary file and parses its container headers via
    /// [`crate::headers::headers_of`] (PE mitigations/Rich/imphash/PDB,
    /// ELF interpreter/needed/RELRO/NX/PIE, Mach-O load commands/codesign,
    /// plus `sha256` and `md5`). Computed on demand, never persisted:
    /// reads never save or create the sidecar, and unparseable inputs
    /// degrade to `null` fields rather than errors. See
    /// `docs/book/src/json-protocol.md` for the shape.
    ///
    /// # Errors
    /// [`Error::Storage`] when the binary cannot be re-read, [`Error::Limit`]
    /// past the input budget (see [`crate::loader::MAX_INPUT_BYTES`]).
    pub fn headers_json(&self) -> Result<serde_json::Value> {
        let bytes = read_input_bytes(&self.path)?;
        let sha256 = self.sha256_for(&bytes)?;
        Ok(crate::headers::headers_of(&bytes, &self.binary, sha256))
    }

    /// Path of the analyzed binary.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Path of the `redb` sidecar (only file this project writes).
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Content hash the in-memory analysis was taken over.
    #[must_use]
    pub fn content_hash(&self) -> u64 {
        self.content_hash
    }

    /// Hex SHA-256 of the binary bytes the analysis was taken over.
    ///
    /// Cryptographic identity for portable annotation interchange (see
    /// [`Snapshot::export_annotations`]); the 64-bit
    /// [`Snapshot::content_hash`] only detects "binary changed, re-analyze".
    /// Together with [`Snapshot::size`] it gates the snapshot cache in
    /// [`db::load_cached`], so a hash collision cannot replay another
    /// binary's layouts.
    ///
    /// Empty when the open skipped the wide hash (no tentative snapshot
    /// match) and nothing has needed it yet; use
    /// [`Snapshot::ensure_sha256`] for the computed digest.
    #[must_use]
    pub fn content_sha256(&self) -> &str {
        self.content_sha256.get().map_or("", String::as_str)
    }

    /// Hex SHA-256 of the binary bytes, computing it on first use.
    ///
    /// Opens with no tentative snapshot match skip the wide hash; the first
    /// save, export, import check, or stats call re-reads the input and
    /// hashes it, caching the digest. The re-read is guarded by the content
    /// hash plus size taken at open, so a file replaced since open errors
    /// instead of snapshotting one binary's analysis under another
    /// binary's identity.
    ///
    /// # Errors
    /// [`Error::Storage`] when the binary cannot be re-read or no longer
    /// matches the opened identity.
    pub fn ensure_sha256(&self) -> Result<&str> {
        let bytes = read_input_bytes(&self.path)?;
        self.sha256_for(&bytes)
    }

    /// [`Snapshot::ensure_sha256`] over already-read `bytes`: guards them
    /// against the opened identity, then caches and returns the digest.
    ///
    /// Lets [`Snapshot::headers_json`] hash the single re-read it already
    /// does instead of reading the file twice.
    ///
    /// # Errors
    /// Same as [`Snapshot::ensure_sha256`], minus the re-read.
    fn sha256_for(&self, bytes: &[u8]) -> Result<&str> {
        if db::content_hash(bytes) != self.content_hash || bytes.len() as u64 != self.size {
            return Err(Error::Storage(format!(
                "binary changed since open: {}",
                self.path.display()
            )));
        }
        let digest = self
            .content_sha256
            .get_or_init(|| crate::annotations::sha256_hex(bytes));
        Ok(digest.as_str())
    }

    /// Stale annotations dropped for an unrelated sidecar on open.
    ///
    /// Counts rows discarded because [`db::stale_carry_plausible`] failed
    /// (different path and different arch/format/entry): reusing one `--db`
    /// path for an unrelated binary no longer imports its renames. Zero on
    /// cache hits and on plausible stale opens.
    #[must_use]
    pub fn stale_annotations_dropped(&self) -> usize {
        self.stale_annotations_dropped
    }

    /// Why stale annotations were dropped, if any.
    ///
    /// `Some` exactly when [`Snapshot::stale_annotations_dropped`] is
    /// non-zero: names the unrelated sidecar lineage that was ignored.
    /// Agents surfacing `stats` should include this alongside the drop
    /// count instead of silently carrying foreign renames.
    #[must_use]
    pub fn stale_warning(&self) -> Option<&str> {
        self.stale_warning.as_deref()
    }

    /// Binary size in bytes the analysis was taken over.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Parsed binary headers, segments, and symbols.
    #[must_use]
    pub fn binary(&self) -> &LoadedBinary {
        &self.binary
    }

    /// Cached analysis (functions, CFGs, xrefs, strings).
    #[must_use]
    pub fn analysis(&self) -> &Analysis {
        &self.analysis
    }

    /// All annotations keyed by address.
    #[must_use]
    pub fn annotations(&self) -> &BTreeMap<u64, Annotation> {
        &self.annotations
    }

    /// Annotation at `addr`, if any.
    #[must_use]
    pub fn annotation(&self, addr: u64) -> Option<&Annotation> {
        self.annotations.get(&addr).filter(|a| !a.is_empty())
    }

    /// Display name of a function: annotation rename wins over the
    /// analysis name (export > debug-info > symbol-table > stub import,
    /// with ELF PLT stubs as `sym@plt` and PE import thunks under the
    /// bare name).
    #[must_use]
    pub fn function_name(&self, entry: u64) -> Option<String> {
        if let Some(n) = self
            .annotations
            .get(&entry)
            .and_then(|a| a.name.clone())
            .filter(|n| !n.is_empty())
        {
            return Some(n);
        }
        self.analysis.functions.get(&entry)?.name.clone()
    }

    /// Build the render-time listing context for one read.
    ///
    /// Pure derived view; building it never writes the binary or the
    /// sidecar.
    fn enrich_ctx(&self) -> EnrichCtx<'_> {
        let mut symbols: BTreeMap<u64, &str> = BTreeMap::new();
        for s in &self.binary.symbols {
            symbols.entry(s.address).or_insert(s.name.as_str());
        }
        let mut imports: BTreeMap<u64, &str> = BTreeMap::new();
        for imp in &self.binary.imports {
            if let Some(slot) = imp.address {
                imports.entry(slot).or_insert(imp.name.as_str());
            }
        }
        let mut spans: Vec<(u64, u64, &str)> = Vec::new();
        for h in &self.analysis.strings {
            let Some(start) = h.vaddr else {
                continue;
            };
            // Same classic-only rule as xref recovery (see `analyze`):
            // multibyte hits are listing coverage, never span participants.
            let len = match h.encoding {
                Encoding::Ascii => h.value.len() as u64,
                Encoding::Utf16Le | Encoding::Utf16Be => h.value.len() as u64 * 2,
                Encoding::Utf8 | Encoding::Utf16LeBmp | Encoding::Base64 => continue,
            };
            spans.push((start, start.wrapping_add(len), h.value.as_str()));
        }
        spans.sort();
        EnrichCtx {
            symbols,
            imports,
            slots: import_slots(&self.binary),
            spans,
        }
    }

    /// Display name of a branch or data target: rename-resolved function
    /// name wins, then the symbol table, then the import name. Code
    /// targets (and known function entries) degrade to `func@0x...`;
    /// unresolvable data targets report `None` rather than inventing a
    /// name. Pure read-only lookup for listings.
    fn target_name_in(&self, ctx: &EnrichCtx, target: u64, is_code: bool) -> Option<String> {
        if let Some(name) = self.function_name(target) {
            return Some(name);
        }
        if let Some(name) = ctx.symbols.get(&target) {
            return Some((*name).to_string());
        }
        if let Some(name) = ctx.imports.get(&target) {
            return Some((*name).to_string());
        }
        if is_code || self.analysis.functions.contains_key(&target) {
            return Some(format!("func@{target:#x}"));
        }
        None
    }

    /// Preview of the recovered string containing `addr`, if any.
    ///
    /// Matches the analysis string-xref rule: the address may point
    /// anywhere inside the span, not just at its start. Pure read-only
    /// lookup for listings.
    fn string_preview_in(&self, ctx: &EnrichCtx, addr: u64) -> Option<String> {
        let idx = ctx.spans.partition_point(|(start, _, _)| *start <= addr);
        ctx.spans[..idx]
            .iter()
            .rev()
            .find(|(start, end, _)| addr >= *start && addr < *end)
            .map(|(_, _, value)| crate::disasm::string_preview(value))
    }

    /// Fill a listing row's additive annotation fields in place.
    ///
    /// `prev` is the address-ordered predecessor for const-pair
    /// resolution (`adrp`/`movw`/`lui`/`auipc`; `None` at a page start
    /// degrades to the row's own `mem_target`). Only absent fields are filled, so stored rows keep
    /// their decoded values and repeated reads agree. Never persists.
    fn enrich_insn(&self, ctx: &EnrichCtx, insn: &mut Insn, prev: Option<&Insn>) {
        if insn.import.is_none()
            && let Some(i) = import_index(
                &ctx.slots,
                &self.analysis.import_stubs,
                insn.branch_target,
                insn.mem_target,
            )
            && let Some(imp) = self.binary.imports.get(i)
        {
            insn.import = Some(imp.name.clone());
        }
        let resolved_mem = prev
            .and_then(|p| resolve_const_pair(p, insn))
            .or(insn.mem_target);
        if insn.target_name.is_none() {
            if let Some(t) = insn.branch_target {
                insn.target_name = self.target_name_in(ctx, t, true);
            } else if let Some(m) = resolved_mem {
                insn.target_name = self.target_name_in(ctx, m, false);
            }
        }
        if insn.comment.is_none() {
            insn.comment = self.annotation(insn.addr).and_then(|a| a.comment.clone());
        }
        if insn.string.is_none()
            && let Some(m) = resolved_mem
        {
            insn.string = self.string_preview_in(ctx, m);
        }
    }

    /// Rename a function in the DB only; the binary is never modified.
    ///
    /// An empty `name` clears the rename. Persists immediately via a
    /// single-row transaction when the cached snapshot matches, else a full
    /// snapshot rewrite.
    ///
    /// # Errors
    /// [`Error::NotFound`] for unknown function entries, [`Error::Limit`]
    /// when the name exceeds 8 KiB, [`Error::Storage`] when the annotation
    /// cannot be persisted.
    pub fn rename_function(&mut self, entry: u64, name: &str) -> Result<()> {
        if !self.analysis.functions.contains_key(&entry) {
            return Err(Error::NotFound(format!("function {entry:#x}")));
        }
        if name.len() > crate::db::MAX_ANNOTATION_BYTES {
            return Err(Error::Limit(format!(
                "rename of {} bytes exceeds {}",
                name.len(),
                crate::db::MAX_ANNOTATION_BYTES
            )));
        }
        let ann = self.annotations.entry(entry).or_default();
        ann.name = (!name.is_empty()).then(|| name.to_string());
        if ann.is_empty() {
            self.annotations.remove(&entry);
        }
        self.persist_annotation(entry)
    }

    /// Comment an address in the DB only; the binary is never modified.
    ///
    /// Any address is commentable (instructions, functions, strings, data).
    /// An empty `comment` clears the comment. Persists immediately via a
    /// single-row transaction when the cached snapshot matches, else a full
    /// snapshot rewrite. Structured struct-layout/sizeof hints also travel
    /// through this channel: format them with
    /// [`crate::annotations::format_type_hint`] (or store them directly
    /// with [`Snapshot::set_type_hint`]) and read them back with
    /// [`Snapshot::type_hint_at`]; they are never validated against the
    /// binary.
    ///
    /// # Errors
    /// [`Error::Limit`] when the comment exceeds 8 KiB, [`Error::Storage`]
    /// when the annotation cannot be persisted.
    pub fn set_comment(&mut self, addr: u64, comment: &str) -> Result<()> {
        if comment.len() > crate::db::MAX_ANNOTATION_BYTES {
            return Err(Error::Limit(format!(
                "comment of {} bytes exceeds {}",
                comment.len(),
                crate::db::MAX_ANNOTATION_BYTES
            )));
        }
        let ann = self.annotations.entry(addr).or_default();
        ann.comment = (!comment.is_empty()).then(|| comment.to_string());
        if ann.is_empty() {
            self.annotations.remove(&addr);
        }
        self.persist_annotation(addr)
    }

    /// Atomically rename and/or comment the annotation at `addr`.
    ///
    /// Validates both inputs before touching memory or disk, then persists
    /// the merged row in one transaction (single-row fast path or full
    /// snapshot rewrite, like [`Snapshot::import_annotations`]). A failing
    /// comment never leaves a rename behind and vice versa. `None` leaves
    /// the field untouched; an empty string clears it. Both `None` is a
    /// no-op that never touches the sidecar, so `annotate` without flags
    /// stays read-only.
    ///
    /// Rename targets must be known function entries; comments accept any
    /// address. The binary is never modified.
    ///
    /// # Errors
    /// [`Error::NotFound`] for unknown rename targets, [`Error::Limit`]
    /// when either field exceeds 8 KiB, [`Error::Storage`] when the
    /// annotation cannot be persisted.
    pub fn annotate(
        &mut self,
        addr: u64,
        rename: Option<&str>,
        comment: Option<&str>,
    ) -> Result<()> {
        if rename.is_some() && !self.analysis.functions.contains_key(&addr) {
            return Err(Error::NotFound(format!("function {addr:#x}")));
        }
        if let Some(name) = rename
            && name.len() > crate::db::MAX_ANNOTATION_BYTES
        {
            return Err(Error::Limit(format!(
                "rename of {} bytes exceeds {}",
                name.len(),
                crate::db::MAX_ANNOTATION_BYTES
            )));
        }
        if let Some(text) = comment
            && text.len() > crate::db::MAX_ANNOTATION_BYTES
        {
            return Err(Error::Limit(format!(
                "comment of {} bytes exceeds {}",
                text.len(),
                crate::db::MAX_ANNOTATION_BYTES
            )));
        }
        if rename.is_none() && comment.is_none() {
            return Ok(());
        }
        let current = self.annotations.get(&addr).cloned();
        let mut merged = current.clone().unwrap_or_default();
        if let Some(name) = rename {
            merged.name = (!name.is_empty()).then(|| name.to_string());
        }
        if let Some(text) = comment {
            merged.comment = (!text.is_empty()).then(|| text.to_string());
        }
        let next = (!merged.is_empty()).then_some(merged);
        if next == current {
            return Ok(());
        }
        let mut changes = BTreeMap::new();
        changes.insert(addr, next);
        let fast = {
            let db = db::open_db(&self.db_path)?;
            db::save_annotation_batch(&db, &self.meta()?, &changes)?
        };
        match fast {
            db::AnnotationSave::Fast => {
                crate::annotations::apply_changes(&mut self.annotations, &changes);
            }
            db::AnnotationSave::NeedsFull => {
                self.persist_merged(changes, BTreeMap::new())?;
            }
        }
        Ok(())
    }

    /// Define a user function seed at `addr`.
    ///
    /// Records the agent assertion "there is code at `addr`" (shellcode,
    /// firmware vectors, obfuscated code, missed callbacks) and
    /// re-analyzes immediately so the function materializes when the bytes
    /// decode. Any address is accepted, like [`Snapshot::set_comment`];
    /// undecodable seeds are inert (no function, no error). Defining an
    /// excluded address re-activates it. Persists immediately via a full
    /// snapshot rewrite carrying the new seeds hash.
    ///
    /// `mode` selects the 32-bit ARM decode (`Arm`/`Thumb`) and is
    /// rejected on other architectures; `None` decodes with the project
    /// arch. The binary is never modified.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `mode` is set on a non-32-bit-ARM project,
    /// [`Error::Limit`] past the seed row budget or analysis budgets,
    /// [`Error::Storage`] when the snapshot cannot be persisted.
    pub fn define_func(
        &mut self,
        addr: u64,
        mode: Option<crate::analysis::SeedMode>,
    ) -> Result<()> {
        self.check_seed_mode(mode)?;
        let mut seeds = self.func_seeds.clone();
        if !seeds.contains_key(&addr) && seeds.len() >= crate::db::MAX_SNAPSHOT_SEEDS {
            return Err(Error::Limit("func seeds exceed cap".to_string()));
        }
        seeds.insert(
            addr,
            crate::db::FuncSeed {
                mode,
                excluded: false,
            },
        );
        let mut changes = BTreeMap::new();
        changes.insert(addr, seeds.get(&addr).copied());
        self.persist_merged(BTreeMap::new(), changes)
    }

    /// Undefine the function seed at `addr`.
    ///
    /// Records the agent assertion "this isn't a function": the address is
    /// excluded from seeding and re-analysis drops the function unless
    /// another seed path still reaches it. The row is kept as data (not
    /// deleted), so the verdict survives reloads and transfers. Any
    /// address is accepted, even one never defined. Persists immediately
    /// via a full snapshot rewrite. The binary is never modified.
    ///
    /// # Errors
    /// [`Error::Limit`] past analysis budgets, [`Error::Storage`] when the
    /// snapshot cannot be persisted.
    pub fn undefine_func(&mut self, addr: u64) -> Result<()> {
        let mode = self.func_seeds.get(&addr).and_then(|s| s.mode);
        let mut changes = BTreeMap::new();
        changes.insert(
            addr,
            Some(crate::db::FuncSeed {
                mode,
                excluded: true,
            }),
        );
        self.persist_merged(BTreeMap::new(), changes)
    }

    /// Reject a seed decode mode outside 32-bit ARM projects.
    fn check_seed_mode(&self, mode: Option<crate::analysis::SeedMode>) -> Result<()> {
        if mode.is_some()
            && !matches!(
                self.binary.arch,
                crate::disasm::Arch::Arm32 | crate::disasm::Arch::Thumb
            )
        {
            return Err(Error::Invalid(format!(
                "func seed mode needs a 32-bit ARM project (arch {})",
                crate::db::arch_name(self.binary.arch),
            )));
        }
        Ok(())
    }

    /// All user-defined function seeds keyed by address.
    #[must_use]
    pub fn func_seeds(&self) -> &BTreeMap<u64, crate::db::FuncSeed> {
        &self.func_seeds
    }

    /// Seed row at `addr` as JSON (`mode`/`excluded`, with `addr` twins).
    ///
    /// Absent rows report `mode: null, excluded: false`, mirroring
    /// [`Snapshot::annotation_json`].
    #[must_use]
    pub fn seed_json(&self, addr: u64) -> serde_json::Value {
        let (addr_json, addr_hex) = addr_pair(addr);
        match self.func_seeds.get(&addr) {
            Some(s) => serde_json::json!({
                "addr": addr_json,
                "addr_hex": addr_hex,
                "mode": s.mode.map(|m| m.as_str()),
                "excluded": s.excluded,
            }),
            None => serde_json::json!({
                "addr": addr_json,
                "addr_hex": addr_hex,
                "mode": null,
                "excluded": false,
            }),
        }
    }

    /// Store a structured struct-layout/sizeof hint at `addr`.
    ///
    /// Formats `hint` with [`crate::annotations::format_type_hint`] and
    /// stores it as an ordinary comment, so the any-address contract, the
    /// 8 KiB cap, the immediate persistence, and the export/import
    /// round-trip all behave exactly like [`Snapshot::set_comment`]. There
    /// is no type system: the layout is a hint for agents, never checked
    /// against the binary.
    ///
    /// # Errors
    /// [`Error::Invalid`] on hint shape violations,
    /// [`Error::Limit`] when the formatted hint exceeds 8 KiB,
    /// [`Error::Storage`] when the annotation cannot be persisted.
    pub fn set_type_hint(&mut self, addr: u64, hint: &crate::annotations::TypeHint) -> Result<()> {
        let comment = crate::annotations::format_type_hint(hint)?;
        self.set_comment(addr, &comment)
    }

    /// Store a structured struct-layout/sizeof hint from its wire JSON.
    ///
    /// Parses `json` as the `{"kind":"struct",..}` object
    /// [`crate::annotations::format_type_hint`] emits (see
    /// [`crate::annotations::parse_type_hint_json`]) and stores it exactly
    /// like [`Snapshot::set_type_hint`]: any address, the 8 KiB cap,
    /// immediate persistence, and the export/import round-trip. An empty
    /// (or whitespace-only) `json` clears the hint, mirroring the empty
    /// comment clear: when the comment at `addr` carries a hint (or a
    /// corrupt hint prefix) it is cleared, otherwise a plain free-text
    /// comment is left alone and clearing is a no-op.
    ///
    /// # Errors
    /// [`Error::Invalid`] on malformed JSON or hint shape violations,
    /// [`Error::Limit`] when the formatted hint exceeds 8 KiB,
    /// [`Error::Storage`] when the annotation cannot be persisted.
    pub fn set_type_hint_json(&mut self, addr: u64, json: &str) -> Result<()> {
        if json.trim().is_empty() {
            let carries = self
                .annotation(addr)
                .and_then(|a| a.comment.as_deref())
                .is_some_and(|c| c.starts_with(crate::annotations::TYPE_HINT_PREFIX));
            if carries {
                self.set_comment(addr, "")?;
            }
            return Ok(());
        }
        let hint = crate::annotations::parse_type_hint_json(json)?;
        self.set_type_hint(addr, &hint)
    }

    /// Read back the structured hint at `addr`, if the comment carries one.
    ///
    /// `Ok(None)` when there is no annotation, no comment, or a plain
    /// free-text comment; a corrupt hint (prefix present but unparsable)
    /// is [`Error::Invalid`], never silent.
    ///
    /// # Errors
    /// [`Error::Invalid`] on a corrupt type-hint comment.
    pub fn type_hint_at(&self, addr: u64) -> Result<Option<crate::annotations::TypeHint>> {
        match self.annotation(addr).and_then(|a| a.comment.as_deref()) {
            None => Ok(None),
            Some(text) => crate::annotations::parse_type_hint(text),
        }
    }

    /// Export renames, comments, and function seeds as a portable JSON
    /// interchange document.
    ///
    /// The document carries the format revision, the binary's SHA-256 plus
    /// size, the effective loader mapping, the sorted non-empty annotation
    /// rows, and the sorted seed rows (excluded rows included);
    /// host paths and analysis snapshots are excluded. Strictly read-only:
    /// no sidecar is created or modified. Fails explicitly past the
    /// interchange size cap instead of emitting an unimportable document.
    ///
    /// # Errors
    /// [`Error::Limit`] past annotation, seed, or document budgets,
    /// [`Error::Storage`] on encoding failure.
    pub fn export_annotations(&self) -> Result<String> {
        crate::annotations::build_document(
            self.ensure_sha256()?,
            self.size,
            &self.mapping,
            &self.annotations,
            &self.func_seeds,
        )
    }

    /// Import a document from [`Snapshot::export_annotations`] atomically.
    ///
    /// The whole document is validated before a single transaction:
    /// identity, mapping, duplicates, budgets, rename targets, seed modes,
    /// and merge conflicts. On success the changes persist in one
    /// transaction (an annotation-only batch write, or a full snapshot
    /// rewrite when no matching snapshot exists or the seeds changed, with
    /// a re-analysis first so derived rows match the stored seeds) and
    /// memory updates only after the commit; on any failure the DB and the
    /// in-memory rows are unchanged.
    /// Default (`overwrite == false`) fails on differing existing field
    /// values while equal values and fills of absent fields succeed;
    /// `overwrite == true` replaces supplied fields only (absent fields
    /// untouched, empty strings clear). Rows outside the document remain.
    /// Rename targets must be known function entries; comments keep the
    /// any-address contract, as do seed rows (with seed modes restricted
    /// to 32-bit ARM projects).
    ///
    /// # Errors
    /// [`Error::Invalid`] on malformed documents, duplicates, bad seed
    /// modes, and default-mode conflicts; [`Error::Storage`] on
    /// identity/mapping mismatches; [`Error::NotFound`] on unknown rename
    /// targets; [`Error::Limit`] past input/field/row budgets.
    pub fn import_annotations(
        &mut self,
        document: &str,
        overwrite: bool,
    ) -> Result<crate::annotations::ImportSummary> {
        let doc = crate::annotations::parse_document(document)?;
        let is_function = |addr: u64| self.analysis.functions.contains_key(&addr);
        let changes = crate::annotations::validate_document(
            &doc,
            self.ensure_sha256()?,
            self.size,
            &self.mapping,
            &is_function,
            &self.annotations,
            overwrite,
        )?;
        let seed_changes = crate::annotations::validate_seed_rows(
            &doc.func_seeds,
            self.binary.arch,
            &self.func_seeds,
            overwrite,
        )?;
        let summary = crate::annotations::ImportSummary {
            rows: doc.annotations.len() + doc.func_seeds.len(),
            changed: changes.len() + seed_changes.len(),
        };
        if changes.is_empty() && seed_changes.is_empty() {
            return Ok(summary);
        }
        if seed_changes.is_empty() {
            let fast = {
                let db = db::open_db(&self.db_path)?;
                db::save_annotation_batch(&db, &self.meta()?, &changes)?
            };
            match fast {
                db::AnnotationSave::Fast => {
                    crate::annotations::apply_changes(&mut self.annotations, &changes);
                }
                db::AnnotationSave::NeedsFull => {
                    self.persist_merged(changes, BTreeMap::new())?;
                }
            }
        } else {
            self.persist_merged(changes, seed_changes)?;
        }
        Ok(summary)
    }

    /// Build a portable annotation document over this project's identity.
    ///
    /// The crate-internal seam behind [`crate::diff::transfer_renames`]:
    /// the caller supplies rename rows addressed in this project and this
    /// wraps them in an [`crate::annotations::AnnotationDocument`] carrying
    /// this binary's SHA-256 plus size and loader mapping, so the result
    /// imports through [`Snapshot::import_annotations`] unchanged. Read-only:
    /// no sidecar is created or modified.
    ///
    /// # Errors
    /// [`Error::Invalid`] on duplicate or field-less rows,
    /// [`Error::NotFound`] when a rename targets an unknown function entry,
    /// [`Error::Limit`] past field, row, or document budgets,
    /// [`Error::Storage`] when the binary cannot be re-read for its digest.
    pub(crate) fn transfer_document(
        &self,
        rows: Vec<crate::annotations::AnnotationRow>,
    ) -> Result<crate::annotations::AnnotationDocument> {
        use crate::annotations::{ANNOTATION_FORMAT_REVISION, MAX_TRANSFER_BYTES};
        let mut sorted = rows;
        sorted.sort_by_key(|r| r.addr);
        let mut seen = std::collections::BTreeSet::new();
        for row in &sorted {
            if !seen.insert(row.addr) {
                return Err(Error::Invalid(format!(
                    "duplicate transfer address {:#x}",
                    row.addr
                )));
            }
            if row.rename.as_deref().is_none_or(|s| s.is_empty()) && row.comment.is_none() {
                return Err(Error::Invalid(format!(
                    "transfer row at {:#x} has neither rename nor comment",
                    row.addr
                )));
            }
            for (label, s) in [("rename", &row.rename), ("comment", &row.comment)] {
                if let Some(t) = s
                    && t.len() > crate::db::MAX_ANNOTATION_BYTES
                {
                    return Err(Error::Limit(format!(
                        "transfer {label} of {} bytes exceeds {}",
                        t.len(),
                        crate::db::MAX_ANNOTATION_BYTES
                    )));
                }
            }
            if let Some(name) = &row.rename
                && !name.is_empty()
                && !self.analysis.functions.contains_key(&row.addr)
            {
                return Err(Error::NotFound(format!(
                    "rename target {:#x} is not a known function",
                    row.addr
                )));
            }
        }
        if sorted.len() > crate::db::MAX_SNAPSHOT_ANNOTATIONS {
            return Err(Error::Limit("transfer exceeds cap".to_string()));
        }
        let doc = crate::annotations::AnnotationDocument {
            revision: ANNOTATION_FORMAT_REVISION,
            sha256: self.ensure_sha256()?.to_string(),
            size: self.size,
            mapping: self.mapping.clone(),
            annotations: sorted,
            func_seeds: Vec::new(),
        };
        let text = serde_json::to_string(&doc)
            .map_err(|e| Error::Storage(format!("encode transfer document: {e}")))?;
        if text.len() > MAX_TRANSFER_BYTES {
            return Err(Error::Limit(format!(
                "transfer of {} bytes exceeds the {MAX_TRANSFER_BYTES}-byte cap",
                text.len()
            )));
        }
        Ok(doc)
    }

    /// File-backed bytes mapped at `va` (zero-padded past file data).
    ///
    /// # Errors
    /// [`Error::Limit`] for empty/oversize ranges, [`Error::NotFound`] when
    /// the range is not fully mapped.
    pub fn bytes_at(&self, va: u64, len: usize) -> Result<Vec<u8>> {
        bytes_at_in(&self.binary, va, len)
    }

    /// File offset of the byte at `va`, if file-backed.
    ///
    /// Sections win over the raw fallback: an address inside a section's
    /// file-backed prefix reports `section.file_off + (va - vaddr)`;
    /// otherwise raw mappings report the blob offset `va - base`. Zero
    /// fill/BSS tails and unmapped addresses report `None`, matching the
    /// `file_off` provenance of [`Snapshot::search_bytes`].
    #[must_use]
    pub fn file_off_of(&self, va: u64) -> Option<u64> {
        file_off_of_in(&self.binary, va)
    }

    /// Virtual address backed by file offset `off`, if any.
    ///
    /// Reverse of [`Snapshot::file_off_of`]: the first file-backed section
    /// (or raw blob prefix) covering `off` reports its VA. Gaps, BSS, and
    /// past-end offsets report `None`.
    #[must_use]
    pub fn va_of_file_off(&self, off: u64) -> Option<u64> {
        for sec in &self.binary.sections {
            if sec.file_size == 0 || off < sec.file_off {
                continue;
            }
            let d = off - sec.file_off;
            if d < sec.file_size {
                return sec.vaddr.checked_add(d);
            }
        }
        if self.binary.format == crate::loader::BinaryFormat::Raw {
            for seg in &self.binary.segments {
                if off < seg.data.len() as u64 {
                    return seg.vaddr.checked_add(off);
                }
            }
        }
        None
    }

    /// Name of the file-backed section covering `va`, if any.
    ///
    /// Zero-fill/BSS tails and section-less ranges report `None`, matching
    /// the `section` provenance of [`Snapshot::search_bytes`].
    #[must_use]
    pub fn section_of(&self, va: u64) -> Option<&str> {
        section_of_in(&self.binary, va)
    }

    /// Raw byte range at `va` with VA/file provenance and a typed view.
    ///
    /// Validates the range through [`Snapshot::bytes_at`] (same 1 MiB cap,
    /// zero-padded BSS tails, unmapped ranges are [`Error::NotFound`]);
    /// `file_off`/`section` describe the range start via
    /// [`Snapshot::file_off_of`]/[`Snapshot::section_of`]. `values` decodes
    /// the bytes per `as_` in `endian` order (see [`BytesAs`]). Read-only:
    /// never writes the binary or the sidecar.
    ///
    /// # Errors
    /// Same as [`Snapshot::bytes_at`].
    pub fn bytes_view(
        &self,
        va: u64,
        len: usize,
        as_: BytesAs,
        endian: BytesEndian,
    ) -> Result<BytesView> {
        bytes_view_of(&self.binary, va, len, as_, endian)
    }

    /// Raw byte range with the struct layout stored at `hint_addr` rendered
    /// over it.
    ///
    /// Reads `[va, va+len)` exactly like [`Snapshot::bytes_view`] (same 1
    /// MiB cap, zero-padded BSS tails, unmapped ranges are
    /// [`Error::NotFound`]) with the same `values` typed decoding in
    /// `endian` order, then renders the
    /// [`TypeHint`](crate::annotations::TypeHint) stored at `hint_addr` as
    /// `fields`: one row per struct field with its own `addr`/`addr_hex`
    /// twins, `bytes_hex`, integer `value` in `endian` order (null for
    /// fields wider than 8 bytes), and exact `value_hex` (`0x`-hex twin,
    /// null for wide fields). The result also echoes the wire hint in
    /// `hint` and where it was read from in `hint_addr`/`hint_addr_hex`.
    /// `len` must cover the struct size; extra bytes read normally. The
    /// hint address keeps the any-address comment contract. Read-only:
    /// never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] when no hint is stored at `hint_addr`, on a
    /// corrupt hint, or when `len` is smaller than the struct size; same as
    /// [`Snapshot::bytes_at`] otherwise.
    pub fn bytes_view_as_type(
        &self,
        va: u64,
        len: usize,
        as_: BytesAs,
        endian: BytesEndian,
        hint_addr: u64,
    ) -> Result<serde_json::Value> {
        bytes_view_as_type_of(
            &self.binary,
            &self.annotations,
            va,
            len,
            as_,
            endian,
            hint_addr,
        )
    }

    /// Disassemble `len` bytes at `va` with the binary's architecture.
    ///
    /// Returns the valid prefix plus `error_at` for the first bad opcode
    /// (`None` when the whole range decodes); cap overruns are still
    /// errors. Rows carry the resolved import name when the instruction
    /// calls through an import slot or stub (see
    /// [`crate::analysis::XrefKind::Import`]), plus the render-time
    /// `target_name`/`comment`/`string` listing annotations (see
    /// [`Insn`]). Serializes as
    /// `{"insns": [...], "error_at": null|{...}}`.
    ///
    /// # Errors
    /// Same as [`Snapshot::bytes_at`], plus [`Error::Limit`] on cap overrun.
    pub fn disasm_at(&self, addr: u64, len: usize) -> Result<PartialDisasm> {
        let bytes = self.bytes_at(addr, len)?;
        let mut partial = self
            .binary
            .arch
            .disassembler()
            .disasm_range_partial(&bytes, addr)?;
        let ctx = self.enrich_ctx();
        let mut prev: Option<Insn> = None;
        for insn in &mut partial.insns {
            self.enrich_insn(&ctx, insn, prev.as_ref());
            prev = Some(insn.clone());
        }
        Ok(partial)
    }

    /// Assemble a one-instruction patch preview at `va` without writing anything.
    ///
    /// The first decode at `va` sets the instruction boundary (aarch64
    /// instructions are always 4 bytes); the replacement
    /// ([`crate::patch::PatchInput::Asm`] via the x86 or aarch64 assembler,
    /// or [`crate::patch::PatchInput::Bytes`] literally) must fit inside it,
    /// and shorter x86 replacements are padded with single-byte NOPs. The
    /// result carries the original and replacement bytes plus `size_ok` and
    /// the file offset, or null when the address is not file-backed.
    /// Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Unsupported`] on non-x86/non-aarch64 binaries,
    /// [`Error::NotFound`] when `va` is unmapped, [`Error::Invalid`] on
    /// undecodable bytes, misaligned aarch64 addresses, or bad replacement
    /// text (see [`crate::patch::assemble_x86`],
    /// [`crate::patch::assemble_aarch64`], and
    /// [`crate::patch::parse_patch_bytes`]).
    pub fn patch_preview(
        &self,
        va: u64,
        input: &crate::patch::PatchInput,
    ) -> Result<crate::patch::PatchPreview> {
        let arch = self.binary.arch;
        if arch.is_x86() {
            // x86 instructions are at most 15 bytes; shrink from there so a
            // short tail near a segment end still decodes.
            let mut window = None;
            for len in (1..=15usize).rev() {
                if let Ok(bytes) = self.bytes_at(va, len) {
                    window = Some(bytes);
                    break;
                }
            }
            let window =
                window.ok_or_else(|| Error::NotFound(format!("no bytes mapped at {va:#x}")))?;
            let first = crate::disasm::disasm_first(arch, &window, va)?
                .ok_or_else(|| Error::Invalid(format!("no bytes at {va:#x}")))?;
            let old_len = first.size as usize;
            let old = window[..old_len].to_vec();
            let raw = match input {
                crate::patch::PatchInput::Asm(text) => crate::patch::assemble_x86(arch, va, text)?,
                crate::patch::PatchInput::Bytes(bytes) => bytes.clone(),
            };
            let (new, size_ok) = if raw.len() <= old_len {
                let mut padded = raw;
                padded.resize(old_len, crate::patch::X86_NOP);
                (padded, true)
            } else {
                (raw, false)
            };
            return Ok(crate::patch::PatchPreview {
                addr: va,
                file_off: self.file_off_of(va),
                old,
                new,
                size_ok,
            });
        }
        if arch == crate::disasm::Arch::Aarch64 {
            if !va.is_multiple_of(4) {
                return Err(Error::Invalid(format!(
                    "aarch64 patch address {va:#x} is not 4-byte aligned"
                )));
            }
            let old = self
                .bytes_at(va, 4)
                .map_err(|_| Error::NotFound(format!("no bytes mapped at {va:#x}")))?;
            let raw = match input {
                crate::patch::PatchInput::Asm(text) => crate::patch::assemble_aarch64(va, text)?,
                crate::patch::PatchInput::Bytes(bytes) => bytes.clone(),
            };
            if !raw.len().is_multiple_of(4) {
                return Err(Error::Invalid(
                    "aarch64 replacement must be a multiple of 4 bytes".to_string(),
                ));
            }
            let (new, size_ok) = if raw.len() == 4 {
                (raw, true)
            } else {
                (raw, false)
            };
            return Ok(crate::patch::PatchPreview {
                addr: va,
                file_off: self.file_off_of(va),
                old,
                new,
                size_ok,
            });
        }
        Err(Error::Unsupported(format!(
            "patch supports x86 and aarch64 (binary arch is {})",
            crate::db::arch_name(arch)
        )))
    }

    /// Write a [`crate::patch::PatchPreview`] to `out` as JSON or IPS.
    ///
    /// The output path must differ from the analyzed binary (same guard as
    /// `--db`); overflowing previews (`size_ok` false) and non-file-backed
    /// addresses are refused, so the file never clobbers neighboring bytes
    /// and IPS always has a real offset. Returns `{"out", "format",
    /// "bytes_written"}`. Only the output file is written; the binary and
    /// the sidecar are untouched.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `out` is the analyzed binary, the preview
    /// overflows, the address has no file offset, or the format/payload is
    /// out of range; [`Error::Io`] when the file cannot be written.
    pub fn write_patch_file(
        &self,
        preview: &crate::patch::PatchPreview,
        out: &Path,
        format: crate::patch::PatchFileFormat,
    ) -> Result<serde_json::Value> {
        crate::patch::reject_output_is_binary(&self.path, out)?;
        if !preview.size_ok {
            return Err(Error::Invalid(format!(
                "refusing to write patch: {} new bytes exceed the {}-byte instruction boundary at {:#x}",
                preview.new.len(),
                preview.old.len(),
                preview.addr
            )));
        }
        let Some(file_off) = preview.file_off else {
            return Err(Error::Invalid(format!(
                "refusing to write patch: {:#x} is not file-backed (no file offset)",
                preview.addr
            )));
        };
        let (bytes, name) = match format {
            crate::patch::PatchFileFormat::Json => {
                let mut doc = serde_json::to_value(preview).expect("PatchPreview serializes");
                doc["arch"] = crate::db::arch_name(self.binary.arch).into();
                let mut bytes = serde_json::to_vec(&doc).expect("patch document serializes");
                bytes.push(b'\n');
                (bytes, "json")
            }
            crate::patch::PatchFileFormat::Ips => {
                (crate::patch::ips_bytes(file_off, &preview.new)?, "ips")
            }
        };
        std::fs::write(out, &bytes)
            .map_err(|e| Error::Io(format!("write {}: {e}", out.display())))?;
        Ok(serde_json::json!({
            "out": out.display().to_string(),
            "format": name,
            "bytes_written": bytes.len(),
        }))
    }

    /// Function rows with annotation renames resolved, ordered by entry.
    #[must_use]
    pub fn functions_resolved(&self, offset: usize, limit: usize) -> Vec<serde_json::Value> {
        self.functions_filtered(&FunctionFilter::default(), offset, limit)
    }

    /// Function rows with annotation renames resolved, filtered then paged.
    ///
    /// Every present [`FunctionFilter`] field must match; filtering happens
    /// before paging so `offset`/`limit` apply to the matching rows. Rows
    /// carry the full `calls` target array (unbounded for large callers);
    /// the CLI/MCP `functions` default output is
    /// [`Snapshot::functions_envelope`], which wraps the same matches in
    /// the protocol-1 [`Page`] envelope with compact `calls_count` rows
    /// instead.
    #[must_use]
    pub fn functions_filtered(
        &self,
        filter: &FunctionFilter,
        offset: usize,
        limit: usize,
    ) -> Vec<serde_json::Value> {
        self.matching_function_entries(filter)
            .into_iter()
            .skip(offset)
            .take(limit.min(MAX_ROWS))
            .map(|entry| {
                let (entry_json, entry_hex) = addr_pair(entry);
                let f = &self.analysis.functions[&entry];
                serde_json::json!({
                    "id": f.id(), "entry": entry_json, "entry_hex": entry_hex,
                    "name": self.function_name(entry),
                    "blocks": f.blocks.len(), "insns": f.insn_count(), "calls": self.analysis.calls_of(entry),
                    "noreturn": f.noreturn,
                })
            })
            .collect()
    }

    /// Entries matching [`Snapshot::functions_filtered`], in entry order.
    ///
    /// Shared by the bare-array list, the exact count, and the
    /// envelope so all three agree on the match set.
    fn matching_function_entries(&self, filter: &FunctionFilter) -> Vec<u64> {
        // Resolve anchor addresses once: None = filter disabled,
        // Some(None) = anchor lies in no function (matches nothing).
        // Caller/callee target sets are materialized once as sorted arrays
        // so per-function checks binary-search instead of allocating and
        // sorting a `calls_of` Vec per row.
        let callers: Option<Option<Vec<u64>>> = filter.caller.map(|a| {
            self.analysis
                .containing_function(a)
                .map(|c| self.analysis.callers_of(c))
        });
        let callee_calls: Option<Option<Vec<u64>>> = filter.callee.map(|a| {
            self.analysis
                .containing_function(a)
                .map(|c| self.analysis.calls_of(c))
        });
        let range = filter
            .range
            .map(|(a, b)| if a <= b { (a, b) } else { (b, a) });
        let query = filter.query.as_deref().map(|s| s.to_lowercase());
        self.analysis
            .functions
            .values()
            .filter(|f| range.is_none_or(|(lo, hi)| f.entry >= lo && f.entry <= hi))
            .filter(|f| match &callers {
                None => true,
                Some(None) => false,
                Some(Some(cs)) => cs.binary_search(&f.entry).is_ok(),
            })
            .filter(|f| match &callee_calls {
                None => true,
                Some(None) => false,
                Some(Some(cs)) => cs.binary_search(&f.entry).is_ok(),
            })
            .filter(|f| match &query {
                Some(q) => self
                    .function_name(f.entry)
                    .is_some_and(|n| n.to_lowercase().contains(q.as_str())),
                None => true,
            })
            .map(|f| f.entry)
            .collect()
    }

    /// Exact count of [`Snapshot::functions_filtered`] matches, before paging.
    ///
    /// Lets agents learn the function count without paging to the end;
    /// [`Snapshot::functions_envelope`] reports this as `total`.
    #[must_use]
    pub fn count_functions_filtered(&self, filter: &FunctionFilter) -> usize {
        self.matching_function_entries(filter).len()
    }

    /// Filtered function matches under the protocol-1 [`Page`] envelope.
    ///
    /// Default `functions` output on the CLI and MCP surfaces: `total` is
    /// the exact match count and rows are compact — `calls_count` replaces
    /// the unbounded `calls` target array, so the page stays bounded for
    /// arbitrarily large callers. Direct callees remain one `callees`
    /// query away (`depth` 1). The [`Snapshot::functions_filtered`] bare
    /// array keeps the `calls` array unchanged.
    #[must_use]
    pub fn functions_envelope(
        &self,
        filter: &FunctionFilter,
        offset: usize,
        limit: usize,
    ) -> Page<serde_json::Value> {
        let matched = self.matching_function_entries(filter);
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(limit.min(MAX_ROWS))
            .map(|entry| {
                let (entry_json, entry_hex) = addr_pair(entry);
                let f = &self.analysis.functions[&entry];
                serde_json::json!({
                    "id": f.id(), "entry": entry_json, "entry_hex": entry_hex,
                    "name": self.function_name(entry),
                    "blocks": f.blocks.len(), "insns": f.insn_count(),
                    "calls_count": self.analysis.calls_count(entry),
                    "noreturn": f.noreturn,
                })
            })
            .collect();
        page_envelope(total, offset, limit, items)
    }

    /// Full function detail: blocks with instructions in address order.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry. The result carries both `entry` (the canonical
    /// function entry) and `containing_entry` (the entry containing `addr`),
    /// plus `query_addr` echoing the address the caller passed.
    /// Instruction rows carry the render-time `target_name`/`comment`/
    /// `string` listing annotations (see [`Insn`]).
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn func_detail(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .analysis
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let f = self
            .analysis
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let ctx = self.enrich_ctx();
        let blocks: Vec<serde_json::Value> = f
            .blocks
            .values()
            .map(|b| {
                let (start, start_hex) = addr_pair(b.start);
                let (end, end_hex) = addr_pair(b.end());
                let mut prev: Option<Insn> = None;
                let mut insns = b.insns.clone();
                for insn in &mut insns {
                    self.enrich_insn(&ctx, insn, prev.as_ref());
                    prev = Some(insn.clone());
                }
                serde_json::json!({
                    "id": b.id(entry), "start": start, "start_hex": start_hex,
                    "end": end, "end_hex": end_hex,
                    "insns": insns, "succs": f.successors(b.start),
                })
            })
            .collect();
        let (entry_json, entry_hex) = addr_pair(f.entry);
        let (_, containing_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(serde_json::json!({
            "id": f.id(), "entry": entry_json, "entry_hex": entry_hex,
            "containing_entry": entry, "containing_entry_hex": containing_hex,
            "query_addr": query_json, "query_addr_hex": query_hex,
            "name": self.function_name(entry),
            "blocks": blocks, "edges": f.edges(),
            "inferred_edges": f.inferred_edges(),
            "calls": self.analysis.calls_of(entry),
            "noreturn": f.noreturn,
        }))
    }

    /// Compact function metadata: entry, rename-resolved name, and counts.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Snapshot::func_detail`]. `calls` is
    /// the direct-callee count, never the target array, so metadata stays
    /// bounded for arbitrarily large functions.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn func_meta(&self, addr: u64) -> Result<FuncMeta> {
        let entry = self
            .analysis
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let f = self
            .analysis
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        Ok(FuncMeta {
            id: f.id(),
            entry,
            name: self.function_name(entry),
            blocks: f.blocks.len(),
            insns: f.insn_count(),
            calls: self.analysis.calls_count(entry),
            reasons: f.reason_list(),
            inferred_edges: f.inferred_len(),
            noreturn: f.noreturn,
        })
    }

    /// Block summaries of one function ordered by block start, paged.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Snapshot::func_detail`]. Rows come
    /// from [`Analysis::blocks_page`](crate::analysis::Analysis::blocks_page),
    /// so only the selected page is materialized; `total` is the block
    /// count read without building rows.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn func_blocks_page(
        &self,
        addr: u64,
        offset: usize,
        limit: usize,
    ) -> Result<Page<BlockSummary>> {
        let entry = self
            .analysis
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let total = self
            .analysis
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?
            .blocks
            .len();
        let items = self
            .analysis
            .blocks_page(entry, offset, limit)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        Ok(page_envelope(total, offset, limit, items))
    }

    /// Instructions of one function-owned block in address order, paged.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Snapshot::func_detail`]. `block`
    /// must be a block start belonging to that function: a foreign block
    /// (or any non-start address) is [`Error::NotFound`], never a silent
    /// cross-function read. Rows come from
    /// [`Analysis::block_insns`](crate::analysis::Analysis::block_insns),
    /// so only the selected page is cloned; `total` is the instruction
    /// count read without cloning rows. Each row carries the render-time
    /// `target_name`/`comment`/`string` listing annotations (see
    /// [`Insn`]); `adrp` pairs split by a page boundary resolve from the
    /// page's own rows only.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function, or when
    /// `block` is not a block of that function.
    pub fn func_block_insns_page(
        &self,
        addr: u64,
        block: u64,
        offset: usize,
        limit: usize,
    ) -> Result<Page<Insn>> {
        let entry = self
            .analysis
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let total = self
            .analysis
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?
            .blocks
            .get(&block)
            .ok_or_else(|| Error::NotFound(format!("block {block:#x} in function {entry:#x}")))?
            .insns
            .len();
        let mut items = self
            .analysis
            .block_insns(entry, block, offset, limit)
            .ok_or_else(|| Error::NotFound(format!("block {block:#x} in function {entry:#x}")))?;
        let ctx = self.enrich_ctx();
        let mut prev: Option<Insn> = None;
        for insn in &mut items {
            self.enrich_insn(&ctx, insn, prev.as_ref());
            prev = Some(insn.clone());
        }
        Ok(page_envelope(total, offset, limit, items))
    }

    /// CFG of one function: block nodes plus `(from, to)` block edges.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry. The result carries both `entry` (the canonical
    /// function entry) and `containing_entry` (the entry containing `addr`),
    /// plus `query_addr` echoing the address the caller passed.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn cfg_of(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .analysis
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let f = self
            .analysis
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let nodes: Vec<serde_json::Value> = f
            .blocks
            .values()
            .map(|b| {
                let (start, start_hex) = addr_pair(b.start);
                let (end, end_hex) = addr_pair(b.end());
                serde_json::json!({
                    "start": start, "start_hex": start_hex,
                    "end": end, "end_hex": end_hex,
                    "insns": b.insns.len(), "succs": f.successors(b.start),
                })
            })
            .collect();
        let (_, entry_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(
            serde_json::json!({ "entry": entry, "entry_hex": entry_hex, "containing_entry": entry, "containing_entry_hex": entry_hex, "query_addr": query_json, "query_addr_hex": query_hex, "nodes": nodes, "edges": f.edges(), "inferred_edges": f.inferred_edges() }),
        )
    }

    /// Approximate control-flow structure of one function: syntactic loops
    /// and ifs over the direct CFG plus the M3 lift, with the approximation
    /// warning.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Snapshot::cfg_of`]. The result
    /// carries `entry` (the canonical function entry) plus `structure`
    /// (`loops`/`ifs` rows with `0x`-hex twins and the top-level
    /// `warning`), and `query_addr` echoing the address the caller
    /// passed. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn structure_of(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .analysis
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let structure = self
            .analysis
            .structure_of(entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let structure = serde_json::to_value(structure).expect("structure serializes");
        let (entry_json, entry_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(serde_json::json!({
            "entry": entry_json, "entry_hex": entry_hex,
            "containing_entry": entry, "containing_entry_hex": entry_hex,
            "query_addr": query_json, "query_addr_hex": query_hex,
            "structure": structure,
        }))
    }

    /// Approximate pseudo-C of one function: one lossy C-like line per IR
    /// row plus the assembled text, with the approximation warning.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Snapshot::cfg_of`]. The top-level
    /// object carries `query_addr` echoing the address the caller passed.
    /// Each line propagates its source IR warning (`None` for mapped rows) and the
    /// resolved import name when the source instruction calls through an
    /// import slot or stub; direct call/branch targets render under their
    /// display name (rename wins over symbol-table and import names, with
    /// a `func@0x...` fallback), data references append their string
    /// preview as `// "..."`, and annotations append as `// ...`. Lines
    /// also carry the additive `target_name`/`comment`/`string` fields.
    /// The top-level `warning` is always
    /// [`PSEUDO_WARNING`](crate::pseudo::PSEUDO_WARNING). Read-only: never
    /// writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn pseudo_of(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .analysis
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let func = self
            .analysis
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let mut pseudo = crate::pseudo::render_function(self.binary.arch, func);
        let by_addr: BTreeMap<u64, &String> = func
            .blocks
            .values()
            .flat_map(|b| &b.insns)
            .filter_map(|i| i.import.as_ref().map(|name| (i.addr, name)))
            .collect();
        for line in &mut pseudo.lines {
            if let Some(name) = by_addr.get(&line.addr) {
                line.import = Some((*name).clone());
            }
        }
        let ctx = self.enrich_ctx();
        let mut rows: BTreeMap<u64, (&Insn, Option<&Insn>)> = BTreeMap::new();
        for block in func.blocks.values() {
            let mut prev: Option<&Insn> = None;
            for insn in &block.insns {
                rows.insert(insn.addr, (insn, prev));
                prev = Some(insn);
            }
        }
        for line in &mut pseudo.lines {
            let Some((insn, prev)) = rows.get(&line.addr) else {
                continue;
            };
            let resolved_mem = prev
                .and_then(|p| resolve_const_pair(p, insn))
                .or(insn.mem_target);
            let ctrl = crate::ir::lift(self.binary.arch, insn)
                .into_iter()
                .find(|r| r.op.is_control())
                .map(|r| (r.op, r.target));
            match ctrl {
                Some((crate::ir::IrOp::Call, Some(t))) => {
                    if let Some(name) = self.target_name_in(&ctx, t, true) {
                        line.text = format!("call {name}();");
                        line.target_name = Some(name);
                    }
                }
                Some((crate::ir::IrOp::Call, None)) => {
                    if let Some(name) = line.import.clone() {
                        line.text = format!("call {name}();");
                    }
                }
                Some((crate::ir::IrOp::Branch, Some(t))) => {
                    if let Some(name) = self.target_name_in(&ctx, t, true) {
                        line.text = format!("goto {name};");
                        line.target_name = Some(name);
                    }
                }
                Some((crate::ir::IrOp::CBranch, Some(t))) => {
                    if let Some(name) = self.target_name_in(&ctx, t, true) {
                        if let Some(pos) = line.text.find("goto 0x")
                            && let Some(rel) = line.text[pos + 5..].find(';')
                        {
                            line.text.replace_range(pos + 5..pos + 5 + rel, &name);
                        }
                        line.target_name = Some(name);
                    }
                }
                _ => {}
            }
            if line.string.is_none()
                && let Some(m) = resolved_mem
            {
                line.string = self.string_preview_in(&ctx, m);
            }
            if line.comment.is_none() {
                line.comment = self.annotation(line.addr).and_then(|a| a.comment.clone());
            }
            if let Some(preview) = line.string.clone() {
                line.text.push_str(&format!(" // \"{preview}\""));
            }
            if let Some(comment) = line.comment.clone() {
                let flat: String = comment
                    .chars()
                    .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
                    .collect();
                line.text.push_str(&format!(" // {flat}"));
            }
        }
        let pseudo = serde_json::to_value(pseudo).expect("pseudo serializes");
        let (entry_json, entry_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(serde_json::json!({
            "entry": entry_json, "entry_hex": entry_hex,
            "containing_entry": entry, "containing_entry_hex": entry_hex,
            "query_addr": query_json, "query_addr_hex": query_hex,
            "pseudo": pseudo,
        }))
    }

    /// Lift `len` bytes at `va` to IR.
    ///
    /// Lifts the valid prefix (see [`Snapshot::disasm_at`]) and reports the
    /// first bad opcode in `error_at` (`None` on a clean range).
    ///
    /// # Errors
    /// Same as [`Snapshot::disasm_at`].
    pub fn ir_at(&self, addr: u64, len: usize) -> Result<serde_json::Value> {
        let partial = self.disasm_at(addr, len)?;
        let lifted = crate::ir::lift_range(self.binary.arch, &partial.insns);
        let (addr_json, addr_hex) = addr_pair(addr);
        Ok(
            serde_json::json!({ "addr": addr_json, "addr_hex": addr_hex, "insns": partial.insns.len(), "ir": lifted, "error_at": partial.error_at }),
        )
    }

    /// Transitive callees of the function containing `addr`, paged.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Snapshot::func_detail`]. `depth`
    /// bounds the walk to that many call edges (direct callees are depth
    /// 1, zero yields an empty page); values past
    /// [`crate::analysis::MAX_CALL_DEPTH`] are [`Error::Invalid`]. Rows
    /// order by entry with the shortest distance in `depth`, and only
    /// the selected page resolves names, so per-page work scales with
    /// the page. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function,
    /// [`Error::Invalid`] when `depth` exceeds the hop cap.
    pub fn callees_page(
        &self,
        addr: u64,
        depth: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Page<CallNode>> {
        let entry = self
            .analysis
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        if depth > crate::analysis::MAX_CALL_DEPTH {
            return Err(Error::Invalid(format!(
                "depth {depth} exceeds {}",
                crate::analysis::MAX_CALL_DEPTH
            )));
        }
        let reached = self.analysis.callees_transitive(entry, depth);
        let total = reached.len();
        let items: Vec<CallNode> = reached
            .into_iter()
            .skip(offset)
            .take(limit.min(MAX_ROWS))
            .map(|(target, d)| CallNode {
                entry: target,
                depth: d,
                name: self.function_name(target),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }

    /// Transitive callers of the function containing `addr`, paged.
    ///
    /// Mirror of [`Snapshot::callees_page`] over incoming callgraph
    /// edges: `addr` snaps to its containing entry, `depth` bounds the
    /// reverse walk (direct callers are depth 1), rows order by entry
    /// with the shortest distance, and only the selected page resolves
    /// names. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function,
    /// [`Error::Invalid`] when `depth` exceeds the hop cap.
    pub fn callers_page(
        &self,
        addr: u64,
        depth: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Page<CallNode>> {
        let entry = self
            .analysis
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        if depth > crate::analysis::MAX_CALL_DEPTH {
            return Err(Error::Invalid(format!(
                "depth {depth} exceeds {}",
                crate::analysis::MAX_CALL_DEPTH
            )));
        }
        let reached = self.analysis.callers_transitive(entry, depth);
        let total = reached.len();
        let items: Vec<CallNode> = reached
            .into_iter()
            .skip(offset)
            .take(limit.min(MAX_ROWS))
            .map(|(target, d)| CallNode {
                entry: target,
                depth: d,
                name: self.function_name(target),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }

    /// Backward slice of `addr`: every instruction that can reach it, paged.
    ///
    /// Bounded reverse walk over xref edges of every kind plus
    /// intra-function CFG predecessors (see
    /// [`Analysis::slice_to`](crate::analysis::Analysis::slice_to)):
    /// `depth` bounds the walk to that many reverse hops (direct
    /// predecessors are depth 1, zero yields an empty page); values
    /// past [`crate::analysis::MAX_SLICE_DEPTH`] are [`Error::Invalid`].
    /// Any mapped address is a valid root (data/string targets lie in no
    /// function); unmapped roots are [`Error::NotFound`]; rows order by
    /// address with the shortest distance in `depth`, and only the
    /// selected page resolves containing functions and names, so per-page
    /// work scales with the page. Read-only: never writes the binary or
    /// the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `depth` exceeds the hop cap.
    /// [`Error::NotFound`] when `addr` is not mapped.
    pub fn slice_page(
        &self,
        addr: u64,
        depth: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Page<SliceNode>> {
        if depth > crate::analysis::MAX_SLICE_DEPTH {
            return Err(Error::Invalid(format!(
                "depth {depth} exceeds {}",
                crate::analysis::MAX_SLICE_DEPTH
            )));
        }
        if self.bytes_at(addr, 1).is_err() {
            return Err(Error::NotFound(format!(
                "slice root {addr:#x} is not mapped"
            )));
        }
        let reached = self.analysis.slice_to(addr, depth);
        let total = reached.len();
        let items: Vec<SliceNode> = reached
            .into_iter()
            .skip(offset)
            .take(limit.min(MAX_ROWS))
            .map(|(addr, d)| {
                let func = self.analysis.containing_function(addr);
                SliceNode {
                    addr,
                    depth: d,
                    name: func.and_then(|e| self.function_name(e)),
                    func,
                }
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }

    /// Machine-readable lift coverage for `arch` plus per-range accounting.
    ///
    /// The arch-level tables come from [`crate::ir::coverage`]; `range`
    /// counts come from actual per-instruction lifts of the valid prefix
    /// (see [`Snapshot::disasm_at`]), so `decoded == lifted + unlifted`
    /// exactly and `unlifted_mnemonics` names the distinct fallback
    /// mnemonics (sorted, capped at [`MAX_COVERAGE_MNEMONICS`]) with their
    /// real warning strings. `error_at` mirrors the disassembler's first
    /// bad opcode (`None` on a clean range). Opens nothing new and never
    /// writes; range caps follow [`Snapshot::bytes_at`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when `arch` differs from the binary's
    /// architecture; same as [`Snapshot::disasm_at`] otherwise.
    pub fn ir_coverage_at(
        &self,
        arch: crate::disasm::Arch,
        addr: u64,
        len: usize,
    ) -> Result<serde_json::Value> {
        if arch != self.binary.arch {
            return Err(Error::Invalid(format!(
                "ir-coverage arch {} does not match binary arch {}",
                crate::db::arch_name(arch),
                crate::db::arch_name(self.binary.arch),
            )));
        }
        let partial = self.disasm_at(addr, len)?;
        let mut lifted = 0usize;
        let mut unlifted = 0usize;
        let mut counts: BTreeMap<&str, (usize, String)> = BTreeMap::new();
        for insn in &partial.insns {
            let rows = crate::ir::lift(arch, insn);
            let warning = rows.iter().find_map(|r| r.warning.clone());
            match warning {
                Some(w) => {
                    unlifted += 1;
                    counts
                        .entry(insn.mnem.as_str())
                        .and_modify(|(n, _)| *n += 1)
                        .or_insert((1, w));
                }
                None => lifted += 1,
            }
        }
        let (truncated, unlifted_mnemonics): (bool, Vec<serde_json::Value>) = {
            let mut rows: Vec<(&str, (usize, String))> = counts.into_iter().collect();
            let truncated = rows.len() > MAX_COVERAGE_MNEMONICS;
            rows.truncate(MAX_COVERAGE_MNEMONICS);
            let values = rows
                .into_iter()
                .map(|(mnemonic, (count, warning))| {
                    serde_json::json!({"mnemonic": mnemonic, "count": count, "warning": warning})
                })
                .collect();
            (truncated, values)
        };
        let mut value =
            serde_json::to_value(crate::ir::coverage(arch)).expect("coverage serializes");
        let (range_addr, range_hex) = addr_pair(addr);
        value["range"] = serde_json::json!({
            "addr": range_addr, "addr_hex": range_hex,
            "decoded": partial.insns.len(), "lifted": lifted, "unlifted": unlifted,
            "unlifted_mnemonics": unlifted_mnemonics, "truncated": truncated,
            "error_at": partial.error_at,
        });
        Ok(value)
    }

    /// Xrefs filtered by endpoint/kind with the pre-page count, in one pass.
    ///
    /// The single call behind the CLI/MCP `xrefs` page envelope: `total` is the
    /// exact match count and `items` the requested page, computed in one
    /// index-narrowed pass instead of separate count and page scans. `limit`
    /// clips to `MAX_ROWS`, as in [`Snapshot::query_xrefs`].
    #[must_use]
    pub fn query_xrefs_page(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<Xref>) {
        self.analysis
            .xrefs_matching_page(to, from, kind, offset, limit.min(MAX_ROWS))
    }

    /// Xrefs filtered by endpoint/kind, paged.
    #[must_use]
    pub fn query_xrefs(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> Vec<Xref> {
        self.query_xrefs_page(to, from, kind, offset, limit).1
    }

    /// Count of xrefs matching the [`Snapshot::query_xrefs`] filters, before
    /// paging. The CLI/MCP `xrefs` page envelope reports this as `total` so
    /// large result sets page without scanning blind.
    #[must_use]
    pub fn count_xrefs(&self, to: Option<u64>, from: Option<u64>, kind: Option<XrefKind>) -> usize {
        self.query_xrefs_page(to, from, kind, 0, 0).0
    }

    /// Xrefs filtered by endpoint/kind with listing context, in one pass.
    ///
    /// The enriched single call behind the CLI/MCP `xrefs` page envelope:
    /// `total` is the exact match count and `items` the requested page of
    /// [`XrefRow`] rows, computed in one index-narrowed pass like
    /// [`Snapshot::query_xrefs_page`]. The listing context (render-time
    /// symbols, imports, strings) builds once per call and every row
    /// reuses the sorted xref storage plus binary searches, so per-page
    /// work scales with the page, never with re-scans. `limit` clips to
    /// `MAX_ROWS`, as in [`Snapshot::query_xrefs`].
    #[must_use]
    pub fn query_xref_rows_page(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<XrefRow>) {
        let (total, rows) =
            self.analysis
                .xrefs_matching_page(to, from, kind, offset, limit.min(MAX_ROWS));
        let ctx = self.enrich_ctx();
        let items = rows
            .into_iter()
            .map(|x| self.enrich_xref(&ctx, x))
            .collect();
        (total, items)
    }

    /// Xrefs filtered by endpoint/kind with listing context, under the protocol-1 envelope.
    ///
    /// Combines [`Snapshot::query_xref_rows_page`] (exact `total`) with the
    /// [`Page`] envelope: `total` is the exact match count and `items`
    /// holds the requested page of [`XrefRow`] rows.
    #[must_use]
    pub fn xref_rows_envelope(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> Page<XrefRow> {
        let (total, rows) = self.query_xref_rows_page(to, from, kind, offset, limit);
        page_envelope(total, offset, limit, rows)
    }

    /// Resolve one xref's listing context: containing function, display
    /// names, and the string preview for string-kind rows.
    ///
    /// Pure read-only lookup over the project; `to_name` reuses the same
    /// rename-over-symbol-over-import resolution as instruction listings
    /// (code targets fall back to `func@0x...`), and `to_string` reuses the
    /// same truncated preview.
    fn enrich_xref(&self, ctx: &EnrichCtx, x: Xref) -> XrefRow {
        let from_func = self.analysis.containing_function(x.from);
        let is_code = matches!(x.kind, XrefKind::Code | XrefKind::InferredCode);
        XrefRow {
            from: x.from,
            to: x.to,
            kind: x.kind,
            from_func,
            from_func_name: from_func.and_then(|e| self.function_name(e)),
            to_name: self.target_name_in(ctx, x.to, is_code),
            to_string: (x.kind == XrefKind::String)
                .then(|| self.string_preview_in(ctx, x.to))
                .flatten(),
        }
    }

    /// Imports plus exports plus symbol-table code addresses for symbol views.
    ///
    /// Ordinal-only imports carry `ordinal` plus `unresolved: true`;
    /// C++ imports/exports/symbols carry `demangled` when [`crate::loader::demangle_cpp`]
    /// recognizes the mangling. Resolved imports carry the call pointer in
    /// `address`/`address_hex`: the `__stubs`/`__auth_stubs` entry on
    /// Mach-O, the IAT slot on PE, the GOT slot on ELF; every other import
    /// row carries null on both sides. `symbols` holds
    /// one `{name, address, address_hex}` row per defined text symbol
    /// (locals included), deduplicated by address; empty for raw blobs
    /// and LE images, which have no symbol tables.
    #[must_use]
    pub fn symbols_json(&self) -> serde_json::Value {
        serde_json::json!({ "imports": self.binary.imports, "exports": self.binary.exports, "symbols": self.binary.symbols })
    }

    /// Section table in file order: name, virtual address, in-memory size,
    /// file offset/size of the raw bytes, Shannon entropy, and permissions.
    ///
    /// `vaddr` is the flat virtual address the loader mapped the section at
    /// (PE: `IMAGE_BASE + RVA`, so `.text` at RVA `0x1000` in a
    /// `0x400000`-based image lives at `0x401000`); `file_off` locates the
    /// section's raw bytes in the file. `entropy` is the Shannon entropy of
    /// the file-backed bytes in bits per byte (0–8; `0.0` for virtual-only
    /// sections): values over ~7.2 with a tiny import table mark a
    /// possibly-packed section. Raw blobs have no table and report
    /// an empty array.
    #[must_use]
    pub fn sections_json(&self) -> serde_json::Value {
        let rows: Vec<serde_json::Value> = self
            .binary
            .sections
            .iter()
            .map(|s| {
                let (vaddr, vaddr_hex) = addr_pair(s.vaddr);
                serde_json::json!({
                    "name": s.name, "vaddr": vaddr, "vaddr_hex": vaddr_hex, "size": s.size,
                    "file_off": s.file_off, "file_size": s.file_size,
                    "entropy": s.entropy(),
                    "readable": s.readable, "writable": s.writable,
                    "executable": s.executable,
                })
            })
            .collect();
        serde_json::Value::Array(rows)
    }

    /// Extracted strings, filtered then paged (the `strings` command query).
    ///
    /// See [`Analysis::strings_page_filtered`] for the filter semantics:
    /// executable-memory hits are hidden unless the filter opts back in.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn query_strings(&self, filter: &StringsFilter) -> Result<Vec<StringHit>> {
        Ok(self
            .query_strings_rows(filter, false)?
            .into_iter()
            .map(|r| r.hit)
            .collect())
    }

    /// Extracted strings with an optional referencing-instruction list.
    ///
    /// Same filter semantics as [`Snapshot::query_strings`]; with
    /// `with_xrefs` every row additionally carries the [`StringXref`]s
    /// pointing at its start (bounded at [`MAX_STRING_XREFS`] per row, in
    /// `(from, kind)` order), so agents skip the `strings` then
    /// `xrefs --to --kind string` round-trip. The reverse index builds once
    /// on first use and every row reuses it. Without the flag rows carry
    /// no list and serialize exactly like [`StringHit`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn query_strings_rows(
        &self,
        filter: &StringsFilter,
        with_xrefs: bool,
    ) -> Result<Vec<StringRow>> {
        let hits = self.analysis.strings_page_filtered(filter)?;
        if !with_xrefs {
            return Ok(hits.into_iter().map(StringRow::plain).collect());
        }
        Ok(hits.into_iter().map(|hit| self.string_row(hit)).collect())
    }

    /// Extracted strings with optional xref context, under the protocol-1 envelope.
    ///
    /// Combines [`Snapshot::query_strings_envelope`] (exact `total`) with
    /// [`Snapshot::query_strings_rows`] (optional per-row `xrefs`): `total`
    /// is the exact filtered count and `items` holds the requested page of
    /// [`StringRow`] rows. When `with_xrefs` is false, items serialize
    /// exactly like [`StringHit`] rows.
    ///
    /// # Errors
    /// Same as [`Snapshot::query_strings`].
    pub fn query_strings_rows_envelope(
        &self,
        filter: &StringsFilter,
        with_xrefs: bool,
    ) -> Result<Page<StringRow>> {
        let total = self.analysis.strings_count_filtered(filter)?;
        let items = self.query_strings_rows(filter, with_xrefs)?;
        Ok(page_envelope(total, filter.start, filter.limit, items))
    }

    /// One string row with its bounded reference list, if any.
    ///
    /// References are the [`XrefKind::String`] xrefs pointing at the hit's
    /// start (the same rows `xrefs --to <addr> --kind string` reports),
    /// each resolved to its containing function and rename-resolved name.
    /// Hits with no virtual address (whole-file scans) carry an empty list.
    fn string_row(&self, hit: StringHit) -> StringRow {
        let refs = hit.vaddr.map_or_else(Vec::new, |v| {
            self.analysis
                .xrefs_to(v)
                .into_iter()
                .filter(|x| x.kind == XrefKind::String)
                .take(MAX_STRING_XREFS)
                .map(|x| {
                    let from_func = self.analysis.containing_function(x.from);
                    StringXref {
                        from: x.from,
                        kind: x.kind,
                        from_func,
                        from_func_name: from_func.and_then(|e| self.function_name(e)),
                    }
                })
                .collect()
        });
        StringRow {
            hit,
            xrefs: Some(refs),
        }
    }

    /// Extracted strings, filtered then paged under the protocol-1 envelope.
    ///
    /// Default `strings` output on the CLI and MCP surfaces: `total` is
    /// the exact filtered count and `items` holds the requested page. The
    /// [`Snapshot::query_strings`] bare array is unchanged.
    ///
    /// # Errors
    /// Same as [`Snapshot::query_strings`].
    pub fn query_strings_envelope(&self, filter: &StringsFilter) -> Result<Page<StringHit>> {
        let total = self.analysis.strings_count_filtered(filter)?;
        let items = self.analysis.strings_page_filtered(filter)?;
        Ok(page_envelope(total, filter.start, filter.limit, items))
    }

    /// Decoded-view strings: `strings --decode` over an in-memory transform.
    ///
    /// Re-extracts over a per-segment decoded copy (see
    /// [`Analysis::strings_decoded_view`]) with the same filter semantics
    /// as [`Snapshot::query_strings`]: single-byte XOR/add/rot- and rolling
    /// multi-byte XOR-obfuscated text shows up with its original offsets
    /// and addresses, and `base64` reports base64 blobs' plaintext.
    /// Strictly read-only: the binary and the sidecar are never written.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn query_strings_decoded(
        &self,
        filter: &StringsFilter,
        decode: crate::loader::strings::DecodeSpec,
    ) -> Result<Vec<StringHit>> {
        Ok(self
            .query_strings_decoded_rows(filter, decode, false)?
            .into_iter()
            .map(|r| r.hit)
            .collect())
    }

    /// Decoded-view strings with an optional referencing-instruction list.
    ///
    /// Same rows as [`Snapshot::query_strings_decoded`] (re-extracted over
    /// the in-memory transform with original offsets) plus the same bounded
    /// [`StringXref`] list as [`Snapshot::query_strings_rows`] when
    /// `with_xrefs` is set: references resolve against the original xref
    /// set, which shares the decoded hits' virtual addresses.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn query_strings_decoded_rows(
        &self,
        filter: &StringsFilter,
        decode: crate::loader::strings::DecodeSpec,
        with_xrefs: bool,
    ) -> Result<Vec<StringRow>> {
        let hits = self
            .analysis
            .strings_decoded_view(&self.binary, filter, decode)?;
        if !with_xrefs {
            return Ok(hits.into_iter().map(StringRow::plain).collect());
        }
        Ok(hits.into_iter().map(|hit| self.string_row(hit)).collect())
    }

    /// Decoded-view strings with optional xref context, under the protocol-1 envelope.
    ///
    /// Combines [`Snapshot::query_strings_decoded_envelope`] (exact `total`)
    /// with [`Snapshot::query_strings_decoded_rows`] (optional per-row
    /// `xrefs`). When `with_xrefs` is false, items serialize exactly like
    /// decoded [`StringHit`] rows.
    ///
    /// # Errors
    /// Same as [`Snapshot::query_strings_decoded`].
    pub fn query_strings_decoded_rows_envelope(
        &self,
        filter: &StringsFilter,
        decode: crate::loader::strings::DecodeSpec,
        with_xrefs: bool,
    ) -> Result<Page<StringRow>> {
        let total = self
            .analysis
            .strings_decoded_count(&self.binary, filter, decode.clone())?;
        let items = self.query_strings_decoded_rows(filter, decode, with_xrefs)?;
        Ok(page_envelope(total, filter.start, filter.limit, items))
    }

    /// Decoded-view strings under the protocol-1 envelope.
    ///
    /// Same envelope as [`Snapshot::query_strings_envelope`] over the
    /// in-memory decoded view (see [`Snapshot::query_strings_decoded`]).
    ///
    /// # Errors
    /// Same as [`Snapshot::query_strings_decoded`].
    pub fn query_strings_decoded_envelope(
        &self,
        filter: &StringsFilter,
        decode: crate::loader::strings::DecodeSpec,
    ) -> Result<Page<StringHit>> {
        let total = self
            .analysis
            .strings_decoded_count(&self.binary, filter, decode.clone())?;
        let items = self
            .analysis
            .strings_decoded_view(&self.binary, filter, decode)?;
        Ok(page_envelope(total, filter.start, filter.limit, items))
    }

    /// Recovered stack-constructed strings: runs of
    /// `mov [rsp/rbp+off], imm` within one block, reassembled with
    /// function and address (see [`crate::stackstrings::recover`]).
    /// A separate surface from [`Snapshot::query_strings`]: read-only,
    /// never writes the binary or the sidecar.
    #[must_use]
    pub fn stack_strings(&self) -> Vec<crate::stackstrings::StackString> {
        crate::stackstrings::recover(&self.analysis)
    }

    /// Recovered stack-constructed strings, paged under the protocol-1 envelope; read-only.
    ///
    /// Same rows as [`Snapshot::stack_strings`], with `total` the full
    /// recovery count and `items` the requested page. Never writes the
    /// binary or the sidecar.
    #[must_use]
    pub fn stack_strings_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Page<crate::stackstrings::StackString> {
        let all = crate::stackstrings::recover(&self.analysis);
        let total = all.len();
        let items: Vec<crate::stackstrings::StackString> = all
            .into_iter()
            .skip(offset)
            .take(limit.min(MAX_ROWS))
            .collect();
        page_envelope(total, offset, limit, items)
    }

    /// Search mapped file bytes for a literal/wildcard pattern, paged.
    ///
    /// `pattern` is whitespace-separated full-byte tokens, each two hex
    /// digits or a `??` wildcard (see [`BytePattern::parse`]). `section`
    /// keeps matches fully inside a file-backed section of that exact name;
    /// `range` is half-open `[lo, hi)` over match VAs. Rows order by virtual
    /// address with overlapping matches included, under the protocol-1
    /// [`Page`] envelope; `total` is exact and may require a full bounded
    /// scan. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] on malformed/overlong patterns and empty ranges,
    /// [`Error::NotFound`] when `section` names no section,
    /// [`Error::Limit`] past the per-request scan budget.
    pub fn search_bytes(
        &self,
        pattern: &str,
        section: Option<&str>,
        range: Option<(u64, u64)>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<ByteMatch>> {
        let parsed = BytePattern::parse(pattern)?;
        let (total, items) = crate::search::run(
            &self.binary,
            &parsed,
            section,
            range,
            offset,
            limit.min(MAX_ROWS),
        )?;
        Ok(page_envelope(total, offset, limit, items))
    }

    /// Scan mapped bytes for known crypto constants, paged.
    ///
    /// Runs the static [`crate::crypto::CRYPTO_CONSTS`] table (AES
    /// S-box/T-table, SHA-1/256 round constants, MD5/CRC-32 tables,
    /// `expand 32-byte k`, Blowfish P-array, TEA delta, in LE/BE word
    /// orders) through the same bounded scan as [`Snapshot::search_bytes`].
    /// `name` keeps one constant (e.g. `aes-sbox`); `section` keeps matches
    /// fully inside a file-backed section of that exact name. Rows order by
    /// `(addr, name)` under the protocol-1 [`Page`] envelope; `total` is
    /// exact. Each row's `xrefs_count` counts analysis xrefs (any kind) to
    /// its address, so unreferenced short hits (notably `tea-delta`) read
    /// as indicative only. Read-only: never writes the binary or the
    /// sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `name` matches no table entry or `section`
    /// names no section, [`Error::Limit`] past the per-pattern scan budget.
    pub fn crypto_scan(
        &self,
        name: Option<&str>,
        section: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<crate::crypto::CryptoHit>> {
        let matched = crate::crypto::scan(&self.binary, name, section)?;
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(limit.min(MAX_ROWS))
            .map(|(name, m)| crate::crypto::CryptoHit {
                addr: m.addr,
                name,
                file_off: m.file_off,
                section: m.section,
                len: m.len,
                xrefs_count: self.count_xrefs(Some(m.addr), None, None),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }

    /// Scan mapped bytes with user-supplied YARA rules, paged.
    ///
    /// Rules come from the user path (never fetched from the network) and
    /// are compiled per call; each mapped segment's file-backed bytes are
    /// scanned separately so gaps and BSS never bridge. `rule` keeps one
    /// rule identifier, `section` keeps matches whose start lies in that
    /// file-backed section. Rows order by `(addr, rule, pattern)` under
    /// the protocol-1 [`Page`] envelope; `total` is exact. Each row maps
    /// the match offset to its virtual address plus the covering section
    /// and containing function. Read-only: never writes the binary or the
    /// sidecar.
    ///
    /// Without the `yara` cargo feature this is
    /// [`Error::Unsupported`]: rebuild with `--features yara`.
    ///
    /// # Errors
    /// [`Error::NotFound`] when the rules path is missing, when `rule`
    /// matches no compiled rule, or when `section` names no section,
    /// [`Error::Invalid`] on malformed rules or a failed scan,
    /// [`Error::Limit`] past the rules-file or hit budget,
    /// [`Error::Unsupported`] without the `yara` feature.
    pub fn scan_yara(
        &self,
        rules: &Path,
        rule: Option<&str>,
        section: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<crate::yara::YaraHit>> {
        if let Some(name) = section
            && !self.binary.sections.iter().any(|s| s.name == name)
        {
            return Err(Error::NotFound(format!("no section {name:?}")));
        }
        let text = crate::yara::read_rules_file(rules)?;
        let raw = crate::yara::collect_raw(&self.binary, &text, rule)?;
        let total = if section.is_none() {
            raw.len()
        } else {
            raw.iter()
                .filter(|m| crate::yara::section_of(m.addr, &self.binary).as_deref() == section)
                .count()
        };
        let items = raw
            .into_iter()
            .filter(|m| {
                section.is_none_or(|want| {
                    crate::yara::section_of(m.addr, &self.binary).as_deref() == Some(want)
                })
            })
            .skip(offset)
            .take(limit.min(MAX_ROWS))
            .map(|m| {
                let func = self.analysis.containing_function(m.addr);
                crate::yara::YaraHit {
                    rule: m.rule,
                    pattern: m.pattern,
                    addr: m.addr,
                    file_off: crate::yara::file_off_of(m.addr, &self.binary),
                    section: crate::yara::section_of(m.addr, &self.binary),
                    len: m.len,
                    func,
                    func_name: func.and_then(|e| self.function_name(e)),
                }
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }

    /// Diagnostics filtered by kind and containing function, under the
    /// protocol-1 [`Page`] envelope.
    ///
    /// Filtering precedes paging (see
    /// [`Analysis::diagnostics_matching`](crate::analysis::Analysis::diagnostics_matching)):
    /// `total` is the filtered count and only the selected page is
    /// materialized into rows. `func` may be any address inside a
    /// function; it snaps to the containing entry exactly like
    /// [`Snapshot::func_detail`]. Read-only: never writes the binary or
    /// the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `func` lies in no function.
    pub fn query_diagnostics(
        &self,
        kind: Option<DiagnosticKind>,
        func: Option<u64>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<DiagnosticRow>> {
        let entry = func
            .map(|a| {
                self.analysis
                    .containing_function(a)
                    .ok_or_else(|| Error::NotFound(format!("function {a:#x}")))
            })
            .transpose()?;
        let matched = self.analysis.diagnostics_matching(kind, entry);
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(limit.min(MAX_ROWS))
            .map(|d| DiagnosticRow {
                kind: d.kind,
                addr: d.addr,
                func: self.analysis.containing_function(d.addr),
                detail: diagnostic_detail(d.kind).to_string(),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }

    /// Current annotation at `addr`.
    #[must_use]
    pub fn annotation_json(&self, addr: u64) -> serde_json::Value {
        let (addr_json, addr_hex) = addr_pair(addr);
        match self.annotation(addr) {
            Some(a) => {
                serde_json::json!({ "addr": addr_json, "addr_hex": addr_hex, "name": a.name, "comment": a.comment })
            }
            None => {
                serde_json::json!({ "addr": addr_json, "addr_hex": addr_hex, "name": null, "comment": null })
            }
        }
    }

    /// FLIRT-like library hints: corpus signature matches over each
    /// function's leading bytes, under the protocol-1 [`Page`] envelope.
    ///
    /// Filtering precedes paging: `addr` snaps to its containing entry
    /// exactly like [`Snapshot::func_detail`] and keeps only that function's
    /// hints (`total` is the filtered count); `None` lists every hint
    /// ordered by entry. Suggested names stay hints: this never renames,
    /// comments, or otherwise writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn query_flirt_hints(
        &self,
        addr: Option<u64>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<FlirtHint>> {
        self.query_flirt_hints_with(addr, offset, limit, &[])
    }

    /// [`Snapshot::query_flirt_hints`] plus `extra` user signatures (see
    /// [`crate::flirt::load_signature_file`): builtin hints come first
    /// per function (longest first), then user matches (longest first).
    ///
    /// Read-only like the base query: user files never reach the binary
    /// or the sidecar.
    ///
    /// # Errors
    /// Same as [`Snapshot::query_flirt_hints`].
    pub fn query_flirt_hints_with(
        &self,
        addr: Option<u64>,
        offset: usize,
        limit: usize,
        extra: &[crate::flirt::RuntimeSignature],
    ) -> Result<Page<FlirtHint>> {
        let entry = addr
            .map(|a| {
                self.analysis
                    .containing_function(a)
                    .ok_or_else(|| Error::NotFound(format!("function {a:#x}")))
            })
            .transpose()?;
        let matched: Vec<FlirtHint> = match entry {
            Some(e) => {
                let func = self
                    .analysis
                    .functions
                    .get(&e)
                    .ok_or_else(|| Error::NotFound(format!("function {e:#x}")))?;
                crate::flirt::hints_for_function_with(self.analysis.arch, func, extra)
            }
            None => crate::flirt::hints_for_analysis_with(&self.analysis, extra),
        };
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(limit.min(MAX_ROWS))
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }

    /// Emit a JSON signature document for the project's named functions
    /// (see [`crate::flirt::SignatureFile`]): the `sig-gen` output that
    /// `--sigs` reads back.
    ///
    /// Each rename-resolved named function contributes its masked
    /// leading bytes ([`crate::flirt::generate_for_function`]); unnamed,
    /// too-short, or too-masked functions are skipped, and identical
    /// `(arch, bytes)` shapes keep only the lowest entry's name.
    /// Read-only: never writes the binary or the sidecar.
    #[must_use]
    pub fn generate_signatures(&self) -> crate::flirt::SignatureFile {
        let is_mapped = |va: u64| {
            self.binary
                .segments
                .iter()
                .any(|g| va >= g.vaddr && va.saturating_sub(g.vaddr) < g.mem_size)
        };
        let mut seen = HashSet::new();
        let mut signatures = Vec::new();
        for (entry, func) in &self.analysis.functions {
            let Some(name) = self.function_name(*entry) else {
                continue;
            };
            let arch = func.decode_arch.unwrap_or(self.analysis.arch);
            let Some(row) = crate::flirt::generate_for_function(arch, func, &name, is_mapped)
            else {
                continue;
            };
            if seen.insert((row.arch.clone(), row.bytes.clone())) {
                signatures.push(row);
            }
        }
        crate::flirt::SignatureFile {
            version: crate::flirt::SIGNATURE_FILE_VERSION,
            signatures,
        }
    }

    /// Recover Go functions from the `pclntab` table (see
    /// [`crate::gopclntab::recover`]): linker names plus exact
    /// `[entry, end)` ranges, in functab order.
    ///
    /// Empty when no table is located (not a Go binary); only a
    /// located-but-corrupt table errors. Read-only: never writes the
    /// binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] on a corrupt located table,
    /// [`Error::Unsupported`] on a big-endian table.
    pub fn go_funcs(&self) -> Result<Vec<crate::gopclntab::GoFunc>> {
        crate::gopclntab::recover(&self.binary)
    }

    /// Recovered Go functions, paged under the protocol-1 envelope; read-only.
    ///
    /// Same rows as [`Snapshot::go_funcs`], with `total` the full table
    /// count and `items` the requested page. Never writes the binary or
    /// the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] on a corrupt located table,
    /// [`Error::Unsupported`] on a big-endian table.
    pub fn go_funcs_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Page<crate::gopclntab::GoFunc>> {
        let all = crate::gopclntab::recover(&self.binary)?;
        let total = all.len();
        let items: Vec<crate::gopclntab::GoFunc> = all
            .into_iter()
            .skip(offset)
            .take(limit.min(MAX_ROWS))
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
}

/// Sealed backend for read-only queries: [`Snapshot`] and [`LoaderSnapshot`].
///
/// The seal keeps the set of sources closed: downstream code (notably the
/// query view) is written once against this trait instead of twice against
/// each struct, and no downstream crate can add a source with different
/// identity semantics.
mod sealed {
    pub trait Sealed {}
}

/// Read-only data source shared by [`Snapshot`] and [`LoaderSnapshot`].
///
/// Every method borrows already-open state; loading or verifying bytes is
/// the opener's job, not the reader's.
pub trait Source: sealed::Sealed {
    /// Mapped binary this source was opened over.
    fn binary(&self) -> &LoadedBinary;
    /// Stored string hits (ASCII/UTF/UTF-8 runs extracted at open).
    fn strings(&self) -> &[StringHit];
    /// Rename/comment rows keyed by address.
    fn annotations(&self) -> &BTreeMap<u64, Annotation>;
    /// Function seed rows keyed by address.
    fn func_seeds(&self) -> &BTreeMap<u64, crate::db::FuncSeed>;
    /// Analyzed binary path (context only).
    fn path(&self) -> &Path;
    /// Sidecar DB path (context only).
    fn db_path(&self) -> &Path;
    /// Content hash gating the snapshot cache.
    fn content_hash(&self) -> u64;
    /// Binary size in bytes, gating the snapshot cache.
    fn size(&self) -> u64;
    /// Loader mapping this source was opened with.
    fn mapping(&self) -> &db::StoredMapping;
    /// Wide content digest, computed on first use.
    ///
    /// # Errors
    /// [`Error::Io`] when the binary cannot be re-read.
    fn ensure_sha256(&self) -> Result<&str>;
}

impl sealed::Sealed for Snapshot {}
impl sealed::Sealed for LoaderSnapshot {}

impl Source for Snapshot {
    fn binary(&self) -> &LoadedBinary {
        &self.binary
    }
    fn strings(&self) -> &[StringHit] {
        // Full opens keep extracted strings on the analysis.
        self.analysis.strings.as_slice()
    }
    fn annotations(&self) -> &BTreeMap<u64, Annotation> {
        &self.annotations
    }
    fn func_seeds(&self) -> &BTreeMap<u64, crate::db::FuncSeed> {
        &self.func_seeds
    }
    fn path(&self) -> &Path {
        &self.path
    }
    fn db_path(&self) -> &Path {
        &self.db_path
    }
    fn content_hash(&self) -> u64 {
        self.content_hash
    }
    fn size(&self) -> u64 {
        self.size
    }
    fn mapping(&self) -> &db::StoredMapping {
        &self.mapping
    }
    fn ensure_sha256(&self) -> Result<&str> {
        self.ensure_sha256()
    }
}

impl Source for LoaderSnapshot {
    fn binary(&self) -> &LoadedBinary {
        &self.binary
    }
    fn strings(&self) -> &[StringHit] {
        &self.strings
    }
    fn annotations(&self) -> &BTreeMap<u64, Annotation> {
        &self.annotations
    }
    fn func_seeds(&self) -> &BTreeMap<u64, crate::db::FuncSeed> {
        &self.func_seeds
    }
    fn path(&self) -> &Path {
        &self.path
    }
    fn db_path(&self) -> &Path {
        &self.db_path
    }
    fn content_hash(&self) -> u64 {
        self.content_hash
    }
    fn size(&self) -> u64 {
        self.size
    }
    fn mapping(&self) -> &db::StoredMapping {
        &self.mapping
    }
    fn ensure_sha256(&self) -> Result<&str> {
        // Cache-hit opens confirm the digest up front (see
        // `crate::Project::open_loader_only`), so this never re-reads.
        Ok(&self.content_sha256)
    }
}

/// Cache-hit view for loader-only commands: binary plus stored snapshot
/// rows, without re-decoding a single instruction.
///
/// Built by [`crate::Project::open_loader_only`] only when the sidecar holds a
/// matching snapshot (content hash plus SHA-256 and size, loader mapping,
/// and analysis revision already verified equal). Outcome counts come from
/// the stored layouts instead of a rebuilt
/// [`crate::analysis::Analysis`]: one persisted instruction
/// boundary replays to exactly one instruction (any mismatch is snapshot
/// corruption), and xrefs, strings, and diagnostics replay verbatim, so the
/// counts equal a full open's. Only the sidecar is ever read; like
/// [`crate::Project`], this never writes the analyzed binary.
#[derive(Debug)]
pub struct LoaderSnapshot {
    // Built by `crate::Project::open_loader_only`; fields stay crate-visible for that path.
    pub(crate) path: PathBuf,
    pub(crate) db_path: PathBuf,
    pub(crate) content_hash: u64,
    pub(crate) content_sha256: String,
    pub(crate) size: u64,
    pub(crate) binary: LoadedBinary,
    pub(crate) summary: AnalysisSummary,
    pub(crate) diagnostics: usize,
    pub(crate) diagnostics_truncated: bool,
    pub(crate) diagnostics_omitted: usize,
    pub(crate) inferred_truncated: bool,
    pub(crate) inferred_omitted: usize,
    pub(crate) strings: Vec<StringHit>,
    pub(crate) annotations: BTreeMap<u64, Annotation>,
    pub(crate) func_seeds: BTreeMap<u64, crate::db::FuncSeed>,
    pub(crate) mapping: db::StoredMapping,
}

impl LoaderSnapshot {
    /// Whether the sidecar already holds this exact snapshot.
    ///
    /// Always true: a [`LoaderSnapshot`] only exists for a cache hit, so
    /// `load` skips its `save` exactly like a fresh full open.
    #[must_use]
    pub fn snapshot_fresh(&self) -> bool {
        true
    }

    /// Agent-facing summary; always JSON-serializable.
    ///
    /// Same document as [`Snapshot::project_info`]: counts come from the
    /// stored snapshot rows instead of a rebuilt analysis.
    #[must_use]
    pub fn project_info(&self) -> ProjectInfo {
        let s = &self.summary;
        let (mode, base) = match &self.mapping {
            db::StoredMapping::Auto => ("auto".to_string(), None),
            db::StoredMapping::Explicit { base, .. } => ("raw".to_string(), Some(*base)),
            db::StoredMapping::Fat { .. } => ("fat".to_string(), None),
        };
        ProjectInfo {
            binary: self.path.display().to_string(),
            db_path: self.db_path.display().to_string(),
            version: version().to_string(),
            protocol: WIRE_PROTOCOL,
            mode,
            base,
            arch: db::arch_name(self.binary.arch).to_string(),
            format: db::format_name(self.binary.format).to_string(),
            entry: self.binary.entry,
            content_hash: self.content_hash,
            size: self.size,
            supported: true,
            reason: None,
            functions: s.functions,
            blocks: s.blocks,
            insns: s.insns,
            xrefs: s.xrefs,
            strings: s.strings,
            annotations: self.annotations.values().filter(|a| !a.is_empty()).count(),
            diagnostics: self.diagnostics,
            diagnostics_truncated: self.diagnostics_truncated,
            diagnostics_omitted: self.diagnostics_omitted,
            inferred_truncated: self.inferred_truncated,
            inferred_omitted: self.inferred_omitted,
            analysis_revision: crate::analysis::ANALYSIS_REVISION,
            debug_funcs: self.binary.debug_funcs.len(),
        }
    }

    /// Storage stats for the project: binary size plus sidecar DB size
    /// and the same analysis counts as [`LoaderSnapshot::project_info`].
    ///
    /// Same document as [`Snapshot::stats_json`]: `db_size` is `0` when no
    /// sidecar exists yet. A loader-only open only exists for a cache hit,
    /// so no stale annotations were dropped.
    ///
    /// # Errors
    /// [`Error::Storage`] when the sidecar exists but cannot be statted.
    pub fn stats_json(&self) -> Result<serde_json::Value> {
        let s = &self.summary;
        let db_size = db::db_file_size(&self.db_path)?;
        let (mode, (base, base_hex)) = match &self.mapping {
            db::StoredMapping::Auto => ("auto".to_string(), crate::opt_addr_pair(None)),
            db::StoredMapping::Explicit { base, .. } => {
                ("raw".to_string(), crate::opt_addr_pair(Some(*base)))
            }
            db::StoredMapping::Fat { .. } => ("fat".to_string(), crate::opt_addr_pair(None)),
        };
        let (entry, entry_hex) = crate::opt_addr_pair(self.binary.entry);
        Ok(serde_json::json!({
            "binary": self.path.display().to_string(),
            "db_path": self.db_path.display().to_string(),
            "version": version(),
            "protocol": WIRE_PROTOCOL,
            "mode": mode,
            "base": base,
            "base_hex": base_hex,
            "arch": db::arch_name(self.binary.arch),
            "format": db::format_name(self.binary.format),
            "entry": entry,
            "entry_hex": entry_hex,
            "content_hash": self.content_hash,
            "content_hash_hex": crate::addr_hex(self.content_hash),
            "content_sha256": self.content_sha256,
            "size": self.size,
            "db_size": db_size,
            "functions": s.functions,
            "blocks": s.blocks,
            "insns": s.insns,
            "xrefs": s.xrefs,
            "strings": s.strings,
            "annotations": self.annotations.values().filter(|a| !a.is_empty()).count(),
            "annotations_dropped": 0,
            "stale_warning": serde_json::Value::Null,
            "diagnostics": self.diagnostics,
            "diagnostics_truncated": self.diagnostics_truncated,
            "diagnostics_omitted": self.diagnostics_omitted,
            "inferred_truncated": self.inferred_truncated,
            "inferred_omitted": self.inferred_omitted,
            "analysis_revision": crate::analysis::ANALYSIS_REVISION,
            "debug_funcs": self.binary.debug_funcs.len(),
        }))
    }

    /// On-demand header metadata: triage staples plus file hashes.
    ///
    /// Same document as [`Snapshot::headers_json`]: re-reads the binary file
    /// and parses its container headers, computed on demand and never
    /// persisted.
    ///
    /// # Errors
    /// [`Error::Storage`] when the binary cannot be re-read, [`Error::Limit`]
    /// past the input budget (see [`crate::loader::MAX_INPUT_BYTES`]).
    pub fn headers_json(&self) -> Result<serde_json::Value> {
        let bytes = read_input_bytes(&self.path)?;
        Ok(crate::headers::headers_of(
            &bytes,
            &self.binary,
            &self.content_sha256,
        ))
    }

    /// Imports plus exports plus symbol-table code addresses for symbol views.
    ///
    /// Same document as [`Snapshot::symbols_json`]: straight from the loader,
    /// no analysis involved.
    #[must_use]
    pub fn symbols_json(&self) -> serde_json::Value {
        serde_json::json!({ "imports": self.binary.imports, "exports": self.binary.exports, "symbols": self.binary.symbols })
    }

    /// Section table in file order: name, virtual address, in-memory size,
    /// file offset/size of the raw bytes, Shannon entropy, and permissions.
    ///
    /// Same rows as [`Snapshot::sections_json`]: straight from the loader,
    /// no analysis involved. Raw blobs have no table and report an empty
    /// array.
    #[must_use]
    pub fn sections_json(&self) -> serde_json::Value {
        let rows: Vec<serde_json::Value> = self
            .binary
            .sections
            .iter()
            .map(|s| {
                let (vaddr, vaddr_hex) = addr_pair(s.vaddr);
                serde_json::json!({
                    "name": s.name, "vaddr": vaddr, "vaddr_hex": vaddr_hex, "size": s.size,
                    "file_off": s.file_off, "file_size": s.file_size,
                    "entropy": s.entropy(),
                    "readable": s.readable, "writable": s.writable,
                    "executable": s.executable,
                })
            })
            .collect();
        serde_json::Value::Array(rows)
    }

    /// Raw byte range at `va` with VA/file provenance and a typed view.
    ///
    /// Same result as [`Snapshot::bytes_view`]: validated through the shared
    /// range helper (same 1 MiB cap, zero-padded BSS tails, unmapped ranges
    /// are [`Error::NotFound`]). Read-only: never writes the binary or the
    /// sidecar.
    ///
    /// # Errors
    /// Same as [`Snapshot::bytes_view`].
    pub fn bytes_view(
        &self,
        va: u64,
        len: usize,
        as_: BytesAs,
        endian: BytesEndian,
    ) -> Result<BytesView> {
        bytes_view_of(&self.binary, va, len, as_, endian)
    }

    /// Raw byte range with the struct layout stored at `hint_addr` rendered
    /// over it.
    ///
    /// Same result as [`Snapshot::bytes_view_as_type`]: the range reads
    /// through the shared helper (same 1 MiB cap, zero-padded BSS tails,
    /// unmapped ranges are [`Error::NotFound`]). Read-only: never writes
    /// the binary or the sidecar.
    ///
    /// # Errors
    /// Same as [`Snapshot::bytes_view_as_type`].
    pub fn bytes_view_as_type(
        &self,
        va: u64,
        len: usize,
        as_: BytesAs,
        endian: BytesEndian,
        hint_addr: u64,
    ) -> Result<serde_json::Value> {
        bytes_view_as_type_of(
            &self.binary,
            &self.annotations,
            va,
            len,
            as_,
            endian,
            hint_addr,
        )
    }

    /// Search mapped file bytes for a literal/wildcard pattern, paged.
    ///
    /// Same page as [`Snapshot::search_bytes`]: `pattern` is
    /// whitespace-separated full-byte tokens, each two hex digits or a `??`
    /// wildcard. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] on malformed/overlong patterns and empty ranges,
    /// [`Error::NotFound`] when `section` names no section,
    /// [`Error::Limit`] past the per-request scan budget.
    pub fn search_bytes(
        &self,
        pattern: &str,
        section: Option<&str>,
        range: Option<(u64, u64)>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<ByteMatch>> {
        let parsed = BytePattern::parse(pattern)?;
        let (total, items) = crate::search::run(
            &self.binary,
            &parsed,
            section,
            range,
            offset,
            limit.min(MAX_ROWS),
        )?;
        Ok(page_envelope(total, offset, limit, items))
    }

    /// Extracted strings, filtered then paged (the `strings` command query).
    ///
    /// Same rows as [`Snapshot::query_strings`]: the stored snapshot rows
    /// through the shared filter, no decoded analysis involved.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn query_strings(&self, filter: &StringsFilter) -> Result<Vec<StringHit>> {
        crate::analysis::filter_string_hits(&self.strings, filter)
    }

    /// Extracted strings, filtered then paged under the protocol-1 envelope.
    ///
    /// Same page as [`Snapshot::query_strings_envelope`]: `total` is the
    /// exact filtered count and `items` holds the requested page.
    ///
    /// # Errors
    /// Same as [`LoaderSnapshot::query_strings`].
    pub fn query_strings_envelope(&self, filter: &StringsFilter) -> Result<Page<StringHit>> {
        let total = crate::analysis::count_string_hits(&self.strings, filter)?;
        let items = crate::analysis::filter_string_hits(&self.strings, filter)?;
        Ok(page_envelope(total, filter.start, filter.limit, items))
    }

    /// Decoded-view strings: `strings --decode` over an in-memory transform.
    ///
    /// Same rows as [`Snapshot::query_strings_decoded`]: re-extracted over a
    /// per-segment decoded copy, strictly read-only.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn query_strings_decoded(
        &self,
        filter: &StringsFilter,
        decode: crate::loader::strings::DecodeSpec,
    ) -> Result<Vec<StringHit>> {
        let hits = crate::analysis::decoded_string_hits(&self.binary, decode);
        crate::analysis::filter_string_hits(&hits, filter)
    }

    /// Decoded-view strings under the protocol-1 envelope.
    ///
    /// Same page as [`Snapshot::query_strings_decoded_envelope`].
    ///
    /// # Errors
    /// Same as [`LoaderSnapshot::query_strings_decoded`].
    pub fn query_strings_decoded_envelope(
        &self,
        filter: &StringsFilter,
        decode: crate::loader::strings::DecodeSpec,
    ) -> Result<Page<StringHit>> {
        let hits = crate::analysis::decoded_string_hits(&self.binary, decode);
        let total = crate::analysis::count_string_hits(&hits, filter)?;
        let items = crate::analysis::filter_string_hits(&hits, filter)?;
        Ok(page_envelope(total, filter.start, filter.limit, items))
    }

    /// Export renames, comments, and function seeds as a portable JSON
    /// interchange document.
    ///
    /// Same document as [`Snapshot::export_annotations`]: strictly read-only,
    /// no sidecar is created or modified.
    ///
    /// # Errors
    /// [`Error::Limit`] past annotation, seed, or document budgets,
    /// [`Error::Storage`] on encoding failure.
    pub fn export_annotations(&self) -> Result<String> {
        crate::annotations::build_document(
            &self.content_sha256,
            self.size,
            &self.mapping,
            &self.annotations,
            &self.func_seeds,
        )
    }
}
