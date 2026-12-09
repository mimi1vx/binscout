//! Owned analysis snapshot: binary plus its cached analysis and annotations.
//!
//! [`Snapshot`] holds every open's shared state (identity, mapping, analysis,
//! annotations, seeds) and serves all reads and writes. [`crate::Project`] is
//! the thin public wrapper over one snapshot plus the open constructors.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::analysis::{Analysis, AnalysisSummary, analyze_with_seeds};
use crate::db::{Annotation, BinaryMeta};
use crate::error::{Error, Result};
use crate::loader::strings::StringHit;
use crate::loader::{LoadedBinary, RawOptions, load_raw_vec};
use crate::query::Query;
use crate::{
    DebugOptions, OpenDebug, OpenInputs, active_user_seeds, cache_sha256, db, load_or_raw,
    mapping_for, read_input_bytes, read_open_inputs, reload_binary,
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

    /// Borrow the read-only query view over this snapshot.
    #[must_use]
    pub fn query(&self) -> Query<'_, Snapshot> {
        Query::new(self)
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
    /// [`Query::export_annotations`]); the 64-bit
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
    /// [`Query::type_hint_at`]; they are never validated against the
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

    /// Import a document from [`Query::export_annotations`] atomically.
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
    /// [`ensure_sha256`](Self::ensure_sha256) over already-read `bytes`.
    ///
    /// Guards the bytes against the opened identity (content hash plus
    /// size) before returning a digest, so a file replaced since open
    /// errors instead of misattributing another binary's bytes.
    ///
    /// # Errors
    /// [`Error::Storage`] when the bytes do not match the opened identity.
    fn sha256_for(&self, bytes: &[u8]) -> Result<&str>;
    /// Outcome counts: discovered functions, blocks, instructions, xrefs,
    /// and stored strings.
    fn summary(&self) -> AnalysisSummary;
    /// Exact count of recorded analysis diagnostics.
    fn diagnostics_count(&self) -> usize;
    /// Whether the diagnostics list was clipped to the row cap.
    fn diagnostics_truncated(&self) -> bool;
    /// Diagnostics dropped by clipping, when truncated.
    fn diagnostics_omitted(&self) -> usize;
    /// Whether the inferred-code list was clipped to the row cap.
    fn inferred_truncated(&self) -> bool;
    /// Inferred-code rows dropped by clipping, when truncated.
    fn inferred_omitted(&self) -> usize;
    /// Stored annotations dropped for an unrelated sidecar on open.
    fn stale_annotations_dropped(&self) -> usize;
    /// Why annotations were dropped, when any were.
    fn stale_warning(&self) -> Option<&str>;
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
    fn summary(&self) -> AnalysisSummary {
        self.analysis.summary()
    }
    fn diagnostics_count(&self) -> usize {
        self.analysis.diagnostics.records.len()
    }
    fn diagnostics_truncated(&self) -> bool {
        self.analysis.diagnostics.truncated
    }
    fn diagnostics_omitted(&self) -> usize {
        self.analysis.diagnostics.omitted
    }
    fn inferred_truncated(&self) -> bool {
        self.analysis.diagnostics.inferred_truncated
    }
    fn inferred_omitted(&self) -> usize {
        self.analysis.diagnostics.inferred_omitted
    }
    fn stale_annotations_dropped(&self) -> usize {
        self.stale_annotations_dropped()
    }
    fn stale_warning(&self) -> Option<&str> {
        self.stale_warning()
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
    fn sha256_for(&self, bytes: &[u8]) -> Result<&str> {
        // The opener-confirmed digest is only reused for bytes that still
        // match the opened identity: a file replaced since open errors
        // instead of serving headers under a stale digest.
        if db::content_hash(bytes) != self.content_hash || bytes.len() as u64 != self.size {
            return Err(Error::Storage(format!(
                "binary changed since open: {}",
                self.path.display()
            )));
        }
        Ok(&self.content_sha256)
    }
    fn summary(&self) -> AnalysisSummary {
        self.summary
    }
    fn diagnostics_count(&self) -> usize {
        self.diagnostics
    }
    fn diagnostics_truncated(&self) -> bool {
        self.diagnostics_truncated
    }
    fn diagnostics_omitted(&self) -> usize {
        self.diagnostics_omitted
    }
    fn inferred_truncated(&self) -> bool {
        self.inferred_truncated
    }
    fn inferred_omitted(&self) -> usize {
        self.inferred_omitted
    }
    fn stale_annotations_dropped(&self) -> usize {
        // A loader-only open only exists for a cache hit.
        0
    }
    fn stale_warning(&self) -> Option<&str> {
        None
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

    /// Borrow the read-only query view over this cache-hit snapshot.
    #[must_use]
    pub fn query(&self) -> Query<'_, LoaderSnapshot> {
        Query::new(self)
    }
}
