//! Owned analysis snapshot: binary plus its cached analysis and annotations.
//!
//! [`Snapshot`] holds every open's shared state (identity, mapping, analysis,
//! annotations, seeds) and serves all reads and writes. The thin public
//! wrapper in the crate root owns only the open constructors.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;

use crate::engine::analysis::{Analysis, AnalysisSummary, analyze_with_seeds};
use crate::error::{Error, Result};
use crate::format::loader::{LoadedBinary, RawOptions, load_raw_vec};
use crate::project::open::{
    DebugOptions, OpenDebug, OpenInputs, active_user_seeds, cache_sha256, load_or_raw, mapping_for,
    read_input_bytes, read_open_inputs, reload_binary,
};
use crate::project::store;
use crate::project::store::{Annotation, BinaryMeta};
use crate::scan::strings::StringHit;

/// Outcome counts from [`Snapshot::save_decompiled_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DecompileSummary {
    /// Function entries decompiled.
    pub functions: usize,
    /// Rows written to the sidecar.
    pub written: usize,
    /// Bodies with complete status.
    pub complete: usize,
    /// Bodies with partial status.
    pub partial: usize,
    /// Bodies with unsupported status.
    pub unsupported: usize,
}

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
    pub(crate) analysis: Analysis,
    /// Seed identity the in-memory analysis was taken over (see
    /// [`store::seeds_hash`]): the fallback writers re-analyze when merged
    /// seeds diverge from this instead of saving stale layouts.
    pub(crate) analysis_seeds_hash: u64,
    pub(crate) annotations: BTreeMap<u64, Annotation>,
    pub(crate) func_seeds: BTreeMap<u64, crate::project::store::FuncSeed>,
    mapping: store::StoredMapping,
    /// Debug inputs the in-memory analysis was taken over (see
    /// [`crate::project::store::DebugId`]): persisted with the snapshot so a later open
    /// with different inputs re-analyzes instead of replaying stale layouts.
    debug_id: store::DebugId,
    stale_annotations_dropped: usize,
    stale_warning: Option<String>,
    /// Whether the sidecar already holds this exact snapshot: set when the
    /// open replayed a cache hit, or after a full rewrite (see
    /// [`Snapshot::is_fresh`]). Atomic so [`Snapshot::save`] can mark
    /// the snapshot fresh through `&self` while `Snapshot` stays `Send + Sync`.
    pub(crate) snapshot_fresh: AtomicBool,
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
    /// [`store::stale_carry_plausible`] holds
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
        Self::open_with_db(path, &store::default_db_path(path))
    }

    /// [`Snapshot::open`] with an explicit DB path (keeps fixture dirs clean).
    ///
    /// Opens without explicit debug files; use [`crate::project::open::open_mapped`] for `--pdb`
    /// / `--debug-file` inputs.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_with_db(binary: &Path, db_path: &Path) -> Result<Self> {
        Self::open_inner(binary, db_path, None, None, &DebugOptions::default())
    }

    /// [`Snapshot::open_with_db`] with explicit debug inputs.
    ///
    /// [`crate::project::open::open_mapped`] is the caller-facing entry; this is its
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
    /// [`crate::project::open::open_mapped`] for `--pdb` / `--debug-file` inputs.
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
    /// unchanged to [`crate::format::loader::load_with_slice`] (canonical names
    /// `x86_64`/`x86_32`/`aarch64`/`arm32` case-insensitively, plus the
    /// `lipo` aliases); supplying it for thin input errors. The selection is
    /// part of the cache identity: each slice keeps its own snapshot, and
    /// populated annotation sidecars under another mapping require a
    /// separate DB path. Opens without explicit debug files; use
    /// [`crate::project::open::open_mapped`] for `--pdb` / `--debug-file` inputs.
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
            Some(store::Snapshot::Hit(hit)) => {
                let loaded = reload_binary(bytes, raw, fat_arch, &debug.inputs)?;
                let store::Loaded {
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
                let analysis = crate::engine::analysis::rebuild(
                    arch,
                    &loaded,
                    &functions,
                    &call_edges,
                    xrefs,
                    strings,
                    crate::engine::analysis::Diagnostics {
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
            Some(store::Snapshot::Stale {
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
            Some(store::Snapshot::Miss) | None => Self::reanalyze(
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
    /// when [`store::stale_carry_plausible`] holds (same path or same
    /// arch/format/entry); otherwise the rows belong to an unrelated binary
    /// and are dropped with a stale warning. The derived analysis always
    /// comes from the current bytes, never from storage. A mapping mismatch
    /// over populated user rows never reaches this path:
    /// [`store::load_cached`] errors first.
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
        stale_meta: Option<store::BinaryMeta>,
        annotations: BTreeMap<u64, Annotation>,
        seeds: BTreeMap<u64, crate::project::store::FuncSeed>,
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
                let funcs = crate::format::loader::debuginfo::dwarf_funcs(
                    &ext.bytes,
                    &ext.label,
                    loaded.arch,
                    &mut meta_bytes,
                )?;
                loaded.debug_funcs = crate::format::loader::filter_debug_funcs(
                    funcs,
                    &loaded.sections,
                    &loaded.segments,
                );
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
        let current_arch = crate::arch::arch_name(loaded.arch).to_string();
        let current_format = store::format_name(loaded.format).to_string();
        let current_entry = loaded.entry;
        let (annotations, seeds, stale_annotations_dropped, stale_warning) = match stale_meta {
            Some(stored)
                if !store::stale_carry_plausible(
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
            analysis_seeds_hash: store::seeds_hash(&seeds),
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
    /// [`Snapshot::is_fresh`] holds.
    ///
    /// # Errors
    /// [`Error::Storage`] on any `redb`, encoding, or compaction failure.
    pub fn save(&self) -> Result<()> {
        let mut db = store::open_db(&self.db_path)?;
        self.persist_full(&mut db, &self.annotations, &self.func_seeds)
    }

    /// Decompile every function and replace the sidecar's decompiled rows.
    ///
    /// Bodies stay unresolved (name tokens intact) so later reads resolve
    /// current names at render time. Only ever writes [`Snapshot::db_path`];
    /// the binary is untouched.
    ///
    /// # Errors
    /// [`Error::Storage`] on any `redb` or encoding failure.
    pub fn save_decompiled_all(&self) -> Result<DecompileSummary> {
        let query = self.query();
        let (mut complete, mut partial, mut unsupported) = (0, 0, 0);
        let rows = query
            .decompiled_rows()
            .inspect(|(_, row)| match row.body.status {
                crate::engine::decompile::DecompileStatus::Complete => complete += 1,
                crate::engine::decompile::DecompileStatus::Partial => partial += 1,
                crate::engine::decompile::DecompileStatus::Unsupported => unsupported += 1,
            });
        let written = store::save_decompiled_rows(&self.db_path, rows)?;
        Ok(DecompileSummary {
            functions: complete + partial + unsupported,
            written,
            complete,
            partial,
            unsupported,
        })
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
        seeds: &BTreeMap<u64, crate::project::store::FuncSeed>,
    ) -> Result<()> {
        store::save(db, &self.meta()?, &self.analysis, annotations, seeds)?;
        db.compact(redb::CompactionMode::Balanced)
            .map_err(|e| Error::Storage(format!("compact {}: {e}", self.db_path.display())))?;
        self.snapshot_fresh.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Snapshot identity for `seeds` under the current analysis counts.
    ///
    /// # Errors
    /// Same as [`Snapshot::ensure_sha256`].
    pub(crate) fn meta_for(
        &self,
        analysis: &Analysis,
        seeds: &BTreeMap<u64, crate::project::store::FuncSeed>,
    ) -> Result<BinaryMeta> {
        Ok(BinaryMeta {
            version: store::SCHEMA_VERSION,
            binary_path: self.path.display().to_string(),
            content_hash: self.content_hash,
            content_sha256: self.ensure_sha256()?.to_owned(),
            size: self.size,
            arch: crate::arch::arch_name(self.binary.arch).to_string(),
            format: store::format_name(self.binary.format).to_string(),
            entry: self.binary.entry,
            supported: true,
            reason: None,
            mapping: Some(self.mapping.clone()),
            analysis_rev: Some(store::ANALYSIS_REVISION),
            seeds_hash: store::seeds_hash(seeds),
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
    pub(crate) fn meta(&self) -> Result<BinaryMeta> {
        self.meta_for(&self.analysis, &self.func_seeds)
    }

    /// Loader mapping this project was opened with (auto vs explicit raw).
    ///
    /// Part of the cache identity: snapshots replay layouts only when the
    /// stored mapping agrees with this value.
    #[must_use]
    pub fn mapping(&self) -> &store::StoredMapping {
        &self.mapping
    }

    /// Whether the sidecar already holds this exact snapshot.
    ///
    /// True when the open replayed a cache hit — [`store::load_cached`]
    /// matched content hash plus SHA-256 and size, loader mapping, and
    /// analysis revision before any layout replay, so the persisted rows
    /// equal the in-memory state — or after [`Snapshot::save`] rewrote and
    /// compacted it. `load` skips its `save` while this holds, so repeat
    /// loads on an unchanged binary neither rewrite tables nor grow free
    /// pages. Single-row annotation writes keep the sidecar in sync without
    /// clearing this; full-rewrite fallbacks re-mark it on commit.
    #[must_use]
    pub fn is_fresh(&self) -> bool {
        self.snapshot_fresh.load(Ordering::Relaxed)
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
    /// [`crate::project::query::Query::export_annotations`]); the 64-bit
    /// [`Snapshot::content_hash`] only detects "binary changed, re-analyze".
    /// Together with [`Snapshot::size`] it gates the snapshot cache in
    /// [`store::load_cached`], so a hash collision cannot replay another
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
    /// Counts rows discarded because [`store::stale_carry_plausible`] failed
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

    /// All user-defined function seeds keyed by address.
    #[must_use]
    pub fn func_seeds(&self) -> &BTreeMap<u64, crate::project::store::FuncSeed> {
        &self.func_seeds
    }
}

/// Merged user rows for a full-snapshot rewrite.
///
/// Returned by [`Snapshot::merged_fallback_state`]: the sidecar rows with
/// pending annotation/seed changes applied when the stored lineage is
/// plausible, else the in-memory rows with the changes applied.
pub(crate) struct MergedFallbackState {
    pub(crate) annotations: BTreeMap<u64, Annotation>,
    pub(crate) seeds: BTreeMap<u64, crate::project::store::FuncSeed>,
}

impl Snapshot {
    /// Persist one changed annotation row, falling back to a full snapshot.
    ///
    /// Tries [`store::save_annotation`](crate::project::store::save_annotation) first: when
    /// the sidecar holds a snapshot for this binary and mapping, only the
    /// `annotations` row changes. Otherwise (fresh DB or same-mapping
    /// content mismatch) rewrites the full snapshot, re-analyzing first
    /// when the seeds diverged. The fallback merges
    /// the single changed row onto the sidecar's current user rows when
    /// the stored lineage is plausible (see [`store::stale_carry_plausible`),
    /// so rows another process wrote in between are kept; an unrelated
    /// sidecar is replaced with the in-memory state instead. A populated
    /// sidecar under an incompatible mapping errors instead of
    /// overwriting.
    pub(crate) fn persist_annotation(&mut self, addr: u64) -> Result<()> {
        let ann = self.annotations.get(&addr).filter(|a| !a.is_empty());
        let fast = {
            let db = store::open_db(self.db_path())?;
            store::save_annotation(&db, &self.meta()?, addr, ann)?
        };
        match fast {
            store::AnnotationSave::Fast => Ok(()),
            store::AnnotationSave::NeedsFull => {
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
    /// (the in-memory seed hash), the analysis is rebuilt
    /// from the current bytes before saving, so derived rows always match
    /// the stored seeds. Memory adopts the merged seeds (and the rebuilt
    /// analysis, if any); annotations keep the existing apply-changes
    /// semantics. A populated sidecar under an incompatible mapping errors
    /// from the save instead of overwriting.
    pub(crate) fn persist_merged(
        &mut self,
        ann_changes: BTreeMap<u64, Option<Annotation>>,
        seed_changes: BTreeMap<u64, Option<crate::project::store::FuncSeed>>,
    ) -> Result<()> {
        let mut db = store::open_db(self.db_path())?;
        let MergedFallbackState {
            annotations: merged_ann,
            seeds: merged_seeds,
        } = self.merged_fallback_state(&db, &ann_changes, &seed_changes)?;
        let merged_hash = store::seeds_hash(&merged_seeds);
        let analysis = if merged_hash != self.analysis_seeds_hash {
            let user = active_user_seeds(&merged_seeds);
            analyze_with_seeds(self.binary(), &user)?
        } else {
            self.analysis.clone()
        };
        store::save(
            &db,
            &self.meta_for(&analysis, &merged_seeds)?,
            &analysis,
            &merged_ann,
            &merged_seeds,
        )?;
        db.compact(redb::CompactionMode::Balanced)
            .map_err(|e| Error::Storage(format!("compact {}: {e}", self.db_path().display())))?;
        crate::project::annotations::apply_changes(&mut self.annotations, &ann_changes);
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
    pub(crate) fn merged_fallback_state(
        &self,
        db: &redb::Database,
        ann_changes: &BTreeMap<u64, Option<Annotation>>,
        seed_changes: &BTreeMap<u64, Option<crate::project::store::FuncSeed>>,
    ) -> Result<MergedFallbackState> {
        let ours = self.meta()?;
        let base = match store::load_meta_and_annotations(db)? {
            Some((persisted_meta, annotations, seeds)) => {
                if persisted_meta.mapping != ours.mapping {
                    None
                } else {
                    let plausible = persisted_meta.fast_write_eq(&ours)
                        || store::stale_carry_plausible(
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
                crate::project::annotations::apply_changes(&mut annotations, ann_changes);
                crate::project::annotations::apply_seed_changes(&mut seeds, seed_changes);
                Ok(MergedFallbackState { annotations, seeds })
            }
            None => {
                let mut annotations = self.annotations.clone();
                crate::project::annotations::apply_changes(&mut annotations, ann_changes);
                let mut seeds = self.func_seeds.clone();
                crate::project::annotations::apply_seed_changes(&mut seeds, seed_changes);
                Ok(MergedFallbackState { annotations, seeds })
            }
        }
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
    fn func_seeds(&self) -> &BTreeMap<u64, crate::project::store::FuncSeed>;
    /// Analyzed binary path (context only).
    fn path(&self) -> &Path;
    /// Sidecar DB path (context only).
    fn db_path(&self) -> &Path;
    /// Content hash gating the snapshot cache.
    fn content_hash(&self) -> u64;
    /// Binary size in bytes, gating the snapshot cache.
    fn size(&self) -> u64;
    /// Loader mapping this source was opened with.
    fn mapping(&self) -> &store::StoredMapping;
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
    fn func_seeds(&self) -> &BTreeMap<u64, crate::project::store::FuncSeed> {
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
    fn mapping(&self) -> &store::StoredMapping {
        &self.mapping
    }
    fn ensure_sha256(&self) -> Result<&str> {
        self.ensure_sha256()
    }
    fn sha256_for(&self, bytes: &[u8]) -> Result<&str> {
        if store::content_hash(bytes) != self.content_hash || bytes.len() as u64 != self.size {
            return Err(Error::Storage(format!(
                "binary changed since open: {}",
                self.path.display()
            )));
        }
        let digest = self
            .content_sha256
            .get_or_init(|| crate::protocol::sha256_hex(bytes));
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
    fn func_seeds(&self) -> &BTreeMap<u64, crate::project::store::FuncSeed> {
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
    fn mapping(&self) -> &store::StoredMapping {
        &self.mapping
    }
    fn ensure_sha256(&self) -> Result<&str> {
        // Cache-hit opens confirm the digest up front (see the crate-root
        // loader-only open), so this never re-reads.
        Ok(&self.content_sha256)
    }
    fn sha256_for(&self, bytes: &[u8]) -> Result<&str> {
        // The opener-confirmed digest is only reused for bytes that still
        // match the opened identity: a file replaced since open errors
        // instead of serving headers under a stale digest.
        if store::content_hash(bytes) != self.content_hash || bytes.len() as u64 != self.size {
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
/// Built by the crate-root loader-only open only when the sidecar holds a
/// matching snapshot (content hash plus SHA-256 and size, loader mapping,
/// and analysis revision already verified equal). Outcome counts come from
/// the stored layouts instead of a rebuilt
/// [`crate::engine::analysis::Analysis`]: one persisted instruction
/// boundary replays to exactly one instruction (any mismatch is snapshot
/// corruption), and xrefs, strings, and diagnostics replay verbatim, so the
/// counts equal a full open's. Only the sidecar is ever read; this never
/// writes the analyzed binary.
#[derive(Debug)]
pub struct LoaderSnapshot {
    // Built by the crate-root loader-only open; fields stay crate-visible for that path.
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
    pub(crate) func_seeds: BTreeMap<u64, crate::project::store::FuncSeed>,
    pub(crate) mapping: store::StoredMapping,
}

impl LoaderSnapshot {
    /// Whether the sidecar already holds this exact snapshot.
    ///
    /// Always true: a [`LoaderSnapshot`] only exists for a cache hit, so
    /// `load` skips its `save` exactly like a fresh full open.
    #[must_use]
    pub fn is_fresh(&self) -> bool {
        true
    }
}
