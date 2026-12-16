use std::collections::BTreeMap;
use std::path::Path;

use redb::{Database, ReadableDatabase, ReadableTable};

use crate::arch::{Arch, parse_arch};
use crate::engine::analysis::{Analysis, FunctionLayout, Xref};
use crate::error::{Error, Result};
use crate::scan::strings::StringHit;

use super::codec::{Reader, decode_function, decode_string};
use super::decode;
use super::meta::{
    ANALYSIS_REVISION, ANNOTATIONS, Annotation, BINARIES, BinaryMeta, DECOMPILED, DIAGNOSTICS,
    DebugId, DecompiledRow, FUNC_SEEDS, FUNCTIONS, FuncSeed, MAX_SNAPSHOT_ANNOTATIONS,
    MAX_SNAPSHOT_BLOCKS, MAX_SNAPSHOT_DIAGNOSTICS, MAX_SNAPSHOT_FUNCTIONS,
    MAX_SNAPSHOT_INFERRED_EDGES, MAX_SNAPSHOT_SEEDS, MAX_SNAPSHOT_STRINGS, MAX_SNAPSHOT_XREFS,
    META, SCHEMA_VERSION, STRINGS, StoredMapping, XREFS, legacy_ambiguous, mapping_conflict,
    parse_format,
};
use super::write::check_annotation_text;

/// Snapshot read back by [`load`]: metadata, cached layouts, annotations.
///
/// Instructions are not included; the caller rebuilds the [`Analysis`]
/// from the layouts plus the binary via
/// [`rebuild`](crate::engine::analysis::rebuild).
#[derive(Debug)]
pub struct Loaded {
    /// Snapshot metadata (row 0).
    pub meta: BinaryMeta,
    /// Disassembler target the snapshot was taken as.
    pub arch: Arch,
    /// Cached function layouts (entry, name, callees, block ranges,
    /// reasons, decode-arch overrides).
    pub functions: Vec<FunctionLayout>,
    /// Cached callgraph edges as `(caller, callee)` pairs.
    pub call_edges: Vec<(u64, u64)>,
    /// Cached cross-references.
    pub xrefs: Vec<Xref>,
    /// Cached extracted strings.
    pub strings: Vec<StringHit>,
    /// Cached diagnostics sorted by `(addr, kind)`.
    pub diagnostics: Vec<crate::engine::analysis::Diagnostic>,
    /// Annotations keyed by address.
    pub annotations: BTreeMap<u64, Annotation>,
    /// User-defined function seeds keyed by address (excluded rows kept).
    pub seeds: BTreeMap<u64, FuncSeed>,
}

impl Loaded {
    /// Re-decode snapshot instructions from `bin` into a full [`Analysis`].
    ///
    /// The snapshot holds block layouts only; this steps each range with the
    /// same decoder the analysis walker uses, so the result equals a fresh
    /// analysis of the same bytes — including identical diagnostics and
    /// discovery reasons. Stored annotations are not part of the
    /// returned value; read [`Loaded::annotations`] directly.
    ///
    /// # Errors
    /// [`Error::Storage`] on corrupt layouts (see
    /// [`rebuild`](crate::engine::analysis::rebuild)), [`Error::Limit`] past
    /// analysis budgets.
    pub fn rebuild(self, bin: &crate::format::loader::LoadedBinary) -> Result<Analysis> {
        crate::engine::analysis::rebuild(
            self.arch,
            bin,
            &self.functions,
            &self.call_edges,
            self.xrefs,
            self.strings,
            crate::engine::analysis::Diagnostics {
                records: self.diagnostics,
                truncated: self.meta.diagnostics_truncated,
                omitted: self.meta.diagnostics_omitted,
                inferred_truncated: self.meta.inferred_truncated,
                inferred_omitted: self.meta.inferred_omitted,
            },
        )
    }
}

/// Read the `meta` version marker plus the `binaries` row 0.
///
/// Returns `Ok(None)` when the DB holds no snapshot yet (fresh file,
/// missing `meta` table, or no version row). A present `meta` table without
/// a `binaries` row, or an undecodable `binaries` row, is corruption and
/// errors: without metadata no hash comparison is possible.
pub(super) fn read_meta_row(rtxn: &redb::ReadTransaction) -> Result<Option<BinaryMeta>> {
    let has_version = {
        let meta_table = match rtxn.open_table(META) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(Error::Storage(format!("open meta: {e}"))),
        };
        let has_version = meta_table
            .get("version")
            .map_err(|e| Error::Storage(format!("read meta: {e}")))?;
        has_version.is_some()
    };
    if !has_version {
        return Ok(None);
    }

    let t = rtxn
        .open_table(BINARIES)
        .map_err(|e| Error::Storage(format!("open binaries: {e}")))?;
    let row = t
        .get(0u64)
        .map_err(|e| Error::Storage(format!("read binaries: {e}")))?
        .ok_or_else(|| Error::Storage("project db has meta but no binary row".to_string()))?;
    Ok(Some(decode(&row.value())?))
}

/// Current snapshot identity plus user rows from one read transaction:
/// metadata, annotations, and function seeds.
pub type MetaState = (
    BinaryMeta,
    BTreeMap<u64, Annotation>,
    BTreeMap<u64, FuncSeed>,
);

/// Current snapshot identity plus user rows, without decoding layouts.
///
/// Used by write fallbacks to merge one batch on top of rows another
/// process wrote in between: returns `None` on a fresh DB.
/// Missing `annotations`/`func_seeds` tables read as empty; corrupt rows
/// still error so user data is never silently dropped.
///
/// # Errors
/// [`Error::Storage`] on unreadable metadata or corrupt user rows.
/// [`Error::Limit`] when row budgets are exceeded.
pub fn load_meta_and_annotations(db: &Database) -> Result<Option<MetaState>> {
    let rtxn = db
        .begin_read()
        .map_err(|e| Error::Storage(format!("begin read: {e}")))?;
    let Some(meta) = read_meta_row(&rtxn)? else {
        return Ok(None);
    };
    let annotations = read_annotations_or_empty(&rtxn)?;
    let seeds = read_func_seeds_or_empty(&rtxn)?;
    Ok(Some((meta, annotations, seeds)))
}

/// Persisted derived rows (`functions`/block layouts, call edges, xrefs,
/// strings, diagnostics) shared by [`load`] and the hit path of [`load_cached`].
///
/// Instructions are not part of the snapshot; the caller re-decodes them
/// from the binary via
/// [`rebuild`](crate::engine::analysis::rebuild).
struct SnapshotParts {
    functions: Vec<FunctionLayout>,
    call_edges: Vec<(u64, u64)>,
    xrefs: Vec<Xref>,
    strings: Vec<StringHit>,
    diagnostics: Vec<crate::engine::analysis::Diagnostic>,
}

/// Decode the derived `functions`/`xrefs`/`strings` tables into
/// persistable layouts.
///
/// Function rows carry their block layouts, so no separate block table is
/// read. A missing table or an undecodable row is corruption and errors; callers holding a known-stale snapshot must not
/// call this at all (see the stale-cache policy on [`load_cached`]). Row
/// counts are capped so a forged sidecar fails fast with [`Error::Limit`].
fn read_snapshot_parts(rtxn: &redb::ReadTransaction) -> Result<SnapshotParts> {
    let mut records: Vec<crate::engine::analysis::FunctionLayout> = Vec::new();
    let mut block_count: usize = 0;
    let mut inferred_count: usize = 0;
    {
        let t = rtxn
            .open_table(FUNCTIONS)
            .map_err(|e| Error::Storage(format!("open functions: {e}")))?;
        for row in t
            .iter()
            .map_err(|e| Error::Storage(format!("read functions: {e}")))?
        {
            let (k, v) = row.map_err(|e| Error::Storage(format!("read functions: {e}")))?;
            let raw = v.value();
            if records.len() >= MAX_SNAPSHOT_FUNCTIONS {
                return Err(Error::Limit("snapshot functions exceed cap".to_string()));
            }
            let (mut layout, n) = decode_function(k.value(), &raw)?;
            block_count += n;
            if block_count > MAX_SNAPSHOT_BLOCKS {
                return Err(Error::Limit("snapshot blocks exceed cap".to_string()));
            }
            inferred_count += layout
                .blocks
                .iter()
                .map(|b| b.inferred_succs.len())
                .sum::<usize>();
            if inferred_count > MAX_SNAPSHOT_INFERRED_EDGES {
                return Err(Error::Limit(
                    "snapshot inferred edges exceed cap".to_string(),
                ));
            }
            layout.blocks.sort_by_key(|b| b.start);
            let mut reasons = layout.reasons.clone();
            reasons.sort_unstable();
            reasons.dedup();
            layout.reasons = reasons;
            records.push(layout);
        }
    }
    // Numeric entry order, independent of key encoding: `call_edges` below
    // follows this order.
    records.sort_by_key(|f| f.entry);
    let mut functions: Vec<FunctionLayout> = Vec::new();
    let mut call_edges: Vec<(u64, u64)> = Vec::new();
    for rec in records {
        let entry = rec.entry;
        call_edges.extend(rec.calls.iter().map(|c| (entry, *c)));
        functions.push(rec);
    }
    let mut xrefs: Vec<Xref> = Vec::new();
    {
        let t = rtxn
            .open_table(XREFS)
            .map_err(|e| Error::Storage(format!("open xrefs: {e}")))?;
        for row in t
            .iter()
            .map_err(|e| Error::Storage(format!("read xrefs: {e}")))?
        {
            let (_, v) = row.map_err(|e| Error::Storage(format!("read xrefs: {e}")))?;
            let raw = v.value();
            let mut r = Reader::new(&raw);
            // Width 17 (one fixed entry): valid chunks never trip this.
            let n = r.count(17)?;
            for _ in 0..n {
                if xrefs.len() >= MAX_SNAPSHOT_XREFS {
                    return Err(Error::Limit("snapshot xrefs exceed cap".to_string()));
                }
                let from = r.u64()?;
                let kind = crate::engine::analysis::XrefKind::try_from(r.u8()?)?;
                let to = r.u64()?;
                xrefs.push(Xref { from, to, kind });
            }
            r.end()?;
        }
    }
    xrefs.sort_by_key(|a| (a.from, a.kind, a.to));
    let mut strings: Vec<StringHit> = Vec::new();
    {
        let t = rtxn
            .open_table(STRINGS)
            .map_err(|e| Error::Storage(format!("open strings: {e}")))?;
        for row in t
            .iter()
            .map_err(|e| Error::Storage(format!("read strings: {e}")))?
        {
            let (_, v) = row.map_err(|e| Error::Storage(format!("read strings: {e}")))?;
            let raw = v.value();
            let mut r = Reader::new(&raw);
            // Width 8 (below the 11-byte minimum body): valid chunks
            // never trip this.
            let n = r.count(8)?;
            for _ in 0..n {
                if strings.len() >= MAX_SNAPSHOT_STRINGS {
                    return Err(Error::Limit("snapshot strings exceed cap".to_string()));
                }
                strings.push(decode_string(&mut r)?);
            }
            r.end()?;
        }
    }
    let diagnostics = read_diagnostics(rtxn)?;
    Ok(SnapshotParts {
        functions,
        call_edges,
        xrefs,
        strings,
        diagnostics,
    })
}

/// Decode stored diagnostics, sorted by `(addr, kind)`.
///
/// A missing table or an undecodable row is corruption and errors. Row
/// counts are capped so a forged sidecar fails fast with [`Error::Limit`].
fn read_diagnostics(
    rtxn: &redb::ReadTransaction,
) -> Result<Vec<crate::engine::analysis::Diagnostic>> {
    let t = rtxn
        .open_table(DIAGNOSTICS)
        .map_err(|e| Error::Storage(format!("open diagnostics: {e}")))?;
    let mut diagnostics: Vec<crate::engine::analysis::Diagnostic> = Vec::new();
    for row in t
        .iter()
        .map_err(|e| Error::Storage(format!("read diagnostics: {e}")))?
    {
        let (k, _) = row.map_err(|e| Error::Storage(format!("read diagnostics: {e}")))?;
        let (addr, kind) = k.value();
        if diagnostics.len() >= MAX_SNAPSHOT_DIAGNOSTICS {
            return Err(Error::Limit("snapshot diagnostics exceed cap".to_string()));
        }
        diagnostics.push(crate::engine::analysis::Diagnostic {
            addr,
            kind: crate::engine::analysis::DiagnosticKind::try_from(kind)?,
        });
    }
    diagnostics.sort_unstable();
    diagnostics.dedup();
    Ok(diagnostics)
}

/// Decode stored seed rows, reading a missing table as empty.
///
/// Snapshots carry seeds forward even when the sidecar has no seeds table
/// (fresh or partially written DBs); a corrupt row still errors, since
/// silently dropping user seeds would lose the `define-func` intent a
/// re-analysis keeps. Row counts are capped so a forged sidecar fails fast
/// with [`Error::Limit`].
fn read_func_seeds_or_empty(rtxn: &redb::ReadTransaction) -> Result<BTreeMap<u64, FuncSeed>> {
    let t = match rtxn.open_table(FUNC_SEEDS) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
        Err(e) => return Err(Error::Storage(format!("open func_seeds: {e}"))),
    };
    let mut seeds: BTreeMap<u64, FuncSeed> = BTreeMap::new();
    for row in t
        .iter()
        .map_err(|e| Error::Storage(format!("read func_seeds: {e}")))?
    {
        let (k, v) = row.map_err(|e| Error::Storage(format!("read func_seeds: {e}")))?;
        let raw = v.value();
        if seeds.len() >= MAX_SNAPSHOT_SEEDS {
            return Err(Error::Limit("snapshot func seeds exceed cap".to_string()));
        }
        seeds.insert(k.value(), decode(&raw)?);
    }
    Ok(seeds)
}

/// Decode every stored seed row.
///
/// A missing table or an undecodable row is corruption and errors. Row
/// counts are capped so a forged sidecar fails fast with [`Error::Limit`].
fn read_func_seeds(rtxn: &redb::ReadTransaction) -> Result<BTreeMap<u64, FuncSeed>> {
    let t = rtxn
        .open_table(FUNC_SEEDS)
        .map_err(|e| Error::Storage(format!("open func_seeds: {e}")))?;
    let mut seeds: BTreeMap<u64, FuncSeed> = BTreeMap::new();
    for row in t
        .iter()
        .map_err(|e| Error::Storage(format!("read func_seeds: {e}")))?
    {
        let (k, v) = row.map_err(|e| Error::Storage(format!("read func_seeds: {e}")))?;
        let raw = v.value();
        if seeds.len() >= MAX_SNAPSHOT_SEEDS {
            return Err(Error::Limit("snapshot func seeds exceed cap".to_string()));
        }
        seeds.insert(k.value(), decode(&raw)?);
    }
    Ok(seeds)
}

/// Decode every stored annotation, skipping empty rows.
///
/// A missing table or an undecodable row is corruption and errors. Row
/// counts and per-field text are capped so a forged
/// sidecar fails fast with [`Error::Limit`].
fn read_annotations(rtxn: &redb::ReadTransaction) -> Result<BTreeMap<u64, Annotation>> {
    let t = rtxn
        .open_table(ANNOTATIONS)
        .map_err(|e| Error::Storage(format!("open annotations: {e}")))?;
    let mut annotations: BTreeMap<u64, Annotation> = BTreeMap::new();
    for row in t
        .iter()
        .map_err(|e| Error::Storage(format!("read annotations: {e}")))?
    {
        let (k, v) = row.map_err(|e| Error::Storage(format!("read annotations: {e}")))?;
        let raw = v.value();
        if annotations.len() >= MAX_SNAPSHOT_ANNOTATIONS {
            return Err(Error::Limit("snapshot annotations exceed cap".to_string()));
        }
        let ann: Annotation = decode(&raw)?;
        check_annotation_text(&ann)?;
        if !ann.is_empty() {
            annotations.insert(k.value(), ann);
        }
    }
    Ok(annotations)
}

/// Decode stored annotations, reading a missing table as empty.
///
/// Stale snapshots carry annotations forward even when the sidecar has no
/// annotations table (hand-built or partially written DBs); a corrupt
/// annotation row still errors, since silently dropping user renames and
/// comments would lose data the re-analysis keeps. Same row/text
/// budgets as [`read_annotations`](fn@read_annotations) apply.
fn read_annotations_or_empty(rtxn: &redb::ReadTransaction) -> Result<BTreeMap<u64, Annotation>> {
    let t = match rtxn.open_table(ANNOTATIONS) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
        Err(e) => return Err(Error::Storage(format!("open annotations: {e}"))),
    };
    let mut annotations: BTreeMap<u64, Annotation> = BTreeMap::new();
    for row in t
        .iter()
        .map_err(|e| Error::Storage(format!("read annotations: {e}")))?
    {
        let (k, v) = row.map_err(|e| Error::Storage(format!("read annotations: {e}")))?;
        let raw = v.value();
        if annotations.len() >= MAX_SNAPSHOT_ANNOTATIONS {
            return Err(Error::Limit("snapshot annotations exceed cap".to_string()));
        }
        let ann: Annotation = decode(&raw)?;
        check_annotation_text(&ann)?;
        if !ann.is_empty() {
            annotations.insert(k.value(), ann);
        }
    }
    Ok(annotations)
}

/// Hash- and mapping-filtered snapshot read back by [`load_cached`].
///
/// The stale variant carries only what a content-hash, mapping, revision, or
/// schema mismatch preserves: metadata plus annotations. Derived rows are
/// never decoded on that path (see the stale-cache policy on
/// [`load_cached`]).
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Snapshot {
    /// Stored hash, mapping, and revisions match on the current schema:
    /// cached layouts plus annotations and seeds. The caller re-decodes
    /// instructions from the binary via [`rebuild`](crate::engine::analysis::rebuild).
    Hit(Box<Loaded>),
    /// Stored hash, mapping, analysis revision, or schema version differs:
    /// metadata plus annotations and seeds only; the derived
    /// `functions`/`xrefs`/`strings` tables were never opened.
    Stale {
        /// Snapshot metadata (row 0 of `binaries`).
        meta: BinaryMeta,
        /// Annotations keyed by address.
        annotations: BTreeMap<u64, Annotation>,
        /// User-defined function seeds keyed by address.
        seeds: BTreeMap<u64, FuncSeed>,
    },
    /// No snapshot yet (fresh file, missing `meta` table, or no version row).
    Miss,
}

/// Load the snapshot for one binary identity and loader mapping in a single
/// read transaction.
///
/// Accepts any readable handle ([`Database`] or [`redb::ReadOnlyDatabase`]);
/// read opens pass a read-only handle from [`crate::project::store::open_db_read_only`].
///
/// Cache identity covers the binary content (`expected_hash` plus
/// `expected_sha256` and `expected_size`), the
/// loader mapping — auto, explicit raw arch/base/entry, or fat slice arch
/// (`expected_mapping`) — the explicit debug inputs (`expected_debug`: a
/// `--pdb` / `--debug-file` mismatch re-analyzes while carrying same-mapping
/// annotations forward, never an error), and the analysis revision: layouts
/// replay only when all agree with the stored snapshot on the current
/// [`SCHEMA_VERSION`]. The 64-bit xxh3 hash is a fast pre-check; the
/// SHA-256 plus size is the collision-resistant gate, so a constructed
/// hash collision cannot replay another binary's layouts. A mapping mismatch
/// never reuses layouts, even when the bytes are identical; auto and
/// explicit opens never alias.
///
/// Reads and validates the `meta`/`binaries` rows first. On any identity
/// mismatch the derived tables are never opened, so opening a small binary
/// against a sidecar written for a large one costs no decoding proportional
/// to the discarded rows. A version, content, or revision mismatch under the
/// same mapping returns [`Snapshot::Stale`] with the stored annotations and
/// seeds and the binary re-analyzes. A legacy snapshot whose mapping cannot be
/// established is rebuilt, never trusted. A mapping mismatch (or an
/// ambiguous legacy mapping) over a populated annotation sidecar errors
/// with a separate-DB message instead of carrying user rows across address
/// spaces or silently dropping them. Metadata and rows come from one read
/// transaction, so a concurrent writer cannot interleave a metadata row
/// from one snapshot with rows from another.
///
/// Stale-cache policy (a deliberate behavior change; strict all-input
/// equivalence with [`load`] is not claimed): a stale snapshot's derived
/// rows are discarded unchecked, so corrupt derived rows (bad encodings,
/// shapes) and missing derived tables no longer error — [`load`] would have
/// errored on them before the caller ever compared hashes. Schema `version`,
/// `arch`, and `format` are likewise unchecked on the stale path since they
/// only gate analysis decoding. What is still validated on the stale path:
/// the `meta` version marker, the `binaries` row (missing/undecodable rows
/// error, as without metadata no hash comparison is possible), and every
/// annotation and seed row (corrupt user rows error because they carry
/// over into the re-analysis when [`crate::project::store::stale_carry_plausible`] holds; missing
/// tables read as empty).
/// A full identity match keeps the exact [`load`] validation:
/// unknown arch/format, and any corrupt or missing table error.
///
/// Callers filter stale user rows with [`crate::project::store::stale_carry_plausible`]:
/// [`load_cached`] itself returns the stored rows so one read transaction
/// stays coherent (see its coherence test); the crate-root open drops
/// implausible rows and reports them via its stale warning.
///
/// # Errors
/// [`Error::Storage`] on unreadable metadata, on corrupt user rows, on
/// mapping conflicts holding live user rows, and — for full identity
/// matches only — on corrupt derived rows, missing tables, or unknown
/// arch/format values. [`Error::Limit`] when snapshot row
/// budgets are exceeded (forged sidecar).
pub fn load_cached(
    db: &impl ReadableDatabase,
    expected_hash: u64,
    expected_sha256: &str,
    expected_size: u64,
    expected_mapping: &StoredMapping,
    expected_debug: &DebugId,
) -> Result<Snapshot> {
    let rtxn = db
        .begin_read()
        .map_err(|e| Error::Storage(format!("begin read: {e}")))?;
    let meta = match read_meta_row(&rtxn)? {
        None => return Ok(Snapshot::Miss),
        Some(meta) => meta,
    };
    if meta.version != SCHEMA_VERSION {
        let annotations = read_annotations_or_empty(&rtxn)?;
        let seeds = read_func_seeds_or_empty(&rtxn)?;
        let live = annotations.len() + seeds.len();
        if live > 0 {
            match meta.mapping.clone() {
                None => return Err(legacy_ambiguous(live, meta.version)),
                Some(stored) if &stored != expected_mapping => {
                    return Err(mapping_conflict(&stored, live, expected_mapping));
                }
                Some(_) => {}
            }
        }
        return Ok(Snapshot::Stale {
            meta,
            annotations,
            seeds,
        });
    }
    if meta.mapping.as_ref() != Some(expected_mapping) {
        let annotations = read_annotations_or_empty(&rtxn)?;
        let seeds = read_func_seeds_or_empty(&rtxn)?;
        let live = annotations.len() + seeds.len();
        if live > 0 {
            match meta.mapping.clone() {
                Some(stored) => {
                    return Err(mapping_conflict(&stored, live, expected_mapping));
                }
                None => return Err(legacy_ambiguous(live, meta.version)),
            }
        }
        return Ok(Snapshot::Stale {
            meta,
            annotations,
            seeds,
        });
    }
    if meta.content_hash != expected_hash
        || meta.content_sha256 != expected_sha256
        || meta.size != expected_size
        || meta.analysis_rev != Some(ANALYSIS_REVISION)
        || meta.debug != *expected_debug
    {
        let annotations = read_annotations_or_empty(&rtxn)?;
        let seeds = read_func_seeds_or_empty(&rtxn)?;
        return Ok(Snapshot::Stale {
            meta,
            annotations,
            seeds,
        });
    }
    let arch = parse_arch(&meta.arch)?;
    parse_format(&meta.format)?;
    let parts = read_snapshot_parts(&rtxn)?;
    let annotations = read_annotations(&rtxn)?;
    let seeds = read_func_seeds(&rtxn)?;
    Ok(Snapshot::Hit(Box::new(Loaded {
        meta,
        arch,
        functions: parts.functions,
        call_edges: parts.call_edges,
        xrefs: parts.xrefs,
        strings: parts.strings,
        diagnostics: parts.diagnostics,
        annotations,
        seeds,
    })))
}

/// Load a snapshot written by [`crate::project::store::save`].
///
/// Returns `Ok(None)` when the DB has no snapshot yet (fresh file or no
/// `meta` table). Rebuilds function layouts, CFGs, and the callgraph from
/// stored edges; the caller re-decodes instructions via
/// [`rebuild`](crate::engine::analysis::rebuild). Prefer [`load_cached`] on open
/// paths: it skips decoding derived rows the caller would discard after a
/// content-hash mismatch.
///
/// # Errors
/// [`Error::Storage`] on corrupt rows or unknown arch/format values,
/// [`Error::Limit`] when snapshot row budgets are exceeded.
pub fn load(db: &Database) -> Result<Option<Loaded>> {
    let rtxn = db
        .begin_read()
        .map_err(|e| Error::Storage(format!("begin read: {e}")))?;
    let meta = match read_meta_row(&rtxn)? {
        None => return Ok(None),
        Some(meta) => meta,
    };
    if meta.version != SCHEMA_VERSION {
        return Err(Error::Storage(format!(
            "project db version {} != {}",
            meta.version, SCHEMA_VERSION
        )));
    }
    let arch = parse_arch(&meta.arch)?;
    parse_format(&meta.format)?;
    let parts = read_snapshot_parts(&rtxn)?;
    let annotations = read_annotations(&rtxn)?;
    let seeds = read_func_seeds(&rtxn)?;
    Ok(Some(Loaded {
        meta,
        arch,
        functions: parts.functions,
        call_edges: parts.call_edges,
        xrefs: parts.xrefs,
        strings: parts.strings,
        diagnostics: parts.diagnostics,
        annotations,
        seeds,
    }))
}

/// Read one row; Ok(None) when the DB file, the table, or the row is absent.
///
/// Opens read-only; never creates the file.
///
/// # Errors
/// [`Error::Storage`] on unreadable or undecodable rows.
pub fn load_decompiled(path: &Path, entry: u64) -> Result<Option<DecompiledRow>> {
    if !path.exists() {
        return Ok(None);
    }
    let db = super::open_db_read_only(path)?;
    let rtxn = db
        .begin_read()
        .map_err(|e| Error::Storage(format!("begin read: {e}")))?;
    let t = match rtxn.open_table(DECOMPILED) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(Error::Storage(format!("open decompiled: {e}"))),
    };
    let Some(row) = t
        .get(entry)
        .map_err(|e| Error::Storage(format!("read decompiled: {e}")))?
    else {
        return Ok(None);
    };
    let raw = row.value();
    // JSON like annotations: not hot-path, stays inspectable.
    let decoded: DecompiledRow =
        serde_json::from_slice(&raw).map_err(|e| Error::Storage(format!("decode row: {e}")))?;
    Ok(Some(decoded))
}
