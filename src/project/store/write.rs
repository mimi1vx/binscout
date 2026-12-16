use std::collections::BTreeMap;
use std::path::Path;

use redb::{Database, ReadableTable};

use crate::engine::analysis::Analysis;
use crate::error::{Error, Result};

use super::codec::{Writer, encode_function, encode_string};
use super::meta::{
    ANNOTATIONS, Annotation, BINARIES, BinaryMeta, DECOMPILED, DIAGNOSTICS, DecompiledRow,
    FUNC_SEEDS, FUNCTIONS, FuncSeed, MAX_SNAPSHOT_ANNOTATIONS, MAX_SNAPSHOT_BLOCKS,
    MAX_SNAPSHOT_DECOMPILED, MAX_SNAPSHOT_DIAGNOSTICS, MAX_SNAPSHOT_FUNCTIONS,
    MAX_SNAPSHOT_INFERRED_EDGES, MAX_SNAPSHOT_SEEDS, MAX_SNAPSHOT_STRINGS, MAX_SNAPSHOT_XREFS,
    META, SCHEMA_VERSION, STRINGS, STRINGS_PER_ROW, StoredMapping, XREFS, XREFS_PER_ROW,
    check_annotation_len, legacy_ambiguous, mapping_conflict,
};
use super::{decode, json, open_db};

/// Reject one annotation whose name/comment exceeds the per-field budget.
///
/// 8 KiB bounds a single row before it ever reaches the sidecar.
pub(super) fn check_annotation_text(ann: &Annotation) -> Result<()> {
    for (label, s) in [("name", &ann.name), ("comment", &ann.comment)] {
        if let Some(t) = s {
            check_annotation_len(&format!("annotation {label}"), t.len())?;
        }
    }
    Ok(())
}

/// Pre-write row-count budget check so [`save`] never writes a snapshot
/// that [`crate::project::store::load`] would reject. Counts mirror the analysis caps plus the
/// annotation and seed caps.
fn check_analysis_budgets(
    analysis: &Analysis,
    annotations: &BTreeMap<u64, Annotation>,
    seeds: &BTreeMap<u64, FuncSeed>,
) -> Result<()> {
    if analysis.functions.len() > MAX_SNAPSHOT_FUNCTIONS {
        return Err(Error::Limit("snapshot functions exceed cap".to_string()));
    }
    let blocks: usize = analysis.functions.values().map(|f| f.blocks.len()).sum();
    if blocks > MAX_SNAPSHOT_BLOCKS {
        return Err(Error::Limit("snapshot blocks exceed cap".to_string()));
    }
    if analysis.xrefs.len() > MAX_SNAPSHOT_XREFS {
        return Err(Error::Limit("snapshot xrefs exceed cap".to_string()));
    }
    if analysis.strings.len() > MAX_SNAPSHOT_STRINGS {
        return Err(Error::Limit("snapshot strings exceed cap".to_string()));
    }
    if analysis.diagnostics.records.len() > MAX_SNAPSHOT_DIAGNOSTICS {
        return Err(Error::Limit("snapshot diagnostics exceed cap".to_string()));
    }
    let inferred: usize = analysis.functions.values().map(|f| f.inferred_len()).sum();
    if inferred > MAX_SNAPSHOT_INFERRED_EDGES {
        return Err(Error::Limit(
            "snapshot inferred edges exceed cap".to_string(),
        ));
    }
    let live = annotations.values().filter(|a| !a.is_empty()).count();
    if live > MAX_SNAPSHOT_ANNOTATIONS {
        return Err(Error::Limit("snapshot annotations exceed cap".to_string()));
    }
    if seeds.len() > MAX_SNAPSHOT_SEEDS {
        return Err(Error::Limit("snapshot func seeds exceed cap".to_string()));
    }
    for ann in annotations.values() {
        if !ann.is_empty() {
            check_annotation_text(ann)?;
        }
    }
    Ok(())
}

fn delete_if_exists(wtxn: &redb::WriteTransaction, table: &str) -> Result<()> {
    let deleted = match table {
        "meta" => wtxn.delete_table(META),
        "binaries" => wtxn.delete_table(BINARIES),
        "functions" => wtxn.delete_table(FUNCTIONS),
        "xrefs" => wtxn.delete_table(XREFS),
        "strings" => wtxn.delete_table(STRINGS),
        "annotations" => wtxn.delete_table(ANNOTATIONS),
        "func_seeds" => wtxn.delete_table(FUNC_SEEDS),
        "diagnostics" => wtxn.delete_table(DIAGNOSTICS),
        _ => return Err(Error::Storage(format!("unknown table {table}"))),
    };
    match deleted {
        Ok(_) => Ok(()),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(()),
        Err(e) => Err(Error::Storage(format!("clear {table}: {e}"))),
    }
}

/// Count live user rows (non-empty annotations plus all seed rows) inside
/// a write transaction.
///
/// Used by writers to decide whether overwriting a mapping-incompatible
/// snapshot would drop user data. Corrupt rows error rather than reading
/// as empty.
fn live_user_rows_in_wtxn(wtxn: &redb::WriteTransaction) -> Result<usize> {
    let t = wtxn
        .open_table(ANNOTATIONS)
        .map_err(|e| Error::Storage(format!("open annotations: {e}")))?;
    let mut live = 0usize;
    for row in t
        .iter()
        .map_err(|e| Error::Storage(format!("read annotations: {e}")))?
    {
        let (_, v) = row.map_err(|e| Error::Storage(format!("read annotations: {e}")))?;
        let ann: Annotation = decode(&v.value())?;
        check_annotation_text(&ann)?;
        if !ann.is_empty() {
            live += 1;
        }
    }
    let t = wtxn
        .open_table(FUNC_SEEDS)
        .map_err(|e| Error::Storage(format!("open func_seeds: {e}")))?;
    for row in t
        .iter()
        .map_err(|e| Error::Storage(format!("read func_seeds: {e}")))?
    {
        let (_, v) = row.map_err(|e| Error::Storage(format!("read func_seeds: {e}")))?;
        let _: FuncSeed = decode(&v.value())?;
        live += 1;
    }
    Ok(live)
}

/// Outcome of [`save_annotation`]: whether the single-row fast path applied.
///
/// [`AnnotationSave::Fast`] means only the `annotations` table changed;
/// [`AnnotationSave::NeedsFull`] means there is no matching snapshot and the
/// caller must fall back to [`save`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnotationSave {
    /// Single annotation row inserted/deleted; analysis tables untouched.
    Fast,
    /// No matching snapshot (fresh DB or metadata mismatch); needs full save.
    NeedsFull,
}

/// Persist one annotation row when the durable snapshot matches `meta`.
///
/// Reads the persisted `meta`/`binaries` rows inside the same write
/// transaction that would modify `annotations`, so an annotation never lands
/// on a snapshot written for different bytes by another process. On match,
/// inserts (`Some` non-empty) or deletes (`None`/empty) only that row and
/// commits; the `functions`/`xrefs`/`strings` tables are never
/// opened for writing. Identity ignores [`BinaryMeta::binary_path`]
/// (see [`BinaryMeta::fast_write_eq`]): opening the same file via
/// different relative/absolute spellings still takes the fast path.
/// On a fresh DB or any content/revision mismatch under
/// the same mapping, aborts without writing and returns
/// [`AnnotationSave::NeedsFull`]. A populated sidecar under an incompatible
/// mapping (or an ambiguous legacy mapping) errors instead of returning
/// `NeedsFull`, so a single-row write never migrates annotations across
/// address spaces. Never touches the analyzed binary.
///
/// # Errors
/// [`Error::Limit`] when the annotation text exceeds
/// [`MAX_ANNOTATION_BYTES`](super::meta::MAX_ANNOTATION_BYTES), [`Error::Storage`] on any `redb` or encoding
/// failure (including write contention with another process) and on
/// mapping conflicts holding live annotations.
pub fn save_annotation(
    db: &Database,
    meta: &BinaryMeta,
    addr: u64,
    ann: Option<&Annotation>,
) -> Result<AnnotationSave> {
    if let Some(a) = ann
        && !a.is_empty()
    {
        check_annotation_text(a)?;
    }
    let encoded: Option<String> = match ann {
        Some(a) if !a.is_empty() => Some(json(a)?),
        _ => None,
    };
    let wtxn = db
        .begin_write()
        .map_err(|e| Error::Storage(format!("begin write: {e}")))?;
    {
        let meta_table = wtxn
            .open_table(META)
            .map_err(|e| Error::Storage(format!("open meta: {e}")))?;
        let version = meta_table
            .get("version")
            .map_err(|e| Error::Storage(format!("read meta: {e}")))?;
        if version.is_none() {
            return Ok(AnnotationSave::NeedsFull);
        }
    }
    {
        let binaries = wtxn
            .open_table(BINARIES)
            .map_err(|e| Error::Storage(format!("open binaries: {e}")))?;
        let row = binaries
            .get(0u64)
            .map_err(|e| Error::Storage(format!("read binaries: {e}")))?;
        let Some(row) = row else {
            return Ok(AnnotationSave::NeedsFull);
        };
        let persisted: BinaryMeta = decode(&row.value())?;
        if persisted.mapping != meta.mapping {
            let live = live_user_rows_in_wtxn(&wtxn)?;
            if live > 0 {
                let expected = meta.mapping.clone().unwrap_or(StoredMapping::Auto);
                match persisted.mapping {
                    Some(stored) => return Err(mapping_conflict(&stored, live, &expected)),
                    None => return Err(legacy_ambiguous(live, persisted.version)),
                }
            }
            return Ok(AnnotationSave::NeedsFull);
        }
        if !persisted.fast_write_eq(meta) {
            return Ok(AnnotationSave::NeedsFull);
        }
    }
    {
        let mut t = wtxn
            .open_table(ANNOTATIONS)
            .map_err(|e| Error::Storage(format!("open annotations: {e}")))?;
        match encoded {
            Some(s) => {
                t.insert(addr, s)
                    .map_err(|e| Error::Storage(format!("write annotations: {e}")))?;
            }
            None => {
                t.remove(addr)
                    .map_err(|e| Error::Storage(format!("remove annotations: {e}")))?;
            }
        }
    }
    wtxn.commit()
        .map_err(|e| Error::Storage(format!("commit: {e}")))?;
    Ok(AnnotationSave::Fast)
}

/// Persist validated annotation rows in one transaction, for imports.
///
/// Same guards as [`save_annotation`], applied once for the whole batch:
/// reads the persisted `meta`/`binaries` rows inside the write transaction
/// that applies every change, so rows never land on a snapshot written for
/// different bytes by another process. Identity ignores
/// [`BinaryMeta::binary_path`] (see [`BinaryMeta::fast_write_eq`]).
/// On match, upserts (`Some` non-empty)
/// or deletes (`None`) every entry of `changes` and commits once; the
/// `functions`/`xrefs`/`strings` tables are never opened for
/// writing. An empty `changes` map commits nothing and returns
/// [`AnnotationSave::Fast`]. On a fresh DB or any content/revision mismatch
/// under the same mapping, aborts without writing and returns
/// [`AnnotationSave::NeedsFull`]. A populated sidecar under an incompatible
/// mapping (or an ambiguous legacy mapping) errors instead of returning
/// `NeedsFull`, so a batch write never migrates annotations across address
/// spaces. Validate the document fully before calling: this commits
/// everything or nothing at the storage layer, but semantic validation is
/// the caller's job. Never touches the analyzed binary.
///
/// # Errors
/// [`Error::Limit`] when an annotation text exceeds
/// [`MAX_ANNOTATION_BYTES`](super::meta::MAX_ANNOTATION_BYTES), [`Error::Storage`] on any `redb` or encoding
/// failure (including write contention with another process) and on
/// mapping conflicts holding live annotations.
pub fn save_annotation_batch(
    db: &Database,
    meta: &BinaryMeta,
    changes: &BTreeMap<u64, Option<Annotation>>,
) -> Result<AnnotationSave> {
    for ann in changes.values().flatten() {
        check_annotation_text(ann)?;
    }
    if changes.is_empty() {
        return Ok(AnnotationSave::Fast);
    }
    let wtxn = db
        .begin_write()
        .map_err(|e| Error::Storage(format!("begin write: {e}")))?;
    {
        let meta_table = wtxn
            .open_table(META)
            .map_err(|e| Error::Storage(format!("open meta: {e}")))?;
        let version = meta_table
            .get("version")
            .map_err(|e| Error::Storage(format!("read meta: {e}")))?;
        if version.is_none() {
            return Ok(AnnotationSave::NeedsFull);
        }
    }
    {
        let binaries = wtxn
            .open_table(BINARIES)
            .map_err(|e| Error::Storage(format!("open binaries: {e}")))?;
        let row = binaries
            .get(0u64)
            .map_err(|e| Error::Storage(format!("read binaries: {e}")))?;
        let Some(row) = row else {
            return Ok(AnnotationSave::NeedsFull);
        };
        let persisted: BinaryMeta = decode(&row.value())?;
        if persisted.mapping != meta.mapping {
            let live = live_user_rows_in_wtxn(&wtxn)?;
            if live > 0 {
                let expected = meta.mapping.clone().unwrap_or(StoredMapping::Auto);
                match persisted.mapping {
                    Some(stored) => return Err(mapping_conflict(&stored, live, &expected)),
                    None => return Err(legacy_ambiguous(live, persisted.version)),
                }
            }
            return Ok(AnnotationSave::NeedsFull);
        }
        if !persisted.fast_write_eq(meta) {
            return Ok(AnnotationSave::NeedsFull);
        }
    }
    {
        let mut t = wtxn
            .open_table(ANNOTATIONS)
            .map_err(|e| Error::Storage(format!("open annotations: {e}")))?;
        for (&addr, next) in changes {
            match next {
                Some(ann) => {
                    t.insert(addr, json(ann)?)
                        .map_err(|e| Error::Storage(format!("write annotations: {e}")))?;
                }
                None => {
                    t.remove(addr)
                        .map_err(|e| Error::Storage(format!("remove annotations: {e}")))?;
                }
            }
        }
    }
    wtxn.commit()
        .map_err(|e| Error::Storage(format!("commit: {e}")))?;
    Ok(AnnotationSave::Fast)
}

/// Refuse to overwrite a populated snapshot under an incompatible mapping.
///
/// Reads the existing `binaries` row plus live user rows inside the same
/// write transaction the caller will commit, so a concurrent mapping change
/// cannot slip past the check. A fresh DB (no version marker or binary row)
/// never conflicts; an incompatible or ambiguous legacy mapping with live
/// annotations or seeds errors, while an empty sidecar overwrites freely.
fn reject_mapping_overwrite(wtxn: &redb::WriteTransaction, meta: &BinaryMeta) -> Result<()> {
    let version: Option<String> = {
        let t = wtxn
            .open_table(META)
            .map_err(|e| Error::Storage(format!("open meta: {e}")))?;
        t.get("version")
            .map_err(|e| Error::Storage(format!("read meta: {e}")))?
            .map(|v| v.value())
    };
    let Some(_) = version else {
        return Ok(());
    };
    let persisted: Option<BinaryMeta> = {
        let t = wtxn
            .open_table(BINARIES)
            .map_err(|e| Error::Storage(format!("open binaries: {e}")))?;
        match t
            .get(0u64)
            .map_err(|e| Error::Storage(format!("read binaries: {e}")))?
        {
            Some(row) => Some(decode(&row.value())?),
            None => None,
        }
    };
    let Some(persisted) = persisted else {
        return Ok(());
    };
    if persisted.mapping == meta.mapping {
        return Ok(());
    }
    let live = live_user_rows_in_wtxn(wtxn)?;
    if live == 0 {
        return Ok(());
    }
    let expected = meta.mapping.clone().unwrap_or(StoredMapping::Auto);
    match persisted.mapping {
        Some(stored) => Err(mapping_conflict(&stored, live, &expected)),
        None => Err(legacy_ambiguous(live, persisted.version)),
    }
}

/// Persist `meta`, `analysis`, `annotations`, and `seeds` to `db` in one transaction.
///
/// Clears all eight tables first so a smaller re-analysis leaves no stale
/// rows. Row counts are checked against the snapshot budgets before
/// committing, so a snapshot that [`crate::project::store::load`] could not read back is never
/// written. Only block layouts persist (inside their function chunk);
/// instructions re-decode on open.
/// Never touches the analyzed binary. Overwriting a populated sidecar under
/// an incompatible (or ambiguous legacy) mapping errors instead of dropping
/// user rows; use a separate DB path for the new mapping.
///
/// # Errors
/// [`Error::Limit`] when row budgets are exceeded,
/// [`Error::Storage`] on any `redb` or encoding failure, and on mapping
/// conflicts holding live user rows.
pub fn save(
    db: &Database,
    meta: &BinaryMeta,
    analysis: &Analysis,
    annotations: &BTreeMap<u64, Annotation>,
    seeds: &BTreeMap<u64, FuncSeed>,
) -> Result<()> {
    check_analysis_budgets(analysis, annotations, seeds)?;
    let wtxn = db
        .begin_write()
        .map_err(|e| Error::Storage(format!("begin write: {e}")))?;
    reject_mapping_overwrite(&wtxn, meta)?;
    for t in [
        "meta",
        "binaries",
        "functions",
        "xrefs",
        "strings",
        "annotations",
        "func_seeds",
        "diagnostics",
    ] {
        delete_if_exists(&wtxn, t)?;
    }
    {
        let mut t = wtxn
            .open_table(META)
            .map_err(|e| Error::Storage(format!("open meta: {e}")))?;
        t.insert("version", SCHEMA_VERSION.to_string())
            .map_err(|e| Error::Storage(format!("write meta: {e}")))?;
        t.insert("binary_path", meta.binary_path.clone())
            .map_err(|e| Error::Storage(format!("write meta: {e}")))?;
        t.insert("content_hash", meta.content_hash.to_string())
            .map_err(|e| Error::Storage(format!("write meta: {e}")))?;
        t.insert("content_sha256", meta.content_sha256.clone())
            .map_err(|e| Error::Storage(format!("write meta: {e}")))?;
        t.insert("size", meta.size.to_string())
            .map_err(|e| Error::Storage(format!("write meta: {e}")))?;
        t.insert("arch", meta.arch.clone())
            .map_err(|e| Error::Storage(format!("write meta: {e}")))?;
        t.insert("format", meta.format.clone())
            .map_err(|e| Error::Storage(format!("write meta: {e}")))?;
        t.insert(
            "entry",
            meta.entry.map(|e| e.to_string()).unwrap_or_default(),
        )
        .map_err(|e| Error::Storage(format!("write meta: {e}")))?;
    }
    {
        let mut t = wtxn
            .open_table(BINARIES)
            .map_err(|e| Error::Storage(format!("open binaries: {e}")))?;
        t.insert(0u64, json(meta)?)
            .map_err(|e| Error::Storage(format!("write binaries: {e}")))?;
    }
    let layouts = crate::engine::analysis::layout(analysis);
    {
        let mut t = wtxn
            .open_table(FUNCTIONS)
            .map_err(|e| Error::Storage(format!("open functions: {e}")))?;
        for f in &layouts {
            t.insert(f.entry, encode_function(f))
                .map_err(|e| Error::Storage(format!("write functions: {e}")))?;
        }
    }
    {
        let mut t = wtxn
            .open_table(XREFS)
            .map_err(|e| Error::Storage(format!("open xrefs: {e}")))?;
        // Chunked blob rows: one row per xref costs microseconds in
        // debug builds, so fixed 17-byte entries pack `XREFS_PER_ROW`
        // per row behind a count prefix. Chunks stay small enough to
        // pack like small rows.
        for (chunk, group) in analysis.xrefs.chunks(XREFS_PER_ROW).enumerate() {
            let mut w = Writer::new();
            // Infallible: chunks hold at most `XREFS_PER_ROW` entries.
            w.u32(group.len() as u32);
            for x in group {
                w.u64(x.from);
                w.u8(x.kind as u8);
                w.u64(x.to);
            }
            t.insert(chunk as u64, w.finish())
                .map_err(|e| Error::Storage(format!("write xrefs: {e}")))?;
        }
    }
    {
        let mut t = wtxn
            .open_table(STRINGS)
            .map_err(|e| Error::Storage(format!("open strings: {e}")))?;
        // Chunked blob rows like `xrefs`: self-delimiting bodies need no
        // per-row framing beyond the chunk count.
        for (chunk, group) in analysis.strings.chunks(STRINGS_PER_ROW).enumerate() {
            let mut w = Writer::new();
            // Infallible: chunks hold at most `STRINGS_PER_ROW` bodies.
            w.u32(group.len() as u32);
            for h in group {
                w.raw(&encode_string(h));
            }
            t.insert(chunk as u64, w.finish())
                .map_err(|e| Error::Storage(format!("write strings: {e}")))?;
        }
    }
    {
        let mut t = wtxn
            .open_table(ANNOTATIONS)
            .map_err(|e| Error::Storage(format!("open annotations: {e}")))?;
        for (&addr, ann) in annotations {
            if ann.is_empty() {
                continue;
            }
            t.insert(addr, json(ann)?)
                .map_err(|e| Error::Storage(format!("write annotations: {e}")))?;
        }
    }
    {
        let mut t = wtxn
            .open_table(FUNC_SEEDS)
            .map_err(|e| Error::Storage(format!("open func_seeds: {e}")))?;
        for (&addr, seed) in seeds {
            t.insert(addr, json(seed)?)
                .map_err(|e| Error::Storage(format!("write func_seeds: {e}")))?;
        }
    }
    {
        let mut t = wtxn
            .open_table(DIAGNOSTICS)
            .map_err(|e| Error::Storage(format!("open diagnostics: {e}")))?;
        for d in &analysis.diagnostics.records {
            t.insert((d.addr, d.kind as u8), ())
                .map_err(|e| Error::Storage(format!("write diagnostics: {e}")))?;
        }
    }
    wtxn.commit()
        .map_err(|e| Error::Storage(format!("commit: {e}")))?;
    Ok(())
}

/// Replace the whole `decompiled` table with `rows` in one write transaction.
///
/// Rows beyond [`MAX_SNAPSHOT_DECOMPILED`](super::meta::MAX_SNAPSHOT_DECOMPILED) are not written; the returned count is the number written.
/// Rows are JSON like annotations: not hot-path, and inspectable with any
/// `redb` inspector. Bodies stay unresolved (name tokens intact).
///
/// # Errors
/// [`Error::Storage`] on any `redb` or encoding failure.
pub fn save_decompiled(path: &Path, rows: &BTreeMap<u64, DecompiledRow>) -> Result<usize> {
    save_decompiled_rows(path, rows.iter().map(|(&entry, row)| (entry, row)))
}

pub(crate) fn save_decompiled_rows<R: std::borrow::Borrow<DecompiledRow>>(
    path: &Path,
    rows: impl Iterator<Item = (u64, R)>,
) -> Result<usize> {
    let db = open_db(path)?;
    let wtxn = db
        .begin_write()
        .map_err(|e| Error::Storage(format!("begin write: {e}")))?;
    match wtxn.delete_table(DECOMPILED) {
        Ok(_) => {}
        Err(redb::TableError::TableDoesNotExist(_)) => {}
        Err(e) => return Err(Error::Storage(format!("clear decompiled: {e}"))),
    }
    let mut written = 0usize;
    {
        let mut t = wtxn
            .open_table(DECOMPILED)
            .map_err(|e| Error::Storage(format!("open decompiled: {e}")))?;
        for (entry, row) in rows {
            // Consume all rows for the load summary, even past the persistence cap.
            if written == MAX_SNAPSHOT_DECOMPILED {
                continue;
            }
            // JSON like annotations: not hot-path, stays inspectable.
            let encoded = serde_json::to_vec(row.borrow())
                .map_err(|e| Error::Storage(format!("encode row: {e}")))?;
            t.insert(entry, encoded)
                .map_err(|e| Error::Storage(format!("write decompiled: {e}")))?;
            written += 1;
        }
    }
    wtxn.commit()
        .map_err(|e| Error::Storage(format!("commit: {e}")))?;
    Ok(written)
}
