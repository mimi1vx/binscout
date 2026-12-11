//! Versioned, identity-checked annotation interchange.
//!
//! [`AnnotationDocument`] is the portable form of a project's renames and
//! comments: a format [`ANNOTATION_FORMAT_REVISION`], the binary's SHA-256
//! plus size, the effective loader [`mapping`](crate::project::store::StoredMapping),
//! and the sorted non-empty annotation rows. Host paths and analysis
//! snapshots are never included, so a document moves analyst work without
//! leaking machine layout or disposable derived rows.
//!
//! [`build_document`] serializes a project snapshot to capped JSON and
//! [`parse_document`] plus [`validate_document`] check a candidate before
//! anything is written: identity, mapping, duplicates, row/text/storage
//! budgets, rename targets, and merge conflicts. Callers persist only the
//! returned per-address changes in one transaction and update memory only
//! after that commit succeeds, so a failing final row leaves the DB and the
//! in-memory annotations untouched.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::project::store::{self, Annotation, StoredMapping};

pub use crate::project::type_hint::{
    TYPE_HINT_PREFIX, TypeField, TypeHint, format_type_hint, parse_type_hint, parse_type_hint_json,
    type_hint_json,
};

/// Format revision of [`AnnotationDocument`]; imports reject anything else.
pub const ANNOTATION_FORMAT_REVISION: u32 = 1;
/// Cap on serialized interchange documents in both directions (16 MiB).
///
/// Export fails explicitly past this instead of emitting a document the
/// importer cannot accept; import rejects larger inputs before parsing.
pub const MAX_TRANSFER_BYTES: usize = 16 * 1024 * 1024;

/// One portable annotation row: rename and/or comment at `addr`.
///
/// Missing/`null` fields are absent on import (existing values untouched);
/// an empty string clears the supplied field. Export emits only non-empty
/// fields of non-empty rows, sorted by address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnotationRow {
    /// Annotated address (rename rows must be known function entries).
    pub addr: u64,
    /// Function rename (`None` = absent, `Some("")` = clear).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rename: Option<String>,
    /// Free-text comment at any address (`None` = absent, `Some("")` = clear).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// One portable function-seed row: an agent-asserted code address plus an
/// optional 32-bit ARM decode mode.
///
/// Exported for every stored [`crate::project::store::FuncSeed`], including excluded
/// rows: exclusion is analyst data ("this isn't a function") and must
/// survive transfers. Rows sort by address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuncSeedRow {
    /// Asserted code address (any address, like comments).
    pub addr: u64,
    /// Decode-mode override (`"arm"`/`"thumb"`; absent = project arch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<crate::engine::analysis::SeedMode>,
    /// Whether the address is excluded from seeding (kept as data).
    #[serde(default)]
    pub excluded: bool,
}

/// Portable annotation set for one binary under one loader mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnotationDocument {
    /// Format revision (see [`ANNOTATION_FORMAT_REVISION`]).
    pub revision: u32,
    /// Lowercase hex SHA-256 of the analyzed binary.
    pub sha256: String,
    /// Binary size in bytes.
    pub size: u64,
    /// Effective loader mapping the rows were taken over.
    pub mapping: StoredMapping,
    /// Non-empty rows, sorted by address.
    pub annotations: Vec<AnnotationRow>,
    /// Stored function seeds, sorted by address (excluded rows included).
    ///
    /// Defaults to empty so documents written before seed transfer still
    /// import; the format revision is unchanged (additive field).
    #[serde(default)]
    pub func_seeds: Vec<FuncSeedRow>,
}

/// Import outcome: document rows seen and stored addresses changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportSummary {
    /// Rows in the imported document.
    pub rows: usize,
    /// Addresses whose stored annotation changed (upserts plus removals).
    pub changed: usize,
}

/// Serialize `annotations` and `seeds` to a capped interchange document.
///
/// Rows come out sorted by address (the maps' order) with empty
/// annotation rows and empty fields dropped; every seed row (including
/// excluded ones) is exported. Pure read: no sidecar or binary is touched.
///
/// # Errors
/// [`Error::Limit`] when a field exceeds
/// [`MAX_ANNOTATION_BYTES`](crate::project::store::MAX_ANNOTATION_BYTES), when live rows
/// exceed [`MAX_SNAPSHOT_ANNOTATIONS`](crate::project::store::MAX_SNAPSHOT_ANNOTATIONS)
/// or stored seeds exceed
/// [`MAX_SNAPSHOT_SEEDS`](crate::project::store::MAX_SNAPSHOT_SEEDS), or when the
/// serialized document exceeds [`MAX_TRANSFER_BYTES`]
/// (explicit failure, never truncation); [`Error::Storage`] on encoding
/// failure.
pub fn build_document(
    sha256: &str,
    size: u64,
    mapping: &StoredMapping,
    annotations: &BTreeMap<u64, Annotation>,
    seeds: &BTreeMap<u64, crate::project::store::FuncSeed>,
) -> Result<String> {
    let mut rows = Vec::new();
    for (&addr, ann) in annotations {
        if ann.is_empty() {
            continue;
        }
        let rename = ann.name.clone().filter(|s| !s.is_empty());
        let comment = ann.comment.clone().filter(|s| !s.is_empty());
        if rename.is_none() && comment.is_none() {
            continue;
        }
        if rows.len() >= store::MAX_SNAPSHOT_ANNOTATIONS {
            return Err(Error::Limit("annotation export exceeds cap".to_string()));
        }
        for (label, s) in [("rename", &rename), ("comment", &comment)] {
            if let Some(t) = s
                && t.len() > store::MAX_ANNOTATION_BYTES
            {
                return Err(Error::Limit(format!(
                    "annotation {label} of {} bytes exceeds {}",
                    t.len(),
                    store::MAX_ANNOTATION_BYTES
                )));
            }
        }
        rows.push(AnnotationRow {
            addr,
            rename,
            comment,
        });
    }
    let doc = AnnotationDocument {
        revision: ANNOTATION_FORMAT_REVISION,
        sha256: sha256.to_string(),
        size,
        mapping: mapping.clone(),
        annotations: rows,
        func_seeds: seeds
            .iter()
            .map(|(&addr, s)| FuncSeedRow {
                addr,
                mode: s.mode,
                excluded: s.excluded,
            })
            .collect(),
    };
    let text = serde_json::to_string(&doc)
        .map_err(|e| Error::Storage(format!("encode annotation document: {e}")))?;
    if text.len() > MAX_TRANSFER_BYTES {
        return Err(Error::Limit(format!(
            "annotation export of {} bytes exceeds the {MAX_TRANSFER_BYTES}-byte import cap; split or clear annotations instead of truncating",
            text.len()
        )));
    }
    Ok(text)
}

/// Parse and size-check a candidate interchange document.
///
/// # Errors
/// [`Error::Limit`] when the input exceeds [`MAX_TRANSFER_BYTES`];
/// [`Error::Invalid`] when it is not a JSON annotation document.
pub fn parse_document(text: &str) -> Result<AnnotationDocument> {
    if text.len() > MAX_TRANSFER_BYTES {
        return Err(Error::Limit(format!(
            "annotation document of {} bytes exceeds the {MAX_TRANSFER_BYTES}-byte cap",
            text.len()
        )));
    }
    serde_json::from_str(text)
        .map_err(|e| Error::Invalid(format!("malformed annotation document: {e}")))
}

/// Whether `s` is a 64-char lowercase hex digest (malformed identity).
fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate a parsed document against the open project and merge it over
/// `current`, returning the per-address changes to persist.
///
/// `None` values delete the stored row; only addresses whose stored state
/// changes are returned, so an idempotent re-import yields no writes. Pure:
/// `current` is never mutated, letting callers commit first and update
/// memory only on success.
///
/// Default (`overwrite == false`) fails on any supplied field that differs
/// from a present existing value; equal values are idempotent and absent
/// existing values fill freely. `overwrite == true` replaces supplied
/// fields only (absent fields untouched, empty strings clear). Rows outside
/// the document are never touched.
///
/// # Errors
/// [`Error::Invalid`] on unsupported revisions, malformed identity,
/// duplicate addresses, field-less rows, and default-mode conflicts;
/// [`Error::Storage`] on SHA-256/size/mapping mismatches;
/// [`Error::NotFound`] when a non-empty rename targets an unknown function
/// entry; [`Error::Limit`] past field/row budgets.
#[allow(clippy::too_many_arguments)]
pub fn validate_document(
    doc: &AnnotationDocument,
    expected_sha256: &str,
    expected_size: u64,
    expected_mapping: &StoredMapping,
    is_function: &dyn Fn(u64) -> bool,
    current: &BTreeMap<u64, Annotation>,
    overwrite: bool,
) -> Result<BTreeMap<u64, Option<Annotation>>> {
    if doc.revision != ANNOTATION_FORMAT_REVISION {
        return Err(Error::Invalid(format!(
            "unsupported annotation revision {} (expected {ANNOTATION_FORMAT_REVISION})",
            doc.revision
        )));
    }
    if !is_digest(&doc.sha256) {
        return Err(Error::Invalid(
            "malformed annotation identity: sha256 must be 64 hex chars".to_string(),
        ));
    }
    if doc.sha256 != expected_sha256 || doc.size != expected_size {
        return Err(Error::Storage(format!(
            "annotation identity mismatch: document is sha256 {} size {}, but project is sha256 {expected_sha256} size {expected_size}",
            doc.sha256, doc.size
        )));
    }
    if doc.mapping != *expected_mapping {
        return Err(Error::Storage(format!(
            "annotation mapping mismatch: document holds annotations under {}, but project uses {}; use the mapping the document was exported from (annotations are never remapped)",
            doc.mapping.describe(),
            expected_mapping.describe()
        )));
    }
    let mut seen = BTreeSet::new();
    for row in &doc.annotations {
        if !seen.insert(row.addr) {
            return Err(Error::Invalid(format!(
                "duplicate annotation address {:#x}",
                row.addr
            )));
        }
        if row.rename.is_none() && row.comment.is_none() {
            return Err(Error::Invalid(format!(
                "annotation row at {:#x} has neither rename nor comment",
                row.addr
            )));
        }
        for (label, s) in [("rename", &row.rename), ("comment", &row.comment)] {
            if let Some(t) = s
                && t.len() > store::MAX_ANNOTATION_BYTES
            {
                return Err(Error::Limit(format!(
                    "annotation {label} of {} bytes exceeds {}",
                    t.len(),
                    store::MAX_ANNOTATION_BYTES
                )));
            }
        }
        if let Some(name) = &row.rename
            && !name.is_empty()
            && !is_function(row.addr)
        {
            return Err(Error::NotFound(format!(
                "rename target {:#x} is not a known function",
                row.addr
            )));
        }
    }
    let mut changes: BTreeMap<u64, Option<Annotation>> = BTreeMap::new();
    let mut live_after: usize = current.values().filter(|a| !a.is_empty()).count();
    for row in &doc.annotations {
        let existing = current.get(&row.addr);
        let mut merged = existing.cloned().unwrap_or_default();
        for (label, supplied) in [("rename", &row.rename), ("comment", &row.comment)] {
            if let Some(v) = supplied {
                let new_val = (!v.is_empty()).then(|| v.clone());
                let old_val = if label == "rename" {
                    &merged.name
                } else {
                    &merged.comment
                };
                if !overwrite && old_val.is_some() && *old_val != new_val {
                    return Err(Error::Invalid(format!(
                        "annotation conflict at {:#x}: existing {label} differs (import with overwrite to replace supplied fields)",
                        row.addr
                    )));
                }
                if label == "rename" {
                    merged.name = new_val;
                } else {
                    merged.comment = new_val;
                }
            }
        }
        let next = (!merged.is_empty()).then_some(merged);
        if next.as_ref() != existing {
            match (&existing, &next) {
                (None, Some(_)) => live_after += 1,
                (Some(_), None) => live_after -= 1,
                _ => {}
            }
            if live_after > store::MAX_SNAPSHOT_ANNOTATIONS {
                return Err(Error::Limit("annotation import exceeds cap".to_string()));
            }
            changes.insert(row.addr, next);
        }
    }
    Ok(changes)
}

/// Apply validated `changes` to `annotations` (`None` deletes the row).
///
/// Call only after the backing transaction commits, so memory tracks the DB.
pub fn apply_changes(
    annotations: &mut BTreeMap<u64, Annotation>,
    changes: &BTreeMap<u64, Option<Annotation>>,
) {
    for (&addr, next) in changes {
        match next {
            Some(ann) => {
                annotations.insert(addr, ann.clone());
            }
            None => {
                annotations.remove(&addr);
            }
        }
    }
}

/// Validate a document's seed rows against the open project and merge them
/// over `current`, returning the per-address changes to persist.
///
/// Modes are only meaningful on 32-bit ARM projects (`Arm32`/`Thumb`):
/// any other project rejects a supplied mode with [`Error::Invalid`].
/// Default (`overwrite == false`) fails when an existing row differs in
/// mode or exclusion; `overwrite == true` replaces whole rows. Excluded
/// rows never seed analysis but persist as data. Pure: `current` is never
/// mutated, letting callers commit first and update memory only on success.
///
/// # Errors
/// [`Error::Invalid`] on duplicate addresses and default-mode conflicts;
/// [`Error::Limit`] past the seed row budget.
pub fn validate_seed_rows(
    rows: &[FuncSeedRow],
    project_arch: crate::arch::Arch,
    current: &BTreeMap<u64, crate::project::store::FuncSeed>,
    overwrite: bool,
) -> Result<BTreeMap<u64, Option<crate::project::store::FuncSeed>>> {
    use crate::arch::Arch;
    let arm = matches!(project_arch, Arch::Arm32 | Arch::Thumb);
    let mut seen = BTreeSet::new();
    for row in rows {
        if !seen.insert(row.addr) {
            return Err(Error::Invalid(format!(
                "duplicate func seed address {:#x}",
                row.addr
            )));
        }
        if row.mode.is_some() && !arm {
            return Err(Error::Invalid(format!(
                "func seed mode at {:#x} needs a 32-bit ARM project (arch {})",
                row.addr,
                crate::project::store::arch_name(project_arch),
            )));
        }
    }
    let mut changes: BTreeMap<u64, Option<crate::project::store::FuncSeed>> = BTreeMap::new();
    let mut total = current.len();
    for row in rows {
        let next = crate::project::store::FuncSeed {
            mode: row.mode,
            excluded: row.excluded,
        };
        match current.get(&row.addr) {
            Some(existing) if *existing == next => {}
            Some(_) if !overwrite => {
                return Err(Error::Invalid(format!(
                    "func seed conflict at {:#x} (import with overwrite to replace)",
                    row.addr
                )));
            }
            None => {
                total += 1;
                if total > store::MAX_SNAPSHOT_SEEDS {
                    return Err(Error::Limit("func seed import exceeds cap".to_string()));
                }
                changes.insert(row.addr, Some(next));
            }
            Some(_) => {
                changes.insert(row.addr, Some(next));
            }
        }
    }
    Ok(changes)
}

/// Apply validated seed `changes` to `seeds` (`None` deletes the row).
///
/// Call only after the backing transaction commits, so memory tracks the DB.
pub fn apply_seed_changes(
    seeds: &mut BTreeMap<u64, crate::project::store::FuncSeed>,
    changes: &BTreeMap<u64, Option<crate::project::store::FuncSeed>>,
) {
    for (&addr, next) in changes {
        match next {
            Some(seed) => {
                seeds.insert(addr, *seed);
            }
            None => {
                seeds.remove(&addr);
            }
        }
    }
}

/// Build a portable annotation document over this project's identity.
///
/// The crate-internal seam behind [`crate::project::diff::transfer_renames`]:
/// the caller supplies rename rows addressed in this project and this
/// wraps them in an [`AnnotationDocument`] carrying
/// this binary's SHA-256 plus size and loader mapping, so the result
/// imports through [`crate::project::annotate::Annotate::import_annotations`] unchanged. Read-only:
/// no sidecar is created or modified.
///
/// # Errors
/// [`Error::Invalid`] on duplicate or field-less rows,
/// [`Error::NotFound`] when a rename targets an unknown function entry,
/// [`Error::Limit`] past field, row, or document budgets,
/// [`Error::Storage`] when the binary cannot be re-read for its digest.
/// Build a rename-transfer document over explicit identity inputs.
///
/// `is_function` gates rename targets (paired side-B entries); `rows` are
/// validated exactly like an import (duplicates, empty rows, text budgets,
/// rename targets, row and document caps) and stamped with the given
/// digest, size, and mapping. Strictly read-only.
///
/// # Errors
/// [`Error::Invalid`] on duplicates, empty rows, or unknown rename
/// targets; [`Error::Limit`] past row/text budgets; [`Error::Storage`] on
/// encoding failure.
pub fn transfer_document(
    rows: Vec<AnnotationRow>,
    is_function: &dyn Fn(u64) -> bool,
    sha256: &str,
    size: u64,
    mapping: &StoredMapping,
) -> Result<AnnotationDocument> {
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
                && t.len() > crate::project::store::MAX_ANNOTATION_BYTES
            {
                return Err(Error::Limit(format!(
                    "transfer {label} of {} bytes exceeds {}",
                    t.len(),
                    crate::project::store::MAX_ANNOTATION_BYTES
                )));
            }
        }
        if let Some(name) = &row.rename
            && !name.is_empty()
            && !is_function(row.addr)
        {
            return Err(Error::NotFound(format!(
                "rename target {:#x} is not a known function",
                row.addr
            )));
        }
    }
    if sorted.len() > crate::project::store::MAX_SNAPSHOT_ANNOTATIONS {
        return Err(Error::Limit("transfer exceeds cap".to_string()));
    }
    let doc = AnnotationDocument {
        revision: ANNOTATION_FORMAT_REVISION,
        sha256: sha256.to_string(),
        size,
        mapping: mapping.clone(),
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
