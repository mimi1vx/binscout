//! M5 persist: `redb` project store plus annotations.
//!
//! One project DB holds a single binary's snapshot: the [`BinaryMeta`] row,
//! one function row per function (carrying that function's block layouts),
//! [`crate::engine::analysis::Xref`] entries in chunks, extracted [`crate::scan::strings::StringHit`] bodies in chunks,
//! and user [`Annotation`]s.
//! Metadata, annotations, user seeds, and decompiled rows stay JSON so they remain readable
//! with any `redb` inspector; derived rows (functions, xrefs, strings,
//! diagnostics) are compact little-endian binary. Per-instruction JSON
//! objects, `0x`-hex twins, and `format!`-built keys once made small
//! binaries produce ~20x sidecars, so derived tables use binary values
//! (functions and diagnostics keep tuple keys) or small chunked blobs
//! (xrefs and strings) with integer keys and no duplicated hex.
//!
//! Chunking keeps single values small enough to pack like small rows while
//! row visits stay in the dozens: cache-hit opens decode tens of rows
//! instead of tens of thousands.
//!
//! Block layouts store address ranges plus per-instruction sizes only;
//! instructions are
//! re-decoded from the binary on open (see
//! [`Analysis::rebuild`](crate::engine::analysis::rebuild)). Caching rendered
//! instructions made small binaries produce huge sidecars, so derived text
//! is never persisted.
//!
//! [`save`] rewrites every table in one transaction; [`load`] rebuilds the
//! skeleton [`Loaded`] snapshot and the caller re-decodes instructions via
//! [`Analysis::rebuild`](crate::engine::analysis::rebuild), returning stored
//! annotations untouched. [`load_cached`] filters by content hash plus
//! SHA-256 and size, loader
//! mapping, and analysis revision in one read transaction: matching
//! snapshots load the skeleton fully, stale ones (different content, mapping,
//! revision, or an older schema version) return metadata plus annotations
//! without decoding the discarded derived rows (see its stale-cache
//! policy). A mapping mismatch over a populated annotation sidecar errors
//! with a separate-DB message instead of reusing layouts or remapping
//! annotations. Callers detect a changed binary by comparing
//! [`content_hash`] against [`BinaryMeta::content_hash`]: re-analysis runs,
//! same-mapping annotations carry over by address when
//! [`stale_carry_plausible`] holds, and only an explicit
//! [`save`] writes — the analyzed binary itself is only ever read.

mod codec;
mod meta;
mod read;
mod write;

use std::path::Path;

use redb::{Database, ReadableDatabase};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use read::read_meta_row;

pub(crate) use meta::check_annotation_len;
pub use meta::{
    ANALYSIS_REVISION, Annotation, BinaryMeta, DebugId, DecompiledRow, FuncSeed,
    MAX_ANNOTATION_BYTES, MAX_SNAPSHOT_ANNOTATIONS, MAX_SNAPSHOT_BLOCKS, MAX_SNAPSHOT_DECOMPILED,
    MAX_SNAPSHOT_DIAGNOSTICS, MAX_SNAPSHOT_FUNCTIONS, MAX_SNAPSHOT_INFERRED_EDGES,
    MAX_SNAPSHOT_SEEDS, MAX_SNAPSHOT_STRINGS, MAX_SNAPSHOT_XREFS, SCHEMA_VERSION, StoredMapping,
    arch_name, compact_db, content_hash, db_file_size, default_db_path, format_name, parse_arch,
    parse_format, seeds_hash, stale_carry_plausible,
};
pub use read::{
    Loaded, MetaState, Snapshot, load, load_cached, load_decompiled, load_meta_and_annotations,
};
pub(crate) use write::save_decompiled_rows;
pub use write::{AnnotationSave, save, save_annotation, save_annotation_batch, save_decompiled};

/// Open (creating if needed) the project DB at `path`.
///
/// Scope this to writers ([`save`], [`save_annotation`], [`compact_db`]):
/// read paths take [`open_db_read_only`] so a large sidecar costs no
/// write-side open work and reads never create the file.
///
/// # Errors
/// [`Error::Storage`] when the file cannot be created or opened.
pub fn open_db(path: &Path) -> Result<Database> {
    Database::create(path).map_err(|e| Error::Storage(format!("open db: {e}")))
}

/// Open the project DB at `path` for reads only.
///
/// Unlike [`open_db`] this never creates the file, never takes the write
/// lock, and skips write-side open work that scales with the file (debug
/// builds of `redb` walk every page on writable open, which made opening a
/// small binary against a large stale sidecar cost seconds and hundreds of
/// megabytes). All read opens use this; writers
/// open separately via [`open_db`].
///
/// # Errors
/// [`Error::Storage`] when the file does not exist or cannot be opened.
pub fn open_db_read_only(path: &Path) -> Result<redb::ReadOnlyDatabase> {
    redb::Database::builder()
        .open_read_only(path)
        .map_err(|e| Error::Storage(format!("open db: {e}")))
}

/// Read only the snapshot identity row of `db`.
///
/// Lets open paths check the cheap identity (version, content hash, size,
/// mapping, analysis revision) before paying for a SHA-256 over the input:
/// only a tentative match needs the wide hash to confirm the cache hit.
/// Accepts any readable handle, like [`load_cached`].
///
/// # Errors
/// [`Error::Storage`] on unreadable or undecodable metadata.
pub fn read_meta(db: &impl ReadableDatabase) -> Result<Option<BinaryMeta>> {
    let rtxn = db
        .begin_read()
        .map_err(|e| Error::Storage(format!("begin read: {e}")))?;
    read_meta_row(&rtxn)
}

fn json<T: Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|e| Error::Storage(format!("encode row: {e}")))
}

fn decode<T: for<'de> Deserialize<'de>>(s: &str) -> Result<T> {
    serde_json::from_str(s).map_err(|e| Error::Storage(format!("decode row: {e}")))
}
