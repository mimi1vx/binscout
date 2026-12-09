#![warn(missing_docs)]
//! binscout core: headless agent-first binary analysis.

pub mod analysis;
pub mod annotations;
pub mod crypto;
pub mod db;
pub mod diff;
pub mod disasm;
pub mod error;
pub mod flirt;
pub mod gopclntab;
pub mod headers;
pub mod ir;
pub mod loader;
pub mod mcp;
pub mod patch;
pub mod protocol;
pub mod pseudo;
pub mod search;
pub mod snapshot;
pub mod stackstrings;
pub mod yara;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::analysis::{AnalysisSummary, DiagnosticKind, SeedMode, StringsFilter, Xref, XrefKind};
use crate::db::{Annotation, ProjectInfo};
use crate::error::{Error, Result};
use crate::loader::strings::StringHit;
use crate::loader::{LoadedBinary, RawOptions, load_raw, load_raw_vec, load_with_debug};
use crate::protocol::{MAX_ROWS, Page, page_envelope};
use crate::search::{ByteMatch, BytePattern};
use crate::snapshot::Snapshot;

/// Crate version, also served via CLI `--version` and MCP `project_info`.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Parse an explicit raw architecture name.
///
/// Accepts the ten disassembler modes (`x86_64`, `x86_32`, `aarch64`,
/// `arm32`, `thumb`, `riscv32`, `riscv64`, `mips32`, `ppc32`, `ppc64`), case-insensitively.
/// `mips32` decodes little-endian words (see [`crate::disasm`]).
///
/// # Errors
/// [`Error::Invalid`] for anything else.
pub fn parse_raw_arch(s: &str) -> Result<crate::disasm::Arch> {
    match s.to_lowercase().as_str() {
        "x86_64" => Ok(crate::disasm::Arch::X86_64),
        "x86_32" => Ok(crate::disasm::Arch::X86_32),
        "aarch64" => Ok(crate::disasm::Arch::Aarch64),
        "arm32" => Ok(crate::disasm::Arch::Arm32),
        "thumb" => Ok(crate::disasm::Arch::Thumb),
        "riscv32" => Ok(crate::disasm::Arch::Riscv32),
        "riscv64" => Ok(crate::disasm::Arch::Riscv64),
        "mips32" => Ok(crate::disasm::Arch::Mips32),
        "ppc32" => Ok(crate::disasm::Arch::Ppc32),
        "ppc64" => Ok(crate::disasm::Arch::Ppc64),
        _ => Err(Error::Invalid(format!(
            "unknown arch: {s:?} (expected one of x86_64, x86_32, aarch64, arm32, thumb, riscv32, riscv64, mips32, ppc32, ppc64)"
        ))),
    }
}

/// Parse the shared explicit-raw options used by the CLI (`--raw --arch
/// --base [--entry]`) and MCP (`raw: {arch, base, entry?}`).
///
/// `raw` is the explicit-mode flag; `arch`/`base`/`entry` are the raw-only
/// strings. Returns `None` for auto mode (unchanged container detection
/// with raw x86-64-at-0 fallback) and `Some` for explicit raw. Entry
/// range/alignment and base-plus-length overflow are validated later in
/// [`crate::loader::load_raw`], so explicit failures error without falling
/// back to another mode.
///
/// # Errors
/// [`Error::Invalid`] when raw-only options appear without raw mode, when
/// `arch`/`base` are missing in raw mode, or on bad arch/address strings.
pub fn parse_raw_options(
    raw: bool,
    arch: Option<&str>,
    base: Option<&str>,
    entry: Option<&str>,
) -> Result<Option<RawOptions>> {
    if !raw {
        if arch.is_some() || base.is_some() || entry.is_some() {
            return Err(Error::Invalid(
                "raw options (--arch/--base/--entry) require --raw (or MCP raw object)".to_string(),
            ));
        }
        return Ok(None);
    }
    let Some(arch) = arch else {
        return Err(Error::Invalid(
            "explicit raw mode requires --arch (or MCP raw.arch)".to_string(),
        ));
    };
    let Some(base) = base else {
        return Err(Error::Invalid(
            "explicit raw mode requires --base (or MCP raw.base)".to_string(),
        ));
    };
    Ok(Some(RawOptions {
        base: parse_addr(base)?,
        arch: parse_raw_arch(arch)?,
        entry: entry.map(parse_addr).transpose()?,
    }))
}

/// Explicit debug inputs for an open: local PDB and external DWARF files.
///
/// Both paths open as local files and read under the same input cap as the
/// binary; a URL-looking value is just a (nonexistent) local path, never a
/// fetch. The inputs join the snapshot identity (see
/// [`crate::db::DebugId`]), so the same sidecar opened with and without
/// them re-analyzes instead of replaying stale layouts.
#[derive(Debug, Clone, Default)]
pub struct DebugOptions {
    /// `--pdb` path: PDB bytes for a PE binary (never fetched).
    pub pdb: Option<PathBuf>,
    /// `--debug-file` path: external linked DWARF object.
    pub debug_file: Option<PathBuf>,
}

/// Open a binary with an optional explicit raw mapping, an optional fat
/// Mach-O slice selection, optional explicit debug inputs, and an optional
/// explicit DB path.
///
/// Shared by the CLI and MCP so every binary-taking operation interprets
/// options identically: `raw` `Some` opens the explicit mapping with no
/// fallback, `fat_arch` `Some` analyzes that fat slice (passed through
/// unchanged to [`crate::loader::load_with_slice`]; missing/unknown
/// selections on fat input error listing the available archs, and any
/// selection on thin input errors), `debug` attaches DWARF/PDB function
/// rows (see [`DebugOptions`]), and `None` preserves auto detection
/// (container parse with raw x86-64-at-0 fallback, no debug files). Raw and fat
/// selections are exclusive. Reads never save or create the sidecar.
///
/// # Errors
/// Same as [`Project::open`] plus raw-mapping validation from
/// [`crate::loader::load_raw`], plus [`Error::Invalid`] when raw and fat
/// selections are combined, plus [`Error::Io`]/[`Error::NotFound`] when a
/// debug file cannot be read, plus [`Error::Invalid`] when the DB path
/// resolves to the analyzed binary.
pub fn open_mapped(
    binary: &Path,
    db: Option<&Path>,
    raw: Option<RawOptions>,
    fat_arch: Option<&str>,
    debug: &DebugOptions,
) -> Result<Project> {
    let owned;
    let db_path = match db {
        Some(p) => p,
        None => {
            owned = db::default_db_path(binary);
            // Borrow lives until the open call below returns.
            &owned
        }
    };
    match (raw, fat_arch) {
        (Some(_), Some(_)) => Err(Error::Invalid(
            "--raw and --fat-arch are exclusive (or MCP raw with fat_arch)".to_string(),
        )),
        // Raw plus `--pdb` is rejected: RVAs need an image base the
        // explicit mapping does not name. Raw plus `--debug-file` flows
        // through the debug-aware open below.
        (Some(opts), None) => {
            if debug.pdb.is_some() {
                return Err(Error::Invalid(
                    "--pdb needs a container binary, not explicit --raw (no image base)"
                        .to_string(),
                ));
            }
            Snapshot::open_inner(binary, db_path, Some(opts), None, debug)
                .map(|snapshot| Project { snapshot })
        }
        (None, Some(arch)) => Snapshot::open_inner(binary, db_path, None, Some(arch), debug)
            .map(|snapshot| Project { snapshot }),
        (None, None) => Snapshot::open_inner(binary, db_path, None, None, debug)
            .map(|snapshot| Project { snapshot }),
    }
}

/// [`open_mapped`] for loader-only commands: explicit DB path (or the
/// default sidecar), explicit raw mapping, fat Mach-O slice selection, and
/// explicit debug inputs interpreted identically, returning
/// [`LoaderOpened`] so cache hits skip instruction re-decode (see
/// [`Project::open_loader_only`]).
///
/// # Errors
/// Same as [`open_mapped`].
pub fn open_mapped_loader_only(
    binary: &Path,
    db: Option<&Path>,
    raw: Option<RawOptions>,
    fat_arch: Option<&str>,
    debug: &DebugOptions,
) -> Result<LoaderOpened> {
    let owned;
    let db_path = match db {
        Some(p) => p,
        None => {
            owned = db::default_db_path(binary);
            // Borrow lives until the open call below returns.
            &owned
        }
    };
    match (raw, fat_arch) {
        (Some(_), Some(_)) => Err(Error::Invalid(
            "--raw and --fat-arch are exclusive (or MCP raw with fat_arch)".to_string(),
        )),
        _ => Project::open_loader_only(binary, db_path, raw, fat_arch, debug),
    }
}

/// Cache identity for an open request: explicit raw wins, else the fat
/// slice selection, else auto detection. Raw and fat are exclusive.
fn mapping_for(raw: Option<RawOptions>, fat_arch: Option<&str>) -> Result<db::StoredMapping> {
    match (raw, fat_arch) {
        (Some(_), Some(_)) => Err(Error::Invalid(
            "--raw and --fat-arch are exclusive (or MCP raw with fat_arch)".to_string(),
        )),
        (Some(opts), None) => Ok(db::StoredMapping::for_request(Some(opts))),
        (None, Some(arch)) => Ok(db::StoredMapping::for_fat_slice(arch)),
        (None, None) => Ok(db::StoredMapping::for_request(None)),
    }
}

/// True when both paths name the same file: canonicalized equality, or
/// equal `(dev, ino)` on unix (catches hard links). Best-effort:
/// unresolvable paths simply do not match.
pub(crate) fn same_file(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b))
        && ca == cb
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b))
            && ma.dev() == mb.dev()
            && ma.ino() == mb.ino()
        {
            return true;
        }
    }
    false
}

/// Reject a `--db` path that resolves to the analyzed binary.
///
/// The sidecar is rewritten by [`Snapshot::save`], so opening with the
/// binary as its own DB would overwrite the input. Symlinks resolve via
/// `canonicalize`; hard links share `(dev, ino)` on unix. Best-effort:
/// unresolvable paths simply do not match.
fn reject_db_is_binary(binary: &Path, db_path: &Path) -> Result<()> {
    if !db_path.exists() {
        return Ok(());
    }
    if same_file(binary, db_path) {
        return Err(Error::Invalid(
            "--db must not be the analyzed binary".to_string(),
        ));
    }
    Ok(())
}

/// Shared open prologue for `Snapshot::open_inner` and the loader-only
/// open: input bytes plus content identity (hash, SHA-256, size), the
/// effective loader mapping, and the read-only snapshot lookup.
///
/// The snapshot read is metadata-first over a read-only handle: cache
/// identity covers content hash plus SHA-256 and size, loader mapping,
/// explicit debug inputs, and analysis revision before any layout replay
/// (see `db::load_cached`), and the read-only open itself costs nothing
/// proportional to the file. Reads never save and never create the sidecar.
///
/// SHA-256 is computed only for a tentative match: the cheap identity
/// (schema version, content hash, size, mapping, analysis revision) is
/// checked against the stored row first, and only an agreement pays for the
/// wide hash that confirms the hit. `sha256` is empty when no sidecar
/// agrees, and the project computes it on first use (see
/// [`Snapshot::ensure_sha256`]).
struct OpenInputs {
    bytes: Vec<u8>,
    hash: u64,
    sha256: String,
    size: u64,
    mapping: db::StoredMapping,
    cached: Option<db::Snapshot>,
    debug: OpenDebug,
}

/// Explicit debug files read for one open: identity plus bytes.
///
/// The bytes feed analysis on a snapshot miss and are dropped from memory
/// once the open completes; the id always joins the cache identity.
struct OpenDebug {
    id: db::DebugId,
    inputs: crate::loader::debuginfo::DebugInputs,
}

/// Cheap snapshot identity without the wide hash: mirrors the
/// [`db::load_cached`] gates before its SHA-256 comparison, so a `true`
/// here means the stored row is worth confirming with SHA-256.
fn snapshot_fast_matches(
    meta: &db::BinaryMeta,
    hash: u64,
    size: u64,
    mapping: &db::StoredMapping,
    debug: &db::DebugId,
) -> bool {
    meta.version == db::SCHEMA_VERSION
        && meta.content_hash == hash
        && meta.size == size
        && meta.mapping.as_ref() == Some(mapping)
        && meta.analysis_rev == Some(db::ANALYSIS_REVISION)
        && meta.debug == *debug
}

/// Cache a computed SHA-256 digest, or defer it: an empty digest means the
/// open skipped the wide hash (no tentative snapshot match) and the project
/// computes it on first use (see [`Snapshot::ensure_sha256`]).
fn cache_sha256(sha256: String) -> OnceLock<String> {
    if sha256.is_empty() {
        OnceLock::new()
    } else {
        OnceLock::from(sha256)
    }
}

fn read_open_inputs(
    binary: &Path,
    db_path: &Path,
    raw: Option<RawOptions>,
    fat_arch: Option<&str>,
    debug: &DebugOptions,
) -> Result<OpenInputs> {
    reject_db_is_binary(binary, db_path)?;
    // Single-open bounded read: one handle, chunked with checked
    // accumulation, so a growing file cannot slip past a stat cap.
    let bytes = read_input_bytes(binary)?;
    let hash = db::content_hash(&bytes);
    let size = bytes.len() as u64;
    let mapping = mapping_for(raw, fat_arch)?;
    let debug = read_debug_inputs(debug)?;
    let (cached, sha256) = if db_path.exists() {
        match db::open_db_read_only(db_path) {
            Ok(db) => {
                // Metadata first: only a cheap-identity agreement pays for
                // SHA-256. An empty digest never confirms a hit (stored rows
                // always carry a real one), so the mismatch path below
                // reproduces the stale/error outcomes exactly.
                let tentative = match db::read_meta(&db)? {
                    Some(meta) => snapshot_fast_matches(&meta, hash, size, &mapping, &debug.id),
                    None => false,
                };
                let sha256 = if tentative {
                    crate::annotations::sha256_hex(&bytes)
                } else {
                    String::new()
                };
                let snap = db::load_cached(&db, hash, &sha256, size, &mapping, &debug.id)?;
                (Some(snap), sha256)
            }
            // Raced with a concurrent sidecar deletion: read as absent.
            Err(_) if !db_path.exists() => (None, String::new()),
            Err(e) => return Err(e),
        }
    } else {
        (None, String::new())
    };
    Ok(OpenInputs {
        bytes,
        hash,
        sha256,
        size,
        mapping,
        cached,
        debug,
    })
}

/// Read explicit debug files for one open: local paths only, bounded like
/// the binary.
///
/// A missing or unreadable file errors here (never a silent no-debug open);
/// a URL-looking value is just a nonexistent local path, never a fetch.
/// Identity is the content hash plus size per file, so identical bytes
/// under different paths share snapshots.
///
/// # Errors
/// [`Error::NotFound`] when a path does not exist, [`Error::Limit`] past
/// the input cap, [`Error::Io`] on I/O failure.
fn read_debug_inputs(debug: &DebugOptions) -> Result<OpenDebug> {
    let mut id = db::DebugId::default();
    let mut inputs = crate::loader::debuginfo::DebugInputs::none();
    if let Some(path) = &debug.pdb {
        let bytes = read_input_bytes(path)?;
        id.pdb_hash = db::content_hash(&bytes);
        id.pdb_size = bytes.len() as u64;
        inputs.pdb = Some(crate::loader::debuginfo::DebugFile {
            bytes,
            label: format!("--pdb {}", path.display()),
        });
    }
    if let Some(path) = &debug.debug_file {
        let bytes = read_input_bytes(path)?;
        id.dwarf_hash = db::content_hash(&bytes);
        id.dwarf_size = bytes.len() as u64;
        inputs.external = Some(crate::loader::debuginfo::DebugFile {
            bytes,
            label: format!("--debug-file {}", path.display()),
        });
    }
    Ok(OpenDebug { id, inputs })
}

/// Filters for [`Snapshot::functions_filtered`]: every present field must match.
///
/// `query` is a case-insensitive substring over the rename-resolved display
/// name (functions with no name never match a query). `caller` keeps the
/// functions that call the function containing that address; `callee` keeps
/// the functions called by the function containing that address. `range`
/// keeps functions whose entry lies in the inclusive bounds (normalized so
/// `lo <= hi`). An anchor address lying in no function matches nothing.
#[derive(Debug, Clone, Default)]
pub struct FunctionFilter {
    /// Case-insensitive name substring; `None` disables the filter.
    pub query: Option<String>,
    /// Keep callers of the function containing this address.
    pub caller: Option<u64>,
    /// Keep callees of the function containing this address.
    pub callee: Option<u64>,
    /// Keep functions with `entry` in `lo..=hi`.
    pub range: Option<(u64, u64)>,
}

/// Wire protocol revision served in every [`Page`] envelope.
///
/// Frozen by `docs/book/src/json-protocol.md`: additive fields do not bump
/// it, any shape change or removal does. It is distinct from the crate
/// version and the sidecar schema version.
pub const WIRE_PROTOCOL: u32 = 1;

/// Compact function metadata: entry, rename-resolved name, and counts.
///
/// `blocks`/`insns` are row counts and `calls` is the direct-callee count:
/// unlike [`Snapshot::func_detail`], this carries no instruction arrays, no
/// block rows, and no unbounded call-target array, so it stays small for
/// arbitrarily large functions. `reasons` is the sorted, deduplicated
/// discovery vocabulary (see [`crate::analysis::DiscoveryReason`]).
///
/// JSON pairs `entry` with `entry_hex`; `entry_hex` is recomputed on
/// serialize and ignored on deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FuncMeta {
    /// Stable ID (`func@0x...`).
    pub id: String,
    /// Function entry address (canonical; interior queries snap here).
    pub entry: u64,
    /// Rename-resolved display name, if any.
    pub name: Option<String>,
    /// Basic block count.
    pub blocks: usize,
    /// Instruction count across all blocks.
    pub insns: usize,
    /// Direct-callee count (not the target array).
    pub calls: usize,
    /// Sorted, deduplicated discovery reasons.
    ///
    /// Defaults to empty so metadata written before provenance tracking
    /// still decodes.
    #[serde(default)]
    pub reasons: Vec<crate::analysis::DiscoveryReason>,
    /// Inferred-edge count (resolved single-slot indirect jumps, not the
    /// edge array: see [`Snapshot::cfg_of`] for the pairs).
    ///
    /// Defaults to zero so metadata written before inference still decodes.
    #[serde(default)]
    pub inferred_edges: usize,
    /// Whether this function never returns (see
    /// [`crate::analysis::Function::noreturn`]).
    ///
    /// Defaults to `false` so metadata written before noreturn tracking
    /// still decodes.
    #[serde(default)]
    pub noreturn: bool,
}

impl Serialize for FuncMeta {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("FuncMeta", 10)?;
        st.serialize_field("id", &self.id)?;
        st.serialize_field("entry", &self.entry)?;
        st.serialize_field("entry_hex", &crate::addr_hex(self.entry))?;
        st.serialize_field("name", &self.name)?;
        st.serialize_field("blocks", &self.blocks)?;
        st.serialize_field("insns", &self.insns)?;
        st.serialize_field("calls", &self.calls)?;
        st.serialize_field("reasons", &self.reasons)?;
        st.serialize_field("inferred_edges", &self.inferred_edges)?;
        st.serialize_field("noreturn", &self.noreturn)?;
        st.end()
    }
}

/// One transitive callgraph row: a reachable function plus its distance.
///
/// `entry` is the reachable function entry, `depth` the shortest
/// callgraph distance from the query root (direct neighbors are depth
/// 1), and `name` the rename-resolved display name, if any.
///
/// JSON pairs `entry` with `entry_hex` and carries the stable
/// `func@0x...` id; both twins are recomputed on serialize and ignored
/// on deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CallNode {
    /// Reachable function entry address.
    pub entry: u64,
    /// Shortest callgraph distance from the query root (1-based).
    pub depth: usize,
    /// Rename-resolved display name, if any.
    pub name: Option<String>,
}

impl Serialize for CallNode {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("CallNode", 5)?;
        st.serialize_field("id", &format!("func@{:#x}", self.entry))?;
        st.serialize_field("entry", &self.entry)?;
        st.serialize_field("entry_hex", &crate::addr_hex(self.entry))?;
        st.serialize_field("depth", &self.depth)?;
        st.serialize_field("name", &self.name)?;
        st.end()
    }
}

/// One backward-slice row: an instruction that can reach the query target.
/// `addr` is the reaching instruction address, `depth` the shortest
/// reverse-walk distance from the query root (direct predecessors are
/// depth 1), `func` the entry of the function containing `addr` (null
/// when in no function), and `name` that function's rename-resolved
/// display name, if any.
///
/// JSON pairs `addr` with `addr_hex` and `func` with `func_hex`, and
/// carries the stable `addr@0x...` id; the twins and the id are
/// recomputed on serialize and ignored on deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SliceNode {
    /// Reaching instruction address.
    pub addr: u64,
    /// Shortest reverse-walk distance from the query root (1-based).
    pub depth: usize,
    /// Entry of the function containing `addr`, if any.
    pub func: Option<u64>,
    /// Rename-resolved display name of that function, if any.
    pub name: Option<String>,
}

impl Serialize for SliceNode {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("SliceNode", 6)?;
        st.serialize_field("id", &format!("addr@{:#x}", self.addr))?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("addr_hex", &crate::addr_hex(self.addr))?;
        st.serialize_field("depth", &self.depth)?;
        st.serialize_field("func", &self.func)?;
        st.serialize_field("func_hex", &self.func.map(crate::addr_hex))?;
        st.serialize_field("name", &self.name)?;
        st.end()
    }
}

/// One cross-reference with listing context resolved.
///
/// The stored [`crate::analysis::Xref`] triple (`from`/`to`/`kind`)
/// stays the query key; these additive fields spare agents the follow-up
/// lookups: `from_func` is the entry of the function containing `from`
/// (null when in no function), `from_func_name` its rename-resolved
/// display name, `to_name` the rename-resolved display name of the target
/// (function or import; code targets fall back to `func@0x...`, unresolvable
/// data targets stay null), and `to_string` the truncated preview of the
/// referenced string (only for [`XrefKind::String`], else null).
///
/// JSON pairs `from`/`to`/`from_func` with their `0x`-hex twins; the twins
/// are recomputed on serialize and ignored on deserialize, and rows
/// written without the additive fields still decode.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct XrefRow {
    /// Address of the referring instruction.
    pub from: u64,
    /// Referenced address (code target, data address, or string start).
    pub to: u64,
    /// How the reference is made.
    pub kind: XrefKind,
    /// Entry of the function containing `from`, if any.
    #[serde(default)]
    pub from_func: Option<u64>,
    /// Rename-resolved display name of that function, if any.
    #[serde(default)]
    pub from_func_name: Option<String>,
    /// Rename-resolved display name of `to`, if any.
    #[serde(default)]
    pub to_name: Option<String>,
    /// Truncated preview of the string at `to`, if `kind` is string.
    #[serde(default)]
    pub to_string: Option<String>,
}

impl Serialize for XrefRow {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("XrefRow", 10)?;
        st.serialize_field("from", &self.from)?;
        st.serialize_field("from_hex", &crate::addr_hex(self.from))?;
        st.serialize_field("to", &self.to)?;
        st.serialize_field("to_hex", &crate::addr_hex(self.to))?;
        st.serialize_field("kind", &self.kind)?;
        st.serialize_field("from_func", &self.from_func)?;
        st.serialize_field("from_func_hex", &self.from_func.map(crate::addr_hex))?;
        st.serialize_field("from_func_name", &self.from_func_name)?;
        st.serialize_field("to_name", &self.to_name)?;
        st.serialize_field("to_string", &self.to_string)?;
        st.end()
    }
}

/// One instruction referring to a string: the referrer plus its function.
///
/// Rows come from [`XrefKind::String`] xrefs pointing at the string start,
/// in `(from, kind)` order, capped at [`MAX_STRING_XREFS`] per string.
/// JSON pairs `from`/`from_func` with their `0x`-hex twins; rows without
/// the additive fields still decode.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StringXref {
    /// Address of the referring instruction.
    pub from: u64,
    /// How the reference is made (always string here).
    pub kind: XrefKind,
    /// Entry of the function containing `from`, if any.
    #[serde(default)]
    pub from_func: Option<u64>,
    /// Rename-resolved display name of that function, if any.
    #[serde(default)]
    pub from_func_name: Option<String>,
}

impl Serialize for StringXref {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("StringXref", 6)?;
        st.serialize_field("from", &self.from)?;
        st.serialize_field("from_hex", &crate::addr_hex(self.from))?;
        st.serialize_field("kind", &self.kind)?;
        st.serialize_field("from_func", &self.from_func)?;
        st.serialize_field("from_func_hex", &self.from_func.map(crate::addr_hex))?;
        st.serialize_field("from_func_name", &self.from_func_name)?;
        st.end()
    }
}

/// One extracted string with an optional referencing-instruction list.
///
/// Without `with_xrefs` this serializes exactly like
/// [`crate::loader::strings::StringHit`] (the `xrefs` key is
/// omitted); with it, `xrefs` carries the bounded [`StringXref`] list
/// (empty when nothing refers to the string). Old rows without `xrefs`
/// still decode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringRow {
    /// The extracted string hit.
    #[serde(flatten)]
    pub hit: StringHit,
    /// Referring instructions, present only when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xrefs: Option<Vec<StringXref>>,
}

impl StringRow {
    /// Row without a reference list: serializes exactly like the hit.
    #[must_use]
    pub fn plain(hit: StringHit) -> Self {
        Self { hit, xrefs: None }
    }
}

/// Typed view over raw bytes for [`Snapshot::bytes_view`].
///
/// `U8`/`U16`/`U32`/`U64` decode fixed-width little- or big-endian
/// integers (`values` holds the floor of `len / width` rows); `Ptr`
/// decodes pointer-width integers (8 bytes on 64-bit targets, 4
/// otherwise); `CStr` decodes the range up to the first NUL byte as one
/// lossy UTF-8 string; `Utf16` decodes UTF-16 code units in the selected
/// byte order up to the first NUL unit as one lossy string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BytesAs {
    /// One row per byte.
    U8,
    /// 2-byte units.
    U16,
    /// 4-byte units.
    U32,
    /// 8-byte units.
    U64,
    /// Pointer-width units (arch-dependent).
    Ptr,
    /// NUL-terminated lossy UTF-8 string.
    CStr,
    /// NUL-terminated lossy UTF-16 string.
    Utf16,
}

/// Byte order for multi-byte [`BytesAs`] views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BytesEndian {
    /// Least significant byte first.
    Le,
    /// Most significant byte first.
    Be,
}

/// Raw byte range with VA/file provenance and a typed view.
///
/// `bytes_hex` is the range as continuous lowercase hex; `values` is the
/// [`BytesAs`] decoding (integers as numbers, `cstr`/`utf16` as a single
/// string row). `values_hex` twins integer `values` as exact `0x`-hex
/// strings (u8/u16/u32/u64/ptr views; absent for string views). `file_off`/`section`
/// describe the range start only: the file offset is null when the start byte
/// is zero-fill/BSS or otherwise unbacked, and the section is the covering
/// file-backed section name (null for zero-fill and section-less ranges,
/// following [`Snapshot::search_bytes`] provenance).
///
/// JSON pairs `addr` with `addr_hex`; `file_off` stays a plain
/// integer-or-null like the search and section views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytesView {
    /// Range start virtual address.
    pub addr: u64,
    /// File offset of the range start, if file-backed.
    pub file_off: Option<u64>,
    /// Covering file-backed section name, if any.
    pub section: Option<String>,
    /// Raw bytes of the range.
    pub bytes: Vec<u8>,
    /// Typed decoding of [`BytesView::bytes`].
    pub values: Vec<serde_json::Value>,
    /// `0x`-hex twins of integer [`BytesView::values`] (u8/u16/u32/u64/ptr views); `None` for string views.
    pub values_hex: Option<Vec<String>>,
}

impl BytesView {
    /// Range bytes as continuous lowercase hex.
    #[must_use]
    pub fn bytes_hex(&self) -> String {
        let mut out = String::with_capacity(self.bytes.len() * 2);
        for b in &self.bytes {
            out.push(char::from_digit(u32::from(*b >> 4), 16).expect("hex digit"));
            out.push(char::from_digit(u32::from(*b & 0x0f), 16).expect("hex digit"));
        }
        out
    }
}

impl serde::Serialize for BytesView {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("BytesView", 8)?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("addr_hex", &crate::addr_hex(self.addr))?;
        st.serialize_field("file_off", &self.file_off)?;
        st.serialize_field("section", &self.section)?;
        st.serialize_field("len", &self.bytes.len())?;
        st.serialize_field("bytes_hex", &self.bytes_hex())?;
        st.serialize_field("values", &self.values)?;
        if let Some(h) = &self.values_hex {
            st.serialize_field("values_hex", h)?;
        } else {
            st.skip_field("values_hex")?;
        }
        st.end()
    }
}

/// Render-time listing context: name and string indexes built once per
/// read so per-row enrichment stays cheap.
///
/// A pure derived view over the project: building it writes nothing, and
/// the rows it annotates are never persisted.
struct EnrichCtx<'a> {
    /// First symbol-table name per code address.
    symbols: BTreeMap<u64, &'a str>,
    /// First import name per resolved call-pointer address.
    imports: BTreeMap<u64, &'a str>,
    /// Import slot map (see [`import_slots`](crate::analysis::import_slots)).
    slots: BTreeMap<u64, usize>,
    /// Recovered string spans as `(start, end, value)`, in address order.
    spans: Vec<(u64, u64, &'a str)>,
}

/// Outcome of [`Project::open_loader_only`]: either a decode-free
/// cache-hit view or a fully analyzed project.
///
/// Loader-only commands (`sections`, `symbols`, `search-bytes`, `bytes`,
/// `headers`, `strings`, `annotations-export`, `stats`, and the
/// `load`/`project_info` summaries) serve from either variant with
/// byte-identical JSON: a hit skips instruction re-decode entirely, while a
/// stale or missing snapshot falls back to the full open. Both sides are
/// boxed: each holds the mapped binary bytes, so an inline enum would carry
/// hundreds of bytes per value.
#[derive(Debug)]
pub enum LoaderOpened {
    /// Cache hit: serving needs no instruction decode (see [`LoaderProject`]).
    Cached(Box<LoaderProject>),
    /// Stale or missing snapshot: fully analyzed, same as [`Project::open`].
    Fresh(Box<Project>),
}

/// Cache-hit view for loader-only commands: binary plus stored snapshot
/// rows, without re-decoding a single instruction.
///
/// Built by [`Project::open_loader_only`] only when the sidecar holds a
/// matching snapshot (content hash plus SHA-256 and size, loader mapping,
/// and analysis revision already verified equal). Outcome counts come from
/// the stored layouts instead of a rebuilt
/// [`crate::analysis::Analysis`]: one persisted instruction
/// boundary replays to exactly one instruction (any mismatch is snapshot
/// corruption), and xrefs, strings, and diagnostics replay verbatim, so the
/// counts equal a full open's. Only the sidecar is ever read; like
/// [`Project`], this never writes the analyzed binary.
#[derive(Debug)]
pub struct LoaderProject {
    path: PathBuf,
    db_path: PathBuf,
    content_hash: u64,
    content_sha256: String,
    size: u64,
    binary: LoadedBinary,
    summary: AnalysisSummary,
    diagnostics: usize,
    diagnostics_truncated: bool,
    diagnostics_omitted: usize,
    inferred_truncated: bool,
    inferred_omitted: usize,
    strings: Vec<StringHit>,
    annotations: BTreeMap<u64, Annotation>,
    func_seeds: BTreeMap<u64, crate::db::FuncSeed>,
    mapping: db::StoredMapping,
}

/// Outcome counts from stored snapshot rows, without decoding.
///
/// `functions` is the layout count, `blocks`/`insns` sum the stored block
/// and boundary rows, and `xrefs`/`strings` are the stored row counts: the
/// rebuild replays each boundary to exactly one instruction and carries the
/// row vectors over unchanged, so this equals a full open's
/// [`Analysis::summary`](crate::analysis::Analysis::summary).
fn summary_of_hit(
    functions: &[crate::analysis::FunctionLayout],
    xrefs: &[Xref],
    strings: &[StringHit],
) -> AnalysisSummary {
    AnalysisSummary {
        functions: functions.len(),
        blocks: functions.iter().map(|f| f.blocks.len()).sum(),
        insns: functions
            .iter()
            .map(|f| f.blocks.iter().map(|b| b.insns.len()).sum::<usize>())
            .sum(),
        xrefs: xrefs.len(),
        strings: strings.len(),
    }
}

impl LoaderProject {
    /// Whether the sidecar already holds this exact snapshot.
    ///
    /// Always true: a [`LoaderProject`] only exists for a cache hit, so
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
    /// and the same analysis counts as [`LoaderProject::project_info`].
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
    /// Same as [`LoaderProject::query_strings`].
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
    /// Same as [`LoaderProject::query_strings_decoded`].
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

/// Raw bytes at `va` from one loaded binary (the [`Snapshot::bytes_at`]
/// core, shared with the loader-only open).
///
/// Same 1 MiB cap, zero-padded BSS tails, unmapped ranges are
/// [`Error::NotFound`].
fn bytes_at_in(bin: &LoadedBinary, va: u64, len: usize) -> Result<Vec<u8>> {
    if len == 0 || len > MAX_RANGE_BYTES {
        return Err(Error::Limit(format!("range length {len} out of bounds")));
    }
    let len_u64 = len as u64;
    let seg = bin
        .segments
        .iter()
        .find(|s| {
            if va < s.vaddr {
                return false;
            }
            let Some(off) = va.checked_sub(s.vaddr) else {
                return false;
            };
            let Some(need) = off.checked_add(len_u64) else {
                return false;
            };
            need <= s.mem_size
        })
        .ok_or_else(|| Error::NotFound(format!("no bytes mapped at {va:#x}")))?;
    let mut out = vec![0u8; len];
    let off = (va - seg.vaddr) as usize;
    let have = seg.data.len().saturating_sub(off).min(len);
    if have > 0 {
        out[..have].copy_from_slice(&seg.data[off..off + have]);
    }
    Ok(out)
}

/// File offset of the byte at `va` in one loaded binary (the
/// [`Snapshot::file_off_of`] core, shared with the loader-only open).
fn file_off_of_in(bin: &LoadedBinary, va: u64) -> Option<u64> {
    for sec in &bin.sections {
        if sec.file_size == 0 || va < sec.vaddr {
            continue;
        }
        let d = va - sec.vaddr;
        if d < sec.file_size {
            return sec.file_off.checked_add(d);
        }
    }
    if bin.format == crate::loader::BinaryFormat::Raw {
        for seg in &bin.segments {
            if va < seg.vaddr {
                continue;
            }
            let d = va - seg.vaddr;
            if d < seg.data.len() as u64 {
                return Some(d);
            }
        }
    }
    None
}

/// Name of the file-backed section covering `va` in one loaded binary (the
/// [`Snapshot::section_of`] core, shared with the loader-only open).
fn section_of_in(bin: &LoadedBinary, va: u64) -> Option<&str> {
    for sec in &bin.sections {
        if sec.file_size == 0 || va < sec.vaddr {
            continue;
        }
        let d = va - sec.vaddr;
        if d < sec.file_size {
            return Some(sec.name.as_str());
        }
    }
    None
}

/// Decode up to 8 bytes as one integer in `endian` order.
fn decode_int(bytes: &[u8], le: bool) -> u64 {
    let mut v = 0u64;
    if le {
        for (i, &b) in bytes.iter().enumerate() {
            v |= u64::from(b) << (8 * i);
        }
    } else {
        for &b in bytes {
            v = (v << 8) | u64::from(b);
        }
    }
    v
}

/// Raw byte range with VA/file provenance and a typed view from one loaded
/// binary (the [`Snapshot::bytes_view`] core, shared with the loader-only
/// open).
fn bytes_view_of(
    bin: &LoadedBinary,
    va: u64,
    len: usize,
    as_: BytesAs,
    endian: BytesEndian,
) -> Result<BytesView> {
    let bytes = bytes_at_in(bin, va, len)?;
    let width = match as_ {
        BytesAs::U8 | BytesAs::CStr => 1,
        BytesAs::U16 | BytesAs::Utf16 => 2,
        BytesAs::U32 => 4,
        BytesAs::U64 => 8,
        BytesAs::Ptr => match bin.arch {
            crate::disasm::Arch::X86_64
            | crate::disasm::Arch::Aarch64
            | crate::disasm::Arch::Riscv64
            | crate::disasm::Arch::Ppc64 => 8,
            _ => 4,
        },
    };
    let le = endian == BytesEndian::Le;
    let (values, values_hex): (Vec<serde_json::Value>, Option<Vec<String>>) = match as_ {
        BytesAs::U8 => {
            let ints: Vec<u64> = bytes.iter().map(|&b| u64::from(b)).collect();
            (
                ints.iter().map(|&n| serde_json::Value::from(n)).collect(),
                Some(ints.iter().map(|&n| crate::addr_hex(n)).collect()),
            )
        }
        BytesAs::U16 | BytesAs::U32 | BytesAs::U64 | BytesAs::Ptr => {
            let ints: Vec<u64> = bytes
                .chunks_exact(width)
                .map(|w| decode_int(w, le))
                .collect();
            (
                ints.iter().map(|&n| serde_json::Value::from(n)).collect(),
                Some(ints.iter().map(|&n| crate::addr_hex(n)).collect()),
            )
        }
        BytesAs::CStr => {
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            (
                vec![serde_json::Value::from(
                    String::from_utf8_lossy(&bytes[..end]).into_owned(),
                )],
                None,
            )
        }
        BytesAs::Utf16 => {
            let (units, _) = bytes.as_chunks::<2>();
            let units: Vec<u16> = units.iter().map(|w| decode_int(w, le) as u16).collect();
            let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
            (
                vec![serde_json::Value::from(String::from_utf16_lossy(
                    &units[..end],
                ))],
                None,
            )
        }
    };
    Ok(BytesView {
        addr: va,
        file_off: file_off_of_in(bin, va),
        section: section_of_in(bin, va).map(str::to_string),
        bytes,
        values,
        values_hex,
    })
}

/// Raw byte range with a stored struct layout rendered over it.
///
/// Reads `[va, va+len)` exactly like [`Snapshot::bytes_view`] (same 1 MiB
/// cap, zero-padded BSS tails, unmapped ranges are [`Error::NotFound`])
/// with the same `values` typed decoding in `endian` order, then renders
/// the [`TypeHint`](crate::annotations::TypeHint) stored at `hint_addr`
/// as `fields`: one row per struct field with its own `addr`/`addr_hex`
/// twins, `bytes_hex`, integer `value` in `endian` order (null for
/// fields wider than 8 bytes), and exact `value_hex` (`0x`-hex twin, null
/// for wide fields). The result also echoes the wire hint in
/// `hint` and where it was read from in `hint_addr`/`hint_addr_hex`. The
/// hint address keeps the any-address comment contract: a missing hint is
/// [`Error::Invalid`], never silent.
fn bytes_view_as_type_of(
    bin: &LoadedBinary,
    annotations: &BTreeMap<u64, Annotation>,
    va: u64,
    len: usize,
    as_: BytesAs,
    endian: BytesEndian,
    hint_addr: u64,
) -> Result<serde_json::Value> {
    let hint = match annotations
        .get(&hint_addr)
        .and_then(|a| a.comment.as_deref())
    {
        None => {
            return Err(Error::Invalid(format!("no type hint at {hint_addr:#x}")));
        }
        Some(text) => crate::annotations::parse_type_hint(text)?
            .ok_or_else(|| Error::Invalid(format!("no type hint at {hint_addr:#x}")))?,
    };
    let size = usize::try_from(hint.size).unwrap_or(usize::MAX);
    if len < size {
        return Err(Error::Invalid(format!(
            "range length {len} smaller than struct {} size {}",
            hint.name, hint.size
        )));
    }
    let view = bytes_view_of(bin, va, len, as_, endian)?;
    let le = endian == BytesEndian::Le;
    let fields: Vec<serde_json::Value> = hint
        .fields
        .iter()
        .map(|f| {
            let off = f.offset as usize;
            let end = off + f.size as usize;
            let bytes = &view.bytes[off..end];
            let mut bytes_hex = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                bytes_hex.push(char::from_digit(u32::from(*b >> 4), 16).expect("hex digit"));
                bytes_hex.push(char::from_digit(u32::from(*b & 0x0f), 16).expect("hex digit"));
            }
            let (addr, addr_hex) = addr_pair(va + f.offset);
            let (value, value_hex) = if bytes.len() <= 8 {
                let n = decode_int(bytes, le);
                (
                    serde_json::Value::from(n),
                    serde_json::Value::from(crate::addr_hex(n)),
                )
            } else {
                (serde_json::Value::Null, serde_json::Value::Null)
            };
            serde_json::json!({
                "name": f.name,
                "offset": f.offset,
                "size": f.size,
                "addr": addr,
                "addr_hex": addr_hex,
                "bytes_hex": bytes_hex,
                "value": value,
                "value_hex": value_hex,
            })
        })
        .collect();
    let mut value = serde_json::to_value(&view).expect("bytes view serializes");
    let (hint_addr_json, hint_addr_hex) = addr_pair(hint_addr);
    value["hint"] = crate::annotations::type_hint_json(&hint);
    value["hint_addr"] = serde_json::Value::from(hint_addr_json);
    value["hint_addr_hex"] = serde_json::Value::from(hint_addr_hex);
    value["fields"] = serde_json::Value::Array(fields);
    Ok(value)
}

/// Opened analysis project: binary plus its cached analysis and annotations.
///
/// Thin wrapper over one [`Snapshot`]: the open constructors live here and
/// everything else derefs to the snapshot. The binary file is only ever
/// read; all persistence (analysis snapshot, renames, comments, function
/// seeds) goes to the `redb` sidecar at [`Snapshot::db_path`], written
/// solely by [`Snapshot::save`] and the annotation/seed setters.
#[derive(Debug)]
pub struct Project {
    snapshot: Snapshot,
}

impl std::ops::Deref for Project {
    type Target = Snapshot;

    fn deref(&self) -> &Snapshot {
        &self.snapshot
    }
}

impl std::ops::DerefMut for Project {
    fn deref_mut(&mut self) -> &mut Snapshot {
        &mut self.snapshot
    }
}

impl Project {
    /// Borrow the underlying snapshot: every read and write lives there.
    #[must_use]
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// [`Snapshot::open`] with an optional explicit DB path (`None` = sidecar).
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_any(binary: &Path, db: Option<&Path>) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open_any(binary, db)?,
        })
    }

    /// Open a supported container binary (ELF/PE/Mach-O/COFF/LE) with the default
    /// sidecar DB. See [`Snapshot::open`] for the cache and error contract.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open(path)?,
        })
    }

    /// [`Snapshot::open_with_db`]: explicit DB path (keeps fixture dirs clean).
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_with_db(binary: &Path, db_path: &Path) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open_with_db(binary, db_path)?,
        })
    }

    /// [`Snapshot::open_with_db_and_debug`]: explicit DB path plus debug inputs.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_with_db_and_debug(
        binary: &Path,
        db_path: &Path,
        debug: &DebugOptions,
    ) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open_with_db_and_debug(binary, db_path, debug)?,
        })
    }

    /// [`Snapshot::open_raw`]: raw blob with explicit mapping plus explicit DB path.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_raw(binary: &Path, db_path: &Path, opts: RawOptions) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open_raw(binary, db_path, opts)?,
        })
    }

    /// [`Snapshot::open_fat`]: the selected slice of a fat Mach-O binary plus
    /// explicit DB path.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`], plus [`Error::Invalid`] when fat input
    /// has no usable selection (missing, unknown, or ambiguous).
    pub fn open_fat(binary: &Path, db_path: &Path, fat_arch: &str) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open_fat(binary, db_path, fat_arch)?,
        })
    }

    /// Open for loader-only commands, skipping instruction re-decode on a
    /// cache hit.
    ///
    /// Shares the [`Project::open_with_db`] cache identity (content hash
    /// plus SHA-256 and size, loader mapping, explicit debug inputs,
    /// analysis revision) over an
    /// explicit DB path. A matching snapshot returns
    /// [`LoaderOpened::Cached`]: the binary plus stored counts, strings,
    /// annotations, and seeds, with outcome counts derived from the stored
    /// layouts instead of a rebuilt analysis. A stale or missing snapshot
    /// returns [`LoaderOpened::Fresh`]: a fully analyzed project identical
    /// to [`Project::open_with_db`]. Reads never save or create the sidecar;
    /// only [`Snapshot::save`] and the annotation/seed setters write, and
    /// only the sidecar.
    ///
    /// # Errors
    /// Same as [`Project::open_with_db`].
    pub fn open_loader_only(
        binary: &Path,
        db_path: &Path,
        raw: Option<RawOptions>,
        fat_arch: Option<&str>,
        debug: &DebugOptions,
    ) -> Result<LoaderOpened> {
        let inputs = read_open_inputs(binary, db_path, raw, fat_arch, debug)?;
        let OpenInputs {
            bytes,
            hash,
            sha256,
            size,
            mapping,
            cached,
            debug,
        } = inputs;
        match cached {
            Some(db::Snapshot::Hit(hit)) => {
                // A hit always confirms SHA-256 up front; recompute
                // defensively if it ever arrives empty rather than caching a
                // wrong identity.
                let sha256 = if sha256.is_empty() {
                    crate::annotations::sha256_hex(&bytes)
                } else {
                    sha256
                };
                let loaded = reload_binary(bytes, raw, fat_arch, &debug.inputs)?;
                let db::Loaded {
                    functions,
                    xrefs,
                    strings,
                    diagnostics,
                    annotations,
                    seeds,
                    meta,
                    ..
                } = *hit;
                let summary = summary_of_hit(&functions, &xrefs, &strings);
                Ok(LoaderOpened::Cached(Box::new(LoaderProject {
                    path: binary.to_path_buf(),
                    db_path: db_path.to_path_buf(),
                    content_hash: hash,
                    content_sha256: sha256,
                    size,
                    binary: loaded,
                    summary,
                    diagnostics: diagnostics.len(),
                    diagnostics_truncated: meta.diagnostics_truncated,
                    diagnostics_omitted: meta.diagnostics_omitted,
                    inferred_truncated: meta.inferred_truncated,
                    inferred_omitted: meta.inferred_omitted,
                    strings,
                    annotations,
                    func_seeds: seeds,
                    mapping,
                })))
            }
            Some(db::Snapshot::Stale {
                meta: stale_meta,
                annotations,
                seeds,
            }) => Ok(LoaderOpened::Fresh(Box::new(Self {
                snapshot: Snapshot::reanalyze(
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
                )?,
            }))),
            Some(db::Snapshot::Miss) | None => Ok(LoaderOpened::Fresh(Box::new(Self {
                snapshot: Snapshot::reanalyze(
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
                )?,
            }))),
        }
    }
}

/// Cap on raw bytes per [`Snapshot::bytes_at`] call.
pub const MAX_RANGE_BYTES: usize = 1 << 20;
/// Cap on referring instructions per [`StringRow`].
///
/// One popular string can draw thousands of references; without a per-row
/// bound a single `strings --with-xrefs` page could dwarf the [`MAX_ROWS`]
/// page cap it rides on. Rows keep the first [`MAX_STRING_XREFS`]
/// references in `(from, kind)` order.
pub const MAX_STRING_XREFS: usize = 64;
/// Cap on distinct unlifted mnemonics in an
/// [`Snapshot::ir_coverage_at`] range summary; beyond it `truncated` is set.
pub const MAX_COVERAGE_MNEMONICS: usize = 32;

/// Machine-readable lift coverage for `arch`, without opening a binary.
///
/// Families publish the same mnemonic slices the [`crate::ir`] dispatch
/// predicates consult, with explicit implemented/partial/unmapped status
/// plus the engine-wide limitations; unknown mnemonics stay fallback NOP
/// with a warning. With a range, use [`Snapshot::ir_coverage_at`], which
/// adds per-range `decoded`/`lifted`/`unlifted` counts from actual lifts.
#[must_use]
pub fn ir_coverage(arch: crate::disasm::Arch) -> serde_json::Value {
    serde_json::to_value(crate::ir::coverage(arch)).expect("coverage serializes")
}

/// Format a virtual address as canonical `0x`-hex (`0x401000`).
///
/// Every JSON address field pairs its integer value with this string form
/// (`addr` + `addr_hex`, `entry` + `entry_hex`, `from` + `from_hex`, ...),
/// so agents can join outputs without guessing the base. Lowercase, no
/// leading zeros (except `0x0` itself).
#[must_use]
pub fn addr_hex(addr: u64) -> String {
    format!("{addr:#x}")
}

/// Dual address encoding: integer value plus canonical `0x`-hex string.
///
/// Returns `(addr, addr_hex(addr))` for spreading into JSON envelopes; the
/// integer keeps numeric range queries working, the string keeps joins
/// unambiguous.
#[must_use]
pub fn addr_pair(addr: u64) -> (u64, String) {
    (addr, addr_hex(addr))
}

/// Dual encoding for optional addresses: `(None, None)` stays null on both
/// sides instead of inventing an address.
#[must_use]
pub fn opt_addr_pair(addr: Option<u64>) -> (Option<u64>, Option<String>) {
    (addr, addr.map(addr_hex))
}

/// Active user seeds for analysis: non-excluded rows as [`UserSeed`]s.
///
/// Excluded rows are kept as data but never seed analysis; `None` modes
/// decode with the project arch.
fn active_user_seeds(seeds: &BTreeMap<u64, crate::db::FuncSeed>) -> Vec<crate::analysis::UserSeed> {
    seeds
        .iter()
        .filter(|(_, s)| !s.excluded)
        .map(|(&addr, s)| crate::analysis::UserSeed { addr, mode: s.mode })
        .collect()
}

/// Parse a CLI/MCP address: `0x`-prefixed hex or plain decimal.
///
/// # Errors
/// [`Error::Invalid`] when the string is neither.
pub fn parse_addr(s: &str) -> Result<u64> {
    let s = s.trim();
    let v = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        s.parse::<u64>()
    };
    v.map_err(|_| Error::Invalid(format!("bad address: {s:?}")))
}

/// Parse an xref kind filter: `code`, `data`, `string`, `import`
/// (call sites through an import slot or stub), or `inferred-code`
/// (provenance-marked single-slot resolutions).
///
/// # Errors
/// [`Error::Invalid`] for anything else.
pub fn parse_xref_kind(s: &str) -> Result<XrefKind> {
    match s.to_lowercase().as_str() {
        "code" => Ok(XrefKind::Code),
        "data" => Ok(XrefKind::Data),
        "string" => Ok(XrefKind::String),
        "import" => Ok(XrefKind::Import),
        "inferred-code" => Ok(XrefKind::InferredCode),
        _ => Err(Error::Invalid(format!("bad xref kind: {s:?}"))),
    }
}

/// Parse a function seed decode mode: `arm` or `thumb`
/// (case-insensitive, trimmed; see [`SeedMode`]).
///
/// # Errors
/// [`Error::Invalid`] for anything else.
pub fn parse_seed_mode(s: &str) -> Result<SeedMode> {
    SeedMode::parse(s)
}

/// Parse a diagnostics kind filter: `unresolved-indirect-jump`,
/// `unresolved-indirect-call`, `noreturn-cut`, or `decode-failure`
/// (case-insensitive).
///
/// # Errors
/// [`Error::Invalid`] for anything else.
pub fn parse_diagnostic_kind(s: &str) -> Result<DiagnosticKind> {
    match s.to_lowercase().as_str() {
        "unresolved-indirect-jump" => Ok(DiagnosticKind::UnresolvedIndirectJump),
        "unresolved-indirect-call" => Ok(DiagnosticKind::UnresolvedIndirectCall),
        "noreturn-cut" => Ok(DiagnosticKind::NoreturnCut),
        "decode-failure" => Ok(DiagnosticKind::DecodeFailure),
        _ => Err(Error::Invalid(format!("bad diagnostic kind: {s:?}"))),
    }
}

/// Parse a typed byte view: `u8`, `u16`, `u32`, `u64`, `ptr`, `cstr`,
/// or `utf16` (case-insensitive, see [`BytesAs`]).
///
/// # Errors
/// [`Error::Invalid`] for anything else.
pub fn parse_bytes_as(s: &str) -> Result<BytesAs> {
    match s.to_lowercase().as_str() {
        "u8" => Ok(BytesAs::U8),
        "u16" => Ok(BytesAs::U16),
        "u32" => Ok(BytesAs::U32),
        "u64" => Ok(BytesAs::U64),
        "ptr" => Ok(BytesAs::Ptr),
        "cstr" => Ok(BytesAs::CStr),
        "utf16" => Ok(BytesAs::Utf16),
        _ => Err(Error::Invalid(format!("bad bytes view: {s:?}"))),
    }
}

/// Parse a byte order: `le` or `be` (case-insensitive, see [`BytesEndian`]).
///
/// # Errors
/// [`Error::Invalid`] for anything else.
pub fn parse_bytes_endian(s: &str) -> Result<BytesEndian> {
    match s.to_lowercase().as_str() {
        "le" => Ok(BytesEndian::Le),
        "be" => Ok(BytesEndian::Be),
        _ => Err(Error::Invalid(format!("bad byte order: {s:?}"))),
    }
}

/// Re-read the binary bytes for a hash-matching cached snapshot.
///
/// Raw blobs need their mapping options again; containers re-parse with the
/// same fat slice selection and explicit debug files.
fn reload_binary(
    bytes: Vec<u8>,
    raw: Option<RawOptions>,
    fat_arch: Option<&str>,
    debug: &crate::loader::debuginfo::DebugInputs,
) -> Result<LoadedBinary> {
    match raw {
        Some(opts) => {
            let mut bin = load_raw_vec(bytes, opts)?;
            if let Some(ext) = &debug.external {
                let mut meta_bytes: u64 = 0;
                let funcs = crate::loader::debuginfo::dwarf_funcs(
                    &ext.bytes,
                    &ext.label,
                    bin.arch,
                    &mut meta_bytes,
                )?;
                bin.debug_funcs =
                    crate::loader::filter_debug_funcs(funcs, &bin.sections, &bin.segments);
            }
            Ok(bin)
        }
        None => load_or_raw(&bytes, fat_arch, debug),
    }
}

/// Read one input file with a hard pre-parse budget.
///
/// Opens the path once and accumulates 64 KiB chunks with checked
/// arithmetic, so `stat`-then-read races and mid-read growth cannot dodge
/// [`crate::loader::MAX_INPUT_BYTES`]. Containers larger than
/// [`crate::loader::MAX_MAPPED_BYTES`] still open when their mapped bytes
/// fit: unmapped overlays/debug data are accepted up to the input cap.
/// Oversize returns [`Error::Limit`] (never `Invalid`), so
/// [`load_or_raw`] does not fall back to raw.
///
/// # Errors
/// [`Error::NotFound`] if the path does not exist, [`Error::Unsupported`]
/// if it is not a file, [`Error::Limit`] past the input cap,
/// [`Error::Io`] on I/O failure.
fn read_input_bytes(path: &Path) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::NotFound(path.display().to_string()),
        _ => Error::Io(format!("stat {}: {e}", path.display())),
    })?;
    if !meta.is_file() {
        return Err(Error::Unsupported(format!(
            "not a file: {}",
            path.display()
        )));
    }
    let file = std::fs::File::open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::NotFound(path.display().to_string()),
        _ => Error::Io(format!("read {}: {e}", path.display())),
    })?;
    let cap = crate::loader::MAX_INPUT_BYTES;
    // One allocation for the common case: the stat size is only a capacity
    // hint (a growing file still hits the checked cap chunk by chunk), and
    // sparse files merely reserve address space until bytes are written.
    let hint = meta.len().min(cap);
    let mut reader = file;
    read_stream_capped(&mut reader, cap, &path.display().to_string(), hint)
}

/// Accumulate a stream with checked growth against `cap`.
///
/// Split from [`read_input_bytes`] so the exact/over boundary and
/// mid-read growth are unit-testable without a 512 MiB file: every chunk
/// extends the total with [`checked_add`](u64::checked_add) and rejects
/// past `cap` with [`Error::Limit`]. `hint` preallocates once (the stat
/// size from [`read_input_bytes`]); later chunks grow amortized instead of
/// reallocating per 64 KiB chunk.
fn read_stream_capped(
    reader: &mut impl std::io::Read,
    cap: u64,
    label: &str,
    hint: u64,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(hint.min(cap) as usize);
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(reader, &mut chunk)
            .map_err(|e| Error::Io(format!("read {label}: {e}")))?;
        if n == 0 {
            break;
        }
        let next = (out.len() as u64)
            .checked_add(n as u64)
            .filter(|m| *m <= cap)
            .ok_or_else(|| Error::Limit("input exceeds 512 MiB".to_string()))?;
        out.reserve(n);
        out.extend_from_slice(&chunk[..n]);
        debug_assert_eq!(out.len() as u64, next);
    }
    Ok(out)
}

/// Container parse with raw x86-64 fallback for unrecognized bytes.
///
/// `fat_arch` passes through to [`load_with_debug`](crate::loader::load_with_debug):
/// it selects the slice for fat input (missing/unknown selections error
/// listing the available archs) and errors for thin containers. An
/// explicit selection also disables the raw fallback, so unrecognized
/// bytes with a selection report the parse error instead of silently
/// opening as raw. Explicit debug files disable the fallback the same way:
/// `--pdb` or `--debug-file` with unrecognized bytes errors instead of
/// silently analyzing without them. Only [`Error::Invalid`] on
/// unrecognized input without a selection and without debug files falls
/// back; recognized containers that fail to parse (LE included) report the
/// parse error, and [`Error::Limit`]/[`Error::Unsupported`] propagate
/// unchanged. LE images that parse flow to analysis as x86_32.
fn load_or_raw(
    bytes: &[u8],
    fat_arch: Option<&str>,
    debug: &crate::loader::debuginfo::DebugInputs,
) -> Result<LoadedBinary> {
    match load_with_debug(bytes, fat_arch, debug) {
        Ok(bin) => Ok(bin),
        Err(Error::Invalid(_))
            if fat_arch.is_none() && debug.is_empty() && !crate::loader::is_recognized(bytes) =>
        {
            load_raw(
                bytes,
                RawOptions {
                    base: 0,
                    arch: crate::disasm::Arch::X86_64,
                    entry: None,
                },
            )
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_addr, parse_diagnostic_kind, parse_xref_kind, read_stream_capped};
    use crate::analysis::XrefKind;
    use crate::error::Error;

    #[test]
    fn parse_addr_hex_equals_decimal() {
        assert_eq!(parse_addr("0x402100").expect("hex"), 0x402100);
        assert_eq!(parse_addr("0X402100").expect("upper hex"), 0x402100);
        assert_eq!(
            parse_addr("4202752").expect("decimal"),
            parse_addr("0x402100").expect("hex")
        );
        assert!(parse_addr("zz").is_err());
    }

    #[test]
    fn parse_xref_kind_is_case_insensitive() {
        for (s, want) in [
            ("code", XrefKind::Code),
            ("Data", XrefKind::Data),
            ("STRING", XrefKind::String),
            ("import", XrefKind::Import),
            ("Import", XrefKind::Import),
            ("inferred-code", XrefKind::InferredCode),
            ("Inferred-Code", XrefKind::InferredCode),
        ] {
            assert_eq!(parse_xref_kind(s).expect("known kind"), want);
        }
        assert!(parse_xref_kind("nope").is_err());
    }

    #[test]
    fn parse_diagnostic_kind_takes_kebab_case_only() {
        use crate::analysis::DiagnosticKind;
        for (s, want) in [
            (
                "unresolved-indirect-jump",
                DiagnosticKind::UnresolvedIndirectJump,
            ),
            (
                "Unresolved-Indirect-Call",
                DiagnosticKind::UnresolvedIndirectCall,
            ),
            ("DECODE-FAILURE", DiagnosticKind::DecodeFailure),
            ("noreturn-cut", DiagnosticKind::NoreturnCut),
        ] {
            assert_eq!(parse_diagnostic_kind(s).expect("known kind"), want);
        }
        for s in ["code", "", "UnresolvedIndirectCall", "decode_failure"] {
            assert!(parse_diagnostic_kind(s).is_err(), "{s:?} must error");
        }
    }

    #[test]
    fn stream_cap_exact_passes_over_fails() {
        let exact = vec![0x41u8; 16];
        let mut cur = std::io::Cursor::new(exact.clone());
        let got = read_stream_capped(&mut cur, 16, "t", 0).expect("exact cap passes");
        assert_eq!(got, exact);
        let mut cur = std::io::Cursor::new(vec![0x41u8; 17]);
        let err = read_stream_capped(&mut cur, 16, "t", 0).unwrap_err();
        assert!(matches!(err, Error::Limit(_)), "got {err:?}");
    }

    /// A reader that grows past its initial length must still hit the cap:
    /// the accumulator never trusts a stat size.
    #[test]
    fn stream_cap_catches_mid_read_growth() {
        struct Growing {
            left: usize,
        }
        impl std::io::Read for Growing {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.left == 0 {
                    return Ok(0);
                }
                let n = buf.len().min(self.left).min(7);
                buf[..n].fill(0x42);
                self.left -= n;
                Ok(n)
            }
        }
        let mut g = Growing { left: 25 };
        let err = read_stream_capped(&mut g, 16, "g", 0).unwrap_err();
        assert!(matches!(err, Error::Limit(_)), "got {err:?}");
        let mut g = Growing { left: 16 };
        let got = read_stream_capped(&mut g, 16, "g", 0).expect("exact growth passes");
        assert_eq!(got.len(), 16);
    }

    /// A correct capacity hint avoids reallocations entirely.
    #[test]
    fn stream_capped_preallocates_once() {
        let input = vec![0x43u8; 1024];
        let mut cur = std::io::Cursor::new(input.clone());
        let got = read_stream_capped(&mut cur, 2048, "h", 1024).expect("hinted read");
        assert_eq!(got, input);
        assert_eq!(got.capacity(), 1024);
    }
}
