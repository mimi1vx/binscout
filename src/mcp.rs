//! binscout MCP server: 43 tools over a cached [`Project`].
//!
//! Every tool takes a `binary` path (plus optional `db` sidecar path), opens
//! the project, and returns one JSON document as text. Failures surface as
//! tool errors, never as silent empty results.
//!
//! Opens go through a small in-process LRU (`CACHE_CAPACITY` entries):
//! the first call for a binary pays the full open (file read, content hash,
//! analysis or sidecar replay) while repeat calls only stat the binary and
//! reuse the entry while its length and mtime agree. A changed file reopens
//! outside any lock and replaces the entry. Reads never save; the sidecar
//! is written solely by `load` and the annotation/seed setters, exactly like
//! the CLI.
//!
//! Tool bodies are `async` and run the open inside
//! [`tokio::task::spawn_blocking`], so analysis never stalls the MCP event
//! loop. Only a brief map lookup plus one per-project [`Mutex`] guard the
//! cached entries, so different binaries open concurrently.
//!
//! Import-root confinement is opt-in server configuration, never a tool
//! parameter (a client could simply omit it): [`BinscoutMcp::new`] reads
//! `BINSSCOUT_IMPORT_ROOT` (alias `BINSCOUT_IMPORT_ROOT`) once at startup
//! and canonicalizes it; every binary, explicit `db`, debug input, patch
//! `out`, YARA rules, and FLIRT sigs path must then resolve inside that
//! root or the call fails typed `invalid`. Unset means today's local-trust
//! behavior. Confinement is required before any future shared/HTTP mode.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::SystemTime;

use rmcp::ErrorData;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::{ServerHandler, tool, tool_handler, tool_router};

use crate::protocol::{MAX_BATCH_BYTES, MAX_BATCH_OPS, parse_addr};
use crate::{FunctionFilter, Project, parse_xref_kind};

/// Explicit raw mapping for MCP binary-taking tools.
///
/// Mirrors the CLI `--raw --arch ARCH --base ADDR [--entry ADDR]` flags:
/// `arch`/`base` are required when `raw` is present, `entry` is optional,
/// and addresses parse as `0x`-hex or decimal via [`parse_addr`].
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
pub struct RawParams {
    /// Raw arch: `x86_64`, `x86_32`, `aarch64`, `arm32`, `thumb`, `riscv32`, `riscv64`,
    /// `mips32`, `ppc32`, `ppc64`.
    pub arch: Option<String>,
    /// Raw base address (`0x`-hex or decimal string).
    pub base: Option<String>,
    /// Raw entry address (`0x`-hex or decimal string).
    pub entry: Option<String>,
}

/// Max live projects in the in-process MCP cache: enough for an agent
/// comparing a couple of builds, small enough that idle entries cannot pile
/// up resident analysis. In-flight calls keep their `Arc` alive past
/// eviction, so eviction never invalidates a running query.
const CACHE_CAPACITY: usize = 4;

/// Best-effort stderr note that never panics, even on a closed stderr
/// (mirrors the CLI's `warn` in src/cli.rs, rsdbg-zvm.11): `eprintln!`
/// panics on EPIPE, which inside a tool handler drops the response.
fn warn(msg: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "{msg}");
}

/// Identity of one cached project: canonical binary path, resolved sidecar
/// path, and loader mapping description. File identity (length plus mtime)
/// rides alongside in the entry and revalidates on every call, so an edited
/// binary reopens instead of serving stale analysis.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct CacheKey {
    /// Canonicalized binary path.
    binary: String,
    /// Explicit `db` path (canonicalized when it exists, absolutized
    /// otherwise) or the default sidecar of the canonical binary.
    db: String,
    /// Loader mapping ([`crate::db::StoredMapping::describe`]).
    mapping: String,
    /// Debug inputs identity: canonical path, length, and mtime of each
    /// explicit debug file; empty when none.
    debug: String,
}

/// One cached open: validation file facts plus the project behind its own
/// lock. Sharing the handler shares the cache; each entry serializes its
/// own queries and read-modify-write annotations independently of the
/// other entries.
#[derive(Debug)]
struct ProjectEntry {
    /// Cache identity; never inserted for fallback opens that skipped the
    /// stat (missing binary: the open reports the error instead).
    key: CacheKey,
    /// Binary length at open time; a mismatch reopens.
    file_len: u64,
    /// Binary mtime at open time; a mismatch reopens.
    file_mtime: SystemTime,
    /// The open project. Mutations (rename/comment/import) hold this
    /// across their persist; queries hold it across row reads.
    project: Mutex<Project>,
}

impl ProjectEntry {
    /// Lock the project, tolerating a poisoned mutex: a panicked tool call
    /// must not wedge later calls on the same binary.
    fn lock_project(&self) -> MutexGuard<'_, Project> {
        self.project.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// In-memory-only entry for opens that skipped validation (the binary
    /// could not be statted, so no later call could match it anyway).
    fn ephemeral(project: Project) -> Self {
        Self {
            key: CacheKey {
                binary: String::new(),
                db: String::new(),
                mapping: String::new(),
                debug: String::new(),
            },
            file_len: 0,
            file_mtime: SystemTime::UNIX_EPOCH,
            project: Mutex::new(project),
        }
    }
}

/// In-process LRU over open projects, shared by every tool call served by
/// one `binscout-mcp` process. The map lock is held only for pointer
/// manipulations, never across file I/O or analysis.
#[derive(Debug, Default)]
struct ProjectCache {
    /// Entries plus MRU-first key order.
    state: Mutex<CacheState>,
}

/// Map plus recency order behind [`ProjectCache::state`].
#[derive(Debug, Default)]
struct CacheState {
    /// Live entries by identity.
    entries: HashMap<CacheKey, Arc<ProjectEntry>>,
    /// Key recency, most-recently-used first.
    order: VecDeque<CacheKey>,
}

impl ProjectCache {
    /// Return the entry when the key is cached and the file facts still
    /// match, refreshing its recency. A length/mtime mismatch returns
    /// `None` so the caller reopens and replaces the entry; the stale
    /// entry stays valid for calls already holding it.
    fn lookup(&self, key: &CacheKey, len: u64, mtime: SystemTime) -> Option<Arc<ProjectEntry>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state.entries.get(key)?.clone();
        if entry.file_len != len || entry.file_mtime != mtime {
            return None;
        }
        if let Some(pos) = state.order.iter().position(|k| k == key) {
            state.order.remove(pos);
        }
        state.order.push_front(key.clone());
        Some(entry)
    }

    /// Insert an entry, replacing the same key or evicting
    /// least-recently-used entries past [`CACHE_CAPACITY`].
    fn insert(&self, entry: Arc<ProjectEntry>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = state.order.iter().position(|k| k == &entry.key) {
            state.order.remove(pos);
        }
        state.order.push_front(entry.key.clone());
        state.entries.insert(entry.key.clone(), entry);
        while state.entries.len() > CACHE_CAPACITY {
            match state.order.pop_back() {
                Some(old) => {
                    state.entries.remove(&old);
                }
                None => break,
            }
        }
    }
}

/// Join failure of a blocking open: the analysis thread itself never
/// returns this, only a cancelled runtime does.
fn join_error(e: tokio::task::JoinError) -> ErrorData {
    ErrorData::internal_error(format!("background open failed: {e}"), None)
}

/// Resolve an explicit `db` string for cache identity: canonicalized when
/// the file exists, else its canonicalized parent plus the file name.
/// Best-effort: distinct spellings of one path only cost a duplicate
/// entry, never a wrong one.
///
/// Parent canonicalization (not just absolutization) keeps the key
/// stable across sidecar creation: the pre-creation key must equal the
/// post-creation canonical path, or one file would fork into two cache
/// keys — and two handle mutexes, breaking the single-handle guarantee.
/// (`/tmp` on macOS is a symlink, so a plain absolute path is not
/// stable.) When even the parent is unresolvable the open itself will
/// fail, so any stable string does.
fn resolve_db_str(db: &str) -> String {
    if let Ok(canonical) = std::fs::canonicalize(db) {
        return canonical.display().to_string();
    }
    let path = Path::new(db);
    if let (Some(parent), Some(file)) = (path.parent(), path.file_name())
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return canon_parent.join(file).display().to_string();
    }
    if path.is_absolute() {
        return db.to_string();
    }
    match std::env::current_dir() {
        Ok(cwd) => {
            let base = std::fs::canonicalize(&cwd).unwrap_or(cwd);
            base.join(path).display().to_string()
        }
        Err(_) => db.to_string(),
    }
}

/// Shared validated opener: explicit `db` path (or the default sidecar),
/// the optional explicit raw mapping, and the optional fat Mach-O slice
/// selection, parsed through [`crate::parse_raw_options`] so CLI and MCP
/// interpret options identically. Never saves; see [`Project::save`].
fn open_uncached(
    binary: &str,
    db: Option<&str>,
    raw_opts: Option<crate::format::loader::RawOptions>,
    fat_arch: Option<&str>,
    debug: &crate::DebugOptions,
    import_root: Option<&Path>,
) -> Result<Project, ErrorData> {
    let db_path;
    let db_ref = match db {
        Some(d) => {
            db_path = Path::new(d).to_path_buf();
            Some(db_path.as_path())
        }
        None => None,
    };
    crate::open_mapped_with_import_root(
        Path::new(binary),
        db_ref,
        raw_opts,
        fat_arch,
        debug,
        import_root,
    )
    .map_err(error_data)
}

/// Confine `candidate` to `import_root` when set; without a root the path
/// passes through unchanged (today's local-trust behavior).
fn confine_with_root(
    import_root: Option<&Path>,
    candidate: &Path,
    purpose: &str,
) -> crate::error::Result<std::path::PathBuf> {
    match import_root {
        Some(root) => crate::confine_to_import_root(root, candidate, purpose),
        None => Ok(candidate.to_path_buf()),
    }
}

/// Map optional MCP `pdb`/`debug_file` strings to [`crate::DebugOptions`].
fn debug_options(pdb: Option<String>, debug_file: Option<String>) -> crate::DebugOptions {
    crate::DebugOptions {
        pdb: pdb.map(std::path::PathBuf::from),
        debug_file: debug_file.map(std::path::PathBuf::from),
    }
}

/// Parse an MCP `raw` object through the shared CLI/MCP validator.
fn raw_options(
    raw: Option<&RawParams>,
) -> Result<Option<crate::format::loader::RawOptions>, ErrorData> {
    let (present, arch, base, entry) = match raw {
        None => (false, None, None, None),
        Some(r) => (
            true,
            r.arch.as_deref(),
            r.base.as_deref(),
            r.entry.as_deref(),
        ),
    };
    crate::parse_raw_options(present, arch, base, entry).map_err(error_data)
}

/// Read the structured type hint at `addr` as `{"addr", "hint"}`.
///
/// `hint` is the wire `{"kind":"struct",..}` object, or null when the
/// comment carries no hint; a corrupt hint is an error, never silent.
fn hint_envelope(proj: &Project, addr: u64) -> Result<serde_json::Value, ErrorData> {
    let hint = proj.query().type_hint_at(addr).map_err(error_data)?;
    let (addr_json, addr_hex) = crate::protocol::addr_pair(addr);
    Ok(serde_json::json!({
        "addr": addr_json,
        "addr_hex": addr_hex,
        "hint": hint.map(|h| crate::annotations::type_hint_json(&h)),
    }))
}

fn ok(value: serde_json::Value) -> Result<String, ErrorData> {
    serde_json::to_string(&value)
        .map_err(|e| ErrorData::internal_error(format!("serialize result: {e}"), None))
}

/// Domain error to MCP tool error, consistent at every tool site:
/// `Invalid` and `Limit` are caller-side (`invalid_params`; a limit
/// means "narrow the query"), `NotFound` is `resource_not_found`, and
/// `Unsupported`/`Storage`/`Io` stay `internal_error`. Every case
/// carries `{"kind": ...}` in `data`, so agents branch on the kind
/// instead of parsing the message.
/// Domain error to MCP tool error, consistent at every tool site:
/// `Invalid` and `Limit` are caller-side (`invalid_params`; a limit
/// means "narrow the query"), `NotFound` is `resource_not_found`, and
/// `Unsupported`/`Storage`/`Io` stay `internal_error`. The message keeps
/// the full `Display` text; every case adds `{"kind": ...}` in `data`,
/// so agents branch on the kind instead of parsing the message.
fn error_data(e: crate::error::Error) -> ErrorData {
    let data = Some(serde_json::json!({ "kind": e.kind() }));
    match &e {
        crate::error::Error::Invalid(_) | crate::error::Error::Limit(_) => {
            ErrorData::invalid_params(e.to_string(), data)
        }
        crate::error::Error::NotFound(_) => ErrorData::resource_not_found(e.to_string(), data),
        _ => ErrorData::internal_error(e.to_string(), data),
    }
}

/// Ad-hoc caller-side failure (no [`crate::error::Error`]): same
/// `invalid_params` code with the `invalid` kind.
fn invalid_params(message: impl Into<std::borrow::Cow<'static, str>>) -> ErrorData {
    ErrorData::invalid_params(message, Some(serde_json::json!({ "kind": "invalid" })))
}

fn opt_addr(s: Option<String>) -> Result<Option<u64>, ErrorData> {
    s.map(|v| parse_addr(&v)).transpose().map_err(error_data)
}

fn all_params<T>(p: Parameters<T>) -> T {
    p.0
}

/// Parameters for single-binary tools (`project_info`, `symbols`, `sections`, `stats`).
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct BinaryParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping (`arch`/`base` required, `entry` optional).
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
}

/// Parameters for paged single-binary tools (`stack_strings`, `go_funcs`).
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct PagedBinaryParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping (`arch`/`base` required, `entry` optional).
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
}

/// Parameters for the `strings` tool: filtered, paged string search.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct StringsParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Rows to skip after filtering.
    pub start: Option<usize>,
    /// Deprecated alias of `start` (warns on stderr).
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
    /// Pinned-pagination token from a previous page's `page_token`
    /// field: continues that page on the same snapshot identity
    /// (stale tokens fail `invalid`); `start`/`offset`, if given, must
    /// repeat the token's offset.
    pub page_token: Option<String>,
    /// Deprecated, ignored: output is always the page envelope.
    pub envelope: Option<bool>,
    /// Case-sensitive substring, or `regex:`-prefixed expression.
    pub pattern: Option<String>,
    /// Keep strings with at least this many characters.
    pub min_len: Option<usize>,
    /// Keep strings in exactly this section (e.g. `.rdata`).
    pub section: Option<String>,
    /// Show strings in executable memory (hidden by default).
    pub include_code: Option<bool>,
    /// Decode-and-display view over an in-memory transform: `xor:<byte>`,
    /// `xor:0x<HEXKEY>` (4+ hex digits, rolling multi-byte key),
    /// `add:<byte>`, `rot:<0-7>` (byte is `0x`-hex or decimal), or bare
    /// `base64` (reports base64 blobs' plaintext). Reveals
    /// obfuscated text with original offsets; never writes the
    /// binary.
    pub decode: Option<String>,
    /// Include the bounded referencing-instruction list per string
    /// (capped at 64 refs per row), so one call replaces the `strings`
    /// then `xrefs` round-trip.
    pub with_xrefs: Option<bool>,
}

/// Parameters for the `functions` tool: paged list with optional filters.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct FunctionsParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Case-insensitive substring over the rename-resolved name.
    pub query: Option<String>,
    /// Keep functions that call the function containing this address.
    pub caller: Option<String>,
    /// Keep functions called by the function containing this address.
    pub callee: Option<String>,
    /// Inclusive lower bound (with range_hi): keeps lo <= x <= hi.
    /// Give one pair, not both.
    pub range_lo: Option<String>,
    /// Inclusive upper bound (with range_lo): keeps lo <= x <= hi.
    /// Give one pair, not both.
    pub range_hi: Option<String>,
    /// Half-open start (with range_end): keeps start <= x < end.
    /// Give one pair, not both.
    pub range_start: Option<String>,
    /// Half-open end (with range_start): keeps start <= x < end.
    /// Give one pair, not both.
    pub range_end: Option<String>,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
    /// Pinned-pagination token from a previous page's `page_token`
    /// field: continues that page on the same snapshot identity
    /// (stale tokens fail `invalid`); `offset`, if given, must repeat
    /// the token's offset.
    pub page_token: Option<String>,
    /// Deprecated, ignored: output is always the page envelope.
    pub envelope: Option<bool>,
}

/// Parameters for single-address tools (`func`, `cfg`, `structure`, `pseudo`).
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct AddrParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Virtual address (`0x`-hex or decimal string).
    pub addr: String,
}

/// Parameters for the `blocks` tool: one function's block summaries, paged.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct BlocksParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Function address: any address inside the function snaps to its
    /// containing entry.
    pub addr: String,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
}

/// Parameters for the `block_insns` tool: one block's instructions, paged.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct BlockInsnsParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Function address: any address inside the function snaps to its
    /// containing entry.
    pub addr: String,
    /// Block start address; must belong to the containing function.
    pub block: String,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
}

/// Parameters for the `diagnostics` tool: paged provenance records.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct DiagnosticsParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Only `unresolved-indirect-jump`, `unresolved-indirect-call`, or
    /// `decode-failure` sites.
    pub kind: Option<String>,
    /// Only sites in the function containing this address (`0x`-hex or
    /// decimal string).
    pub func: Option<String>,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
}

/// Parameters for byte-range tools (`disasm`, `ir`).
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct RangeParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Virtual address (`0x`-hex or decimal string).
    pub addr: String,
    /// Bytes to decode.
    pub len: usize,
}

/// Parameters for the `bytes` tool: raw byte range with typed views.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct BytesParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Virtual address (`0x`-hex or decimal string).
    pub addr: String,
    /// Bytes to read (capped at 1 MiB).
    pub len: usize,
    /// Typed view: `u8`, `u16`, `u32`, `u64`, `ptr`, `cstr`, `utf16` (default `u8`).
    pub r#as: Option<String>,
    /// Byte order for multi-byte views: `le` or `be` (default `le`).
    pub endian: Option<String>,
    /// Address of a stored type hint whose struct fields render over the
    /// range start (`0x`-hex or decimal string; `len` must cover the
    /// struct size).
    pub as_type: Option<String>,
}

/// Parameters for the `xrefs` tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct XrefsParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Only xrefs pointing at this address (`0x`-hex or decimal).
    pub to: Option<String>,
    /// Only xrefs originating at this address.
    pub from: Option<String>,
    /// Only `code`, `data`, `string`, `import`, or `inferred-code` xrefs.
    pub kind: Option<String>,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
    /// Pinned-pagination token from a previous page's `page_token`
    /// field: continues that page on the same snapshot identity
    /// (stale tokens fail `invalid`); `offset`, if given, must repeat
    /// the token's offset.
    pub page_token: Option<String>,
}

/// Parameters for the `ir_coverage` tool: arch-only coverage, or coverage
/// plus per-range accounting when `binary`/`addr`/`len` are all given.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct IrCoverageParams {
    /// Coverage arch: `x86_64`, `x86_32`, `aarch64`, `arm32`, `thumb`, `riscv32`, `riscv64`,
    /// `mips32`, `ppc32`, `ppc64`.
    pub arch: String,
    /// Path to the analyzed binary (needs `addr` and `len` for a range).
    pub binary: Option<String>,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Range address (`0x`-hex or decimal string; needs `binary` and `len`).
    pub addr: Option<String>,
    /// Range length in bytes (needs `binary` and `addr`).
    pub len: Option<usize>,
}

/// Parameters for the `rename` tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct RenameParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Function entry address (`0x`-hex or decimal string).
    pub addr: String,
    /// New name (empty string clears).
    pub name: String,
}

/// Parameters for the `comment` tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CommentParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Address to comment (`0x`-hex or decimal string).
    pub addr: String,
    /// Comment text (empty string clears).
    pub comment: String,
}

/// Parameters for the `set_type_hint` tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SetTypeHintParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Address storing the hint (`0x`-hex or decimal string, any address).
    pub addr: String,
    /// Wire hint JSON (`{"kind":"struct","name":..,"size":..,"fields":[..]}`);
    /// empty string clears the hint (plain comments are left alone).
    pub hint: String,
}

/// Parameters for the `define_func` tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct DefineFuncParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Seed address (`0x`-hex or decimal string, any address accepted).
    pub addr: String,
    /// 32-bit ARM decode mode: `arm` or `thumb` (other arches reject it).
    pub mode: Option<String>,
}

/// Parameters for the `undefine_func` tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct UndefineFuncParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Seed address (`0x`-hex or decimal string, any address accepted).
    pub addr: String,
}

/// Parameters for the `search_bytes` tool: bounded byte-pattern search.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SearchBytesParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Whitespace-separated full-byte tokens: two hex digits or `??`.
    pub pattern: String,
    /// Keep matches fully inside this section (e.g. `.text`).
    pub section: Option<String>,
    /// Half-open start (with range_end): keeps start <= x < end.
    /// Give one pair, not both.
    pub range_start: Option<String>,
    /// Half-open end (with range_start): keeps start <= x < end.
    /// Give one pair, not both.
    pub range_end: Option<String>,
    /// Inclusive lower bound (with range_hi): keeps lo <= x <= hi.
    /// Give one pair, not both.
    pub range_lo: Option<String>,
    /// Inclusive upper bound (with range_lo): keeps lo <= x <= hi.
    /// Give one pair, not both.
    pub range_hi: Option<String>,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
}

/// Parameters for the `crypto_scan` tool: static crypto-constant scan.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CryptoScanParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Keep only this constant (e.g. `aes-sbox`).
    pub name: Option<String>,
    /// Keep matches fully inside this section (e.g. `.rdata`).
    pub section: Option<String>,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
}

/// Parameters for the `scan_yara` tool: YARA rule scan over mapped bytes.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct YaraScanParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Path to the YARA rules file (local path only, never fetched).
    pub rules: String,
    /// Keep only this rule (e.g. `ransom_note`).
    pub rule: Option<String>,
    /// Keep matches whose start lies in this section (e.g. `.text`).
    pub section: Option<String>,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
}

/// Parameters for the `callees`/`callers` tools: depth-bounded transitive
/// callgraph reachability, paged under the protocol-1 envelope.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CallgraphParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Query address: any address inside the root function snaps to its
    /// containing entry.
    pub addr: String,
    /// Max call edges from the root (direct neighbors are depth 1;
    /// defaults to the 64-hop cap).
    pub depth: Option<usize>,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
}

/// Parameters for the `slice` tool: depth-bounded backward reachability
/// to one address, paged under the protocol-1 envelope.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SliceParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Slice root: every returned instruction can reach this address
    /// (`0x`-hex or decimal string; any mapped address is valid, including
    /// data/string targets in no function).
    pub addr: String,
    /// Max reverse hops from the root (direct predecessors are depth 1;
    /// defaults to 8; max 64).
    pub depth: Option<usize>,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
}

/// Parameters for the `annotations_import` tool: merge a portable document.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct AnnotationsImportParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Interchange document, as returned by `annotations_export`.
    pub document: String,
    /// Replace supplied fields on conflict instead of failing.
    pub overwrite: Option<bool>,
}

/// Parameters for the `flirt_hints` tool: read-only library-idiom hints.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct FlirtHintsParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Only hints for the function containing this address (`0x`-hex or
    /// decimal string).
    pub addr: Option<String>,
    /// Extra user signatures: path to our JSON document (as emitted by
    /// `sig_gen`) or an IDA `.pat` file (by extension). Read per call;
    /// never written.
    pub sigs: Option<String>,
    /// First row to return.
    pub offset: Option<usize>,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
}

/// Parameters for the `diff` tool: function-level diff between two binaries.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct DiffParams {
    /// Path of the first (baseline) binary.
    pub binary_a: String,
    /// Path of the second (new) binary.
    pub binary_b: String,
    /// Explicit project DB path for side A.
    pub db_a: Option<String>,
    /// Explicit project DB path for side B.
    pub db_b: Option<String>,
    /// Optional explicit raw mapping, applied to both binaries (the
    /// two-builds case shares one mapping).
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection, applied to both binaries (the two-builds
    /// case shares one selection); required for fat containers.
    pub fat_arch: Option<String>,
    /// First row of each of `added`/`removed`/`changed` to return.
    pub offset: Option<usize>,
    /// Max rows per list (clipped to [`crate::protocol::MAX_ROWS`]).
    pub limit: Option<usize>,
    /// Embed the side-B rename transfer document (side-A renames mapped
    /// through the pairing, ready for `annotations_import`).
    pub transfer_renames: Option<bool>,
}

/// Parameters for the `diff_func` tool: block-level delta between two
/// functions, one from each binary.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct DiffFuncParams {
    /// Path of the first (baseline) binary.
    pub binary_a: String,
    /// Path of the second (new) binary.
    pub binary_b: String,
    /// Function address on side A (snaps to the containing entry).
    pub addr_a: String,
    /// Function address on side B (snaps to the containing entry).
    pub addr_b: String,
    /// Explicit project DB path for side A.
    pub db_a: Option<String>,
    /// Explicit project DB path for side B.
    pub db_b: Option<String>,
    /// Optional explicit raw mapping, applied to both binaries (the
    /// two-builds case shares one mapping).
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection, applied to both binaries (the two-builds
    /// case shares one selection); required for fat containers.
    pub fat_arch: Option<String>,
}

/// Parameters for the `patch` tool: assemble replacement bytes at an
/// address and export the patch without writing the binary.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct PatchParams {
    /// Path to the analyzed binary.
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// Virtual address of the patched instruction (`0x`-hex or decimal).
    pub addr: String,
    /// Intel-syntax assembly encoded at `addr` (x86: `nop`, `ret`,
    /// `int3`, `jmp ADDR`, `call ADDR`; aarch64: `nop`, `ret`, `brk #IMM`,
    /// `b ADDR`, `bl ADDR`); exactly one of `asm`/`bytes`.
    pub asm: Option<String>,
    /// Literal bytes as whitespace-separated hex pairs (`"90 90"`);
    /// exactly one of `asm`/`bytes`.
    pub bytes: Option<String>,
    /// Write the patch file here (never the analyzed binary).
    pub out: Option<String>,
    /// Patch file format for `out`: `json` (default) or `ips`.
    pub format: Option<String>,
}

/// One operation inside a `batch` call: a read-only tool
/// name plus its tool-specific parameters (as an object, without the
/// batch envelope identity: `binary`/`db`/`raw`/`fat_arch` live on
/// [`BatchParams`] and are rejected inside `params`).
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct BatchOp {
    /// Read-only tool name (`func`, `cfg`, `pseudo`, `xrefs`, ...).
    pub tool: String,
    /// Tool-specific parameters object (e.g. `{"addr": "0x401000"}`).
    pub params: serde_json::Value,
}

/// Parameters for the `batch` tool: up to [`crate::protocol::MAX_BATCH_OPS`] read-only ops
/// over one open project.
///
/// The envelope opens the binary once; every op runs in order under that
/// entry lock and returns its own element of the `results` array, so one
/// round trip replaces the `func`/`cfg`/`pseudo`/`xrefs` per-function loop.
/// Write tools (`load`, `rename`, `comment`, `set_type_hint`,
/// `define_func`, `undefine_func`, `patch`, `annotations_import`) stay explicit
/// top-level calls and are rejected per op, as is the two-binary `diff`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct BatchParams {
    /// Path to the analyzed binary (shared by every op).
    pub binary: String,
    /// Explicit project DB path.
    pub db: Option<String>,
    /// Optional explicit raw mapping.
    pub raw: Option<RawParams>,
    /// Fat Mach-O slice selection (canonical `x86_64`/`x86_32`/`aarch64`/`arm32`
    /// or a `lipo` alias like `arm64`); required for fat containers.
    pub fat_arch: Option<String>,
    /// PDB path for debug names (PE only; local file, never fetched).
    pub pdb: Option<String>,
    /// External DWARF object path for debug names (local file, never fetched).
    pub debug_file: Option<String>,
    /// 1..=[`crate::protocol::MAX_BATCH_OPS`] ops, run in order over the single open.
    pub ops: Vec<BatchOp>,
}

// Per-op parameter shapes: subsets of the top-level tool params without
// the envelope identity. Serde rejects mistyped fields per op; the
// envelope keys are rejected separately in [`run_batch_op`] so a smuggled
// `binary` can never silently read another file.
#[derive(serde::Deserialize)]
struct BatchAddr {
    addr: String,
}

#[derive(serde::Deserialize)]
struct BatchBlocks {
    addr: String,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchBlockInsns {
    addr: String,
    block: String,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchDiagnostics {
    kind: Option<String>,
    func: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchRange {
    addr: String,
    len: usize,
}

#[derive(serde::Deserialize)]
struct BatchBytes {
    addr: String,
    len: usize,
    r#as: Option<String>,
    endian: Option<String>,
    as_type: Option<String>,
}

#[derive(serde::Deserialize)]
struct BatchFunctions {
    query: Option<String>,
    caller: Option<String>,
    callee: Option<String>,
    range_lo: Option<String>,
    range_hi: Option<String>,
    range_start: Option<String>,
    range_end: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
    page_token: Option<String>,
    envelope: Option<bool>,
}

#[derive(serde::Deserialize)]
struct BatchXrefs {
    to: Option<String>,
    from: Option<String>,
    kind: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
    page_token: Option<String>,
}

#[derive(serde::Deserialize)]
struct BatchStrings {
    start: Option<usize>,
    offset: Option<usize>,
    limit: Option<usize>,
    page_token: Option<String>,
    envelope: Option<bool>,
    pattern: Option<String>,
    min_len: Option<usize>,
    section: Option<String>,
    include_code: Option<bool>,
    decode: Option<String>,
    with_xrefs: Option<bool>,
}

#[derive(serde::Deserialize)]
struct BatchCallgraph {
    addr: String,
    depth: Option<usize>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchSearchBytes {
    pattern: String,
    section: Option<String>,
    range_start: Option<String>,
    range_end: Option<String>,
    range_lo: Option<String>,
    range_hi: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchFlirt {
    addr: Option<String>,
    sigs: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchPage {
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchIrCoverage {
    arch: String,
    addr: Option<String>,
    len: Option<usize>,
}

/// Deserialize one op's params, naming the op on type errors.
fn parse_op<T: serde::de::DeserializeOwned>(
    tool: &str,
    params: &serde_json::Value,
) -> Result<T, String> {
    serde_json::from_value(params.clone()).map_err(|e| format!("op {tool:?}: invalid params: {e}"))
}

/// Invalid-argument message text out of a core error (the single-tool
/// surface maps these to `invalid_params` with the same text).
fn invalid_msg(e: crate::error::Error) -> String {
    match e {
        crate::error::Error::Invalid(msg) => msg,
        other => other.to_string(),
    }
}

/// One accepted range spelling: inclusive `[lo, hi]` or half-open `[start, end)`.
enum RangeArg {
    Inclusive(u64, u64),
    HalfOpen(u64, u64),
}

/// Shared range-pair parsing for `functions` and `search_bytes`.
fn range_arg(
    lo: Option<String>,
    hi: Option<String>,
    start: Option<String>,
    end: Option<String>,
) -> Result<Option<RangeArg>, String> {
    let has_lo = lo.is_some() || hi.is_some();
    let has_half = start.is_some() || end.is_some();
    if has_lo && has_half {
        return Err(
            "give either range_lo/range_hi (inclusive) or range_start/range_end (half-open), not both"
                .to_string(),
        );
    }
    if lo.is_some() != hi.is_some() {
        return Err("range_lo and range_hi must be given together".to_string());
    }
    if start.is_some() != end.is_some() {
        return Err("range_start and range_end must be given together".to_string());
    }
    match (lo, hi, start, end) {
        (Some(lo), Some(hi), None, None) => Ok(Some(RangeArg::Inclusive(
            parse_addr(&lo).map_err(|e| e.to_string())?,
            parse_addr(&hi).map_err(|e| e.to_string())?,
        ))),
        (None, None, Some(start), Some(end)) => Ok(Some(RangeArg::HalfOpen(
            parse_addr(&start).map_err(|e| e.to_string())?,
            parse_addr(&end).map_err(|e| e.to_string())?,
        ))),
        (None, None, None, None) => Ok(None),
        _ => unreachable!("pair presence checked above"),
    }
}

/// Run one batch op against an already-open project.
///
/// Mirrors the matching single tool's validation and query (per-op row
/// and range limits apply unchanged); the only differences are the
/// envelope-owned identity and the string error, which becomes the op's
/// `{"error": ...}` element instead of a tool error.
#[allow(
    clippy::too_many_lines,
    reason = "batch dispatch: one small arm per read tool"
)]
fn run_batch_op(
    proj: &Project,
    tool: &str,
    params: &serde_json::Value,
    import_root: Option<&Path>,
) -> Result<serde_json::Value, String> {
    let obj = params
        .as_object()
        .ok_or_else(|| format!("op {tool:?}: params must be an object"))?;
    for key in [
        "binary",
        "db",
        "raw",
        "fat_arch",
        "pdb",
        "debug_file",
        "binary_a",
        "binary_b",
        "db_a",
        "db_b",
    ] {
        if obj.contains_key(key) {
            return Err(format!(
                "op {tool:?}: params must not carry {key:?}; the batch envelope owns the binary identity"
            ));
        }
    }
    match tool {
        "project_info" => {
            Ok(serde_json::to_value(proj.query().project_info()).expect("project_info serializes"))
        }
        "symbols" => Ok(proj.query().symbols_json()),
        "sections" => Ok(proj.query().sections_json()),
        "stats" => proj.query().stats_json().map_err(|e| e.to_string()),
        "headers" => proj.query().headers_json().map_err(|e| e.to_string()),
        "annotations_export" => {
            let doc = proj.query().export_annotations().map_err(|e| e.to_string())?;
            serde_json::from_str(&doc).map_err(|e| format!("encode annotation document: {e}"))
        }
        "func" | "cfg" | "structure" | "pseudo" | "annotation" => {
            let a: BatchAddr = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            match tool {
                "annotation" => Ok(proj.query().annotation_json(addr)),
                "func" => proj
                    .query().func_meta(addr)
                    .map_err(|e| e.to_string())
                    .map(|m| serde_json::to_value(m).expect("func_meta serializes")),
                "cfg" => proj.query().cfg_of(addr).map_err(|e| e.to_string()),
                "structure" => proj.query().structure_of(addr).map_err(|e| e.to_string()),
                _ => proj.query().pseudo_of(addr).map_err(|e| e.to_string()),
            }
        }
        "get_type_hint" => {
            let a: BatchAddr = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            let hint = proj.query().type_hint_at(addr).map_err(|e| e.to_string())?;
            let (addr_json, addr_hex) = crate::protocol::addr_pair(addr);
            Ok(serde_json::json!({
                "addr": addr_json,
                "addr_hex": addr_hex,
                "hint": hint.map(|h| crate::annotations::type_hint_json(&h)),
            }))
        }
        "blocks" => {
            let a: BatchBlocks = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            proj.query().func_blocks_page(addr, a.offset.unwrap_or(0), a.limit.unwrap_or(50))
                .map_err(|e| e.to_string())
                .map(|page| serde_json::to_value(page).expect("blocks page serializes"))
        }
        "block_insns" => {
            let a: BatchBlockInsns = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            let block = parse_addr(&a.block).map_err(|e| e.to_string())?;
            proj.query().func_block_insns_page(addr, block, a.offset.unwrap_or(0), a.limit.unwrap_or(50))
                .map_err(|e| e.to_string())
                .map(|page| serde_json::to_value(page).expect("block_insns page serializes"))
        }
        "diagnostics" => {
            let a: BatchDiagnostics = parse_op(tool, params)?;
            let kind = a
                .kind
                .as_deref()
                .map(crate::parse_diagnostic_kind)
                .transpose()
                .map_err(invalid_msg)?;
            let func = a
                .func
                .map(|v| parse_addr(&v))
                .transpose()
                .map_err(|e| e.to_string())?;
            proj.query().diagnostics(kind, func, a.offset.unwrap_or(0), a.limit.unwrap_or(50))
                .map_err(|e| e.to_string())
                .map(|page| serde_json::to_value(page).expect("diagnostics page serializes"))
        }
        "disasm" | "ir" => {
            let a: BatchRange = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            if tool == "disasm" {
                proj.query().disasm_at(addr, a.len)
                    .map_err(|e| e.to_string())
                    .map(|v| serde_json::to_value(v).expect("partial disasm serializes"))
            } else {
                proj.query().ir_at(addr, a.len).map_err(|e| e.to_string())
            }
        }
        "bytes" => {
            let a: BatchBytes = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            let as_type = a
                .as_type
                .map(|v| parse_addr(&v))
                .transpose()
                .map_err(|e| e.to_string())?;
            let as_ = a
                .r#as
                .as_deref()
                .map(crate::parse_bytes_as)
                .transpose()
                .map_err(invalid_msg)?
                .unwrap_or(crate::query::BytesAs::U8);
            let endian = a
                .endian
                .as_deref()
                .map(crate::parse_bytes_endian)
                .transpose()
                .map_err(invalid_msg)?
                .unwrap_or(crate::query::BytesEndian::Le);
            match as_type {
                Some(hint) => proj
                    .query().bytes_view_as_type(addr, a.len, as_, endian, hint)
                    .map_err(|e| e.to_string()),
                None => proj
                    .query().bytes_view(addr, a.len, as_, endian)
                    .map_err(|e| e.to_string())
                    .map(|v| serde_json::to_value(v).expect("bytes view serializes")),
            }
        }
        "functions" => {
            let a: BatchFunctions = parse_op(tool, params)?;
            let range = match range_arg(a.range_lo, a.range_hi, a.range_start, a.range_end)? {
                None => None,
                Some(RangeArg::Inclusive(lo, hi)) => Some((lo, hi)),
                Some(RangeArg::HalfOpen(start, end)) => {
                    if end <= start {
                        return Err(
                            "empty range: range_end must be greater than range_start".to_string(),
                        );
                    }
                    Some((start, end - 1))
                }
            };
            let filter = FunctionFilter {
                query: a.query,
                caller: a
                    .caller
                    .map(|v| parse_addr(&v))
                    .transpose()
                    .map_err(|e| e.to_string())?,
                callee: a
                    .callee
                    .map(|v| parse_addr(&v))
                    .transpose()
                    .map_err(|e| e.to_string())?,
                range,
            };
            if a.envelope == Some(false) {
                warn("warning: functions envelope is always on; envelope:false is ignored");
            }
            let page = proj
                .query()
                .functions_envelope_pinned(
                    &filter,
                    a.offset,
                    a.limit.unwrap_or(50),
                    a.page_token.as_deref(),
                )
                .map_err(invalid_msg)?;
            Ok(serde_json::to_value(page).expect("functions envelope serializes"))
        }
        "xrefs" => {
            let a: BatchXrefs = parse_op(tool, params)?;
            let kind = a
                .kind
                .as_deref()
                .map(parse_xref_kind)
                .transpose()
                .map_err(|e| e.to_string())?;
            let to =
                a.to.map(|v| parse_addr(&v))
                    .transpose()
                    .map_err(|e| e.to_string())?;
            let from = a
                .from
                .map(|v| parse_addr(&v))
                .transpose()
                .map_err(|e| e.to_string())?;
            let page = proj
                .query()
                .xref_rows_envelope_pinned(
                    to,
                    from,
                    kind,
                    a.offset,
                    a.limit.unwrap_or(50),
                    a.page_token.as_deref(),
                )
                .map_err(invalid_msg)?;
            Ok(serde_json::to_value(page).expect("xrefs page serializes"))
        }
        "strings" => {
            let a: BatchStrings = parse_op(tool, params)?;
            if a.offset.is_some() {
                warn("warning: strings offset is deprecated, use start");
            }
            let decode = a
                .decode
                .as_deref()
                .map(crate::scan::strings::parse_decode_spec)
                .transpose()
                .map_err(invalid_msg)?;
            let requested_start = a.start.or(a.offset);
            let filter = crate::protocol::StringsRequest {
                pattern: a.pattern,
                min_len: a.min_len,
                section: a.section,
                include_code: a.include_code,
                start: a.start,
                offset: a.offset,
                limit: a.limit,
            }
            .into();
            let with_xrefs = a.with_xrefs.unwrap_or(false);
            if a.envelope == Some(false) {
                warn("warning: strings envelope is always on; envelope:false is ignored");
            }
            let page = match decode {
                Some(spec) => proj.query().strings_decoded_rows_envelope_pinned(
                    &filter,
                    spec,
                    with_xrefs,
                    requested_start,
                    a.page_token.as_deref(),
                ),
                None => proj.query().strings_rows_envelope_pinned(
                    &filter,
                    with_xrefs,
                    requested_start,
                    a.page_token.as_deref(),
                ),
            }
            .map_err(invalid_msg)?;
            Ok(serde_json::to_value(page).expect("strings envelope serializes"))
        }
        "stack_strings" => {
            let a: BatchPage = parse_op(tool, params)?;
            Ok(serde_json::to_value(
                proj.query().stack_strings_page(a.offset.unwrap_or(0), a.limit.unwrap_or(50)),
            )
            .expect("stack strings serialize"))
        }
        "callees" | "callers" => {
            let a: BatchCallgraph = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            let depth = a.depth.unwrap_or(crate::engine::analysis::MAX_CALL_DEPTH);
            let page = if tool == "callees" {
                proj.query().callees_page(addr, depth, a.offset.unwrap_or(0), a.limit.unwrap_or(50))
            } else {
                proj.query().callers_page(addr, depth, a.offset.unwrap_or(0), a.limit.unwrap_or(50))
            }
            .map_err(invalid_msg)?;
            Ok(serde_json::to_value(page).expect("callgraph page serializes"))
        }
        "slice" => {
            let a: BatchCallgraph = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            proj.query().slice_page(
                addr,
                a.depth.unwrap_or(crate::engine::analysis::DEFAULT_SLICE_DEPTH),
                a.offset.unwrap_or(0),
                a.limit.unwrap_or(50),
            )
            .map_err(invalid_msg)
            .map(|page| serde_json::to_value(page).expect("slice page serializes"))
        }
        "search_bytes" => {
            let a: BatchSearchBytes = parse_op(tool, params)?;
            let range = match range_arg(a.range_lo, a.range_hi, a.range_start, a.range_end)? {
                None => None,
                Some(RangeArg::HalfOpen(start, end)) => Some((start, end)),
                Some(RangeArg::Inclusive(lo, hi)) => {
                    let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
                    Some((lo, hi.saturating_add(1)))
                }
            };
            proj.query().search_bytes(
                &a.pattern,
                a.section.as_deref(),
                range,
                a.offset.unwrap_or(0),
                a.limit.unwrap_or(50),
            )
            .map_err(invalid_msg)
            .map(|page| serde_json::to_value(page).expect("search_bytes page serializes"))
        }
        "flirt_hints" => {
            let a: BatchFlirt = parse_op(tool, params)?;
            let addr = a
                .addr
                .map(|v| parse_addr(&v))
                .transpose()
                .map_err(|e| e.to_string())?;
            let sigs_confined = a
                .sigs
                .as_deref()
                .map(|s| confine_with_root(import_root, std::path::Path::new(s), "--sigs"))
                .transpose()
                .map_err(invalid_msg)?;
            let extra = sigs_confined
                .as_deref()
                .map(crate::engine::flirt::load_signature_file)
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            proj.query().flirt_hints_with(addr, a.offset.unwrap_or(0), a.limit.unwrap_or(50), &extra)
                .map_err(|e| e.to_string())
                .map(|page| serde_json::to_value(page).expect("flirt hints page serializes"))
        }
        "sig_gen" => Ok(serde_json::to_value(proj.query().generate_signatures())
            .expect("signature document serializes")),
        "go_funcs" => {
            let a: BatchPage = parse_op(tool, params)?;
            proj.query().go_funcs_page(a.offset.unwrap_or(0), a.limit.unwrap_or(50))
                .map_err(|e| e.to_string())
                .map(|page| serde_json::to_value(page).expect("go funcs serialize"))
        }
        "ir_coverage" => {
            let a: BatchIrCoverage = parse_op(tool, params)?;
            let arch = crate::parse_raw_arch(&a.arch).map_err(|e| e.to_string())?;
            match (a.addr, a.len) {
                (None, None) => Ok(crate::ir_coverage(arch)),
                (Some(addr_s), Some(len)) => {
                    let addr = parse_addr(&addr_s).map_err(|e| e.to_string())?;
                    proj.query().ir_coverage_at(arch, addr, len).map_err(invalid_msg)
                }
                _ => Err(
                    "op \"ir_coverage\": addr and len must be given together (binary comes from the batch envelope)"
                        .to_string(),
                ),
            }
        }
        "load"
        | "rename"
        | "comment"
        | "set_type_hint"
        | "define_func"
        | "undefine_func"
        | "patch"
        | "annotations_import" => Err(format!(
            "batch rejects write tool {tool:?}: run it as a top-level call to keep writes explicit"
        )),
        "diff" | "diff_func" => Err(
            "batch rejects two-binary diff tools: they open two binaries; call them as top-level tools"
                .to_string(),
        ),
        "batch" => Err("batch ops cannot nest".to_string()),
        other => Err(format!("unknown batch op tool {other:?}")),
    }
}

/// MCP server handler; tools share one project cache.
///
/// The cache lock is held only for map manipulations: opens run outside
/// any lock (in `spawn_blocking`), and each cached project carries its own
/// [`Mutex`], so calls on different binaries proceed concurrently while
/// calls on one binary serialize. `redb` handles are never held across
/// calls — every sidecar open/save reopens its file under that file's
/// handle mutex (see the `db_locks` field), so the single-handle rule
/// holds without a global call lock.
#[derive(Debug, Clone, Default)]
pub struct BinscoutMcp {
    /// In-process LRU over open projects (see [`ProjectCache`]).
    cache: Arc<ProjectCache>,
    /// One mutex per sidecar path, shared by every entry that names it.
    ///
    /// `redb` enforces a single open handle per file per process with an
    /// OS file lock: a second open while a writable handle lives fails
    /// with `DatabaseAlreadyOpen`. Every window holding a sidecar handle —
    /// miss opens (read-only) and annotation persists/saves (writable) —
    /// runs under the file's mutex, so same-sidecar calls serialize while
    /// different sidecars proceed concurrently. Weak refs so idle files
    /// release their mutex; any spelling that resolves to one path shares
    /// one mutex through [`resolve_db_str`].
    db_locks: Arc<Mutex<HashMap<String, Weak<Mutex<()>>>>>,
    /// Canonical import root from server startup (see [`BinscoutMcp::new`]);
    /// `None` is local trust: every supplied path is accepted as today.
    import_root: Option<std::path::PathBuf>,
    /// Startup import-root failure from the environment: when set, every
    /// open fails typed `invalid` instead of silently serving unconfined.
    import_root_error: Option<String>,
}

/// Primary env var naming the MCP import root at startup; the handler
/// reads it once in [`BinscoutMcp::new`]. The first spelling is the
/// bead-literal name for this feature; [`IMPORT_ROOT_ENV_ALIAS`] is the
/// correctly-spelled alias accepted when the primary is unset.
const IMPORT_ROOT_ENV: &str = "BINSSCOUT_IMPORT_ROOT";

/// Alias for [`IMPORT_ROOT_ENV`] when the primary variable is unset.
const IMPORT_ROOT_ENV_ALIAS: &str = "BINSCOUT_IMPORT_ROOT";

/// Read the startup import root from the environment, canonicalized.
/// Unset means local trust; set-but-unusable fails closed.
fn import_root_from_env() -> Result<Option<std::path::PathBuf>, crate::error::Error> {
    let Some(raw) =
        std::env::var_os(IMPORT_ROOT_ENV).or_else(|| std::env::var_os(IMPORT_ROOT_ENV_ALIAS))
    else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Err(crate::error::Error::Invalid(format!(
            "{IMPORT_ROOT_ENV} is set but empty"
        )));
    }
    let root = std::path::PathBuf::from(raw);
    crate::canonical_import_root(&root).map(Some)
}

impl BinscoutMcp {
    /// New handler with a fresh project cache and import-root confinement
    /// from the environment (`BINSSCOUT_IMPORT_ROOT`, alias
    /// `BINSCOUT_IMPORT_ROOT`), read and canonicalized once here. An
    /// unusable root is remembered and fails every open typed `invalid`
    /// rather than serving unconfined. [`Default`] instead constructs
    /// with no confinement and no environment read.
    #[must_use]
    pub fn new() -> Self {
        let mut handler = Self::default();
        match import_root_from_env() {
            Ok(root) => handler.import_root = root,
            Err(e) => handler.import_root_error = Some(e.to_string()),
        }
        handler
    }

    /// New handler with an explicit import root (`None` = local trust),
    /// for embedders that set confinement programmatically instead of via
    /// the startup environment.
    ///
    /// # Errors
    /// [`crate::error::Error::Invalid`] when the root cannot be
    /// canonicalized or is not a directory.
    pub fn new_with_import_root(import_root: Option<&Path>) -> Result<Self, crate::error::Error> {
        Ok(Self {
            import_root: import_root.map(crate::canonical_import_root).transpose()?,
            ..Self::default()
        })
    }

    /// Confine one tool-supplied path to the startup import root. A
    /// remembered startup root failure fails closed here so no tool can
    /// reach its path unchecked; without a root the path passes through.
    fn confine(&self, candidate: &Path, purpose: &str) -> Result<std::path::PathBuf, ErrorData> {
        if let Some(msg) = &self.import_root_error {
            return Err(error_data(crate::error::Error::Invalid(msg.clone())));
        }
        confine_with_root(self.import_root.as_deref(), candidate, purpose).map_err(error_data)
    }

    /// Mutex serializing sidecar-handle windows for one resolved `db` path
    /// (see the [`BinscoutMcp::db_locks`] field docs). Shared by opens and
    /// persists; always taken before the entry lock, never after.
    fn db_lock(&self, db: &str) -> Arc<Mutex<()>> {
        let mut locks = self.db_locks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(live) = locks.get(db).and_then(Weak::upgrade) {
            return live;
        }
        let live = Arc::new(Mutex::new(()));
        locks.insert(db.to_string(), Arc::downgrade(&live));
        locks.retain(|_, w| w.strong_count() > 0);
        live
    }

    /// Cache identity plus validation facts for one open request, or `None`
    /// when the binary cannot be statted: the open path then runs uncached
    /// so it reports the canonical error.
    fn cache_key(
        binary: &str,
        db: Option<&str>,
        raw_opts: Option<crate::format::loader::RawOptions>,
        fat_arch: Option<&str>,
        debug: &crate::DebugOptions,
    ) -> Result<Option<(CacheKey, u64, SystemTime)>, ErrorData> {
        let bin_path = Path::new(binary);
        let (meta, canonical) = match (std::fs::metadata(bin_path), std::fs::canonicalize(bin_path))
        {
            (Ok(meta), Ok(canonical)) => (meta, canonical),
            _ => return Ok(None),
        };
        let mtime = match meta.modified() {
            Ok(t) => t,
            Err(_) => return Ok(None),
        };
        let mapping = match (raw_opts, fat_arch) {
            (Some(_), Some(_)) => {
                return Err(invalid_params(
                    "--raw and --fat-arch are exclusive (or MCP raw with fat_arch)",
                ));
            }
            (Some(opts), None) => crate::db::StoredMapping::for_request(Some(opts)),
            (None, Some(arch)) => crate::db::StoredMapping::for_fat_slice(arch),
            (None, None) => crate::db::StoredMapping::for_request(None),
        };
        let db_str = match db {
            Some(d) => resolve_db_str(d),
            None => format!("{}.rsdbg.redb", canonical.display()),
        };
        let mut debug_str = String::new();
        if let Some(p) = debug.pdb.as_ref() {
            let (dmeta, canon) = match (std::fs::metadata(p), std::fs::canonicalize(p)) {
                (Ok(m), Ok(c)) => (m, c),
                _ => return Ok(None),
            };
            debug_str.push_str(&format!(
                "pdb={}:{}:{:?};",
                canon.display(),
                dmeta.len(),
                dmeta.modified().ok()
            ));
        }
        if let Some(p) = debug.debug_file.as_ref() {
            let (dmeta, canon) = match (std::fs::metadata(p), std::fs::canonicalize(p)) {
                (Ok(m), Ok(c)) => (m, c),
                _ => return Ok(None),
            };
            debug_str.push_str(&format!(
                "dbg={}:{}:{:?};",
                canon.display(),
                dmeta.len(),
                dmeta.modified().ok()
            ));
        }
        Ok(Some((
            CacheKey {
                binary: canonical.display().to_string(),
                db: db_str,
                mapping: mapping.describe(),
                debug: debug_str,
            },
            meta.len(),
            mtime,
        )))
    }

    /// Open through the cache: a length/mtime-validated hit returns the
    /// live entry, otherwise the binary opens outside any lock and the
    /// result replaces the entry. Synchronous file I/O and analysis: call
    /// from `spawn_blocking` via [`BinscoutMcp::open_owned`].
    fn cached_entry(
        &self,
        binary: &str,
        db: Option<&str>,
        raw: Option<&RawParams>,
        fat_arch: Option<&str>,
        debug: &crate::DebugOptions,
    ) -> Result<Arc<ProjectEntry>, ErrorData> {
        // Import-root confinement gates the cache itself: an out-of-root
        // request must fail here, never be served a cached entry. The
        // uncached open below re-confines at the lib choke point.
        self.confine(Path::new(binary), "binary")?;
        if let Some(d) = db {
            self.confine(Path::new(d), "--db")?;
        }
        if let Some(p) = debug.pdb.as_deref() {
            self.confine(p, "--pdb")?;
        }
        if let Some(p) = debug.debug_file.as_deref() {
            self.confine(p, "--debug-file")?;
        }
        let raw_opts = raw_options(raw)?;
        let keyed = Self::cache_key(binary, db, raw_opts, fat_arch, debug)?;
        let Some((key, len, mtime)) = keyed else {
            return Ok(Arc::new(ProjectEntry::ephemeral(open_uncached(
                binary,
                db,
                raw_opts,
                fat_arch,
                debug,
                self.import_root.as_deref(),
            )?)));
        };
        if let Some(hit) = self.cache.lookup(&key, len, mtime) {
            return Ok(hit);
        }
        // The sidecar read inside the open holds a handle, so it runs under
        // the file mutex; analysis itself needs no lock and concurrent
        // misses on other files proceed.
        let db_mutex = self.db_lock(&key.db);
        let _db_guard = db_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let project = open_uncached(
            binary,
            db,
            raw_opts,
            fat_arch,
            debug,
            self.import_root.as_deref(),
        )?;
        // Re-stat so the stored facts describe the opened bytes; when the
        // file changed mid-open (or vanished) the entry stays ephemeral and
        // the next call revalidates from scratch.
        let entry = match Self::cache_key(binary, db, raw_opts, fat_arch, debug)? {
            Some((_, fresh_len, fresh_mtime)) => {
                let entry = Arc::new(ProjectEntry {
                    key,
                    file_len: fresh_len,
                    file_mtime: fresh_mtime,
                    project: Mutex::new(project),
                });
                self.cache.insert(entry.clone());
                entry
            }
            None => Arc::new(ProjectEntry::ephemeral(project)),
        };
        Ok(entry)
    }

    /// Async entry point for every binary-taking tool: the open (file
    /// read, hash, analysis or sidecar replay) runs on the blocking pool
    /// while the caller only awaits the `Arc`. Queries then run inline
    /// under the entry lock: row reads plus serialization, no I/O.
    async fn open_owned(
        &self,
        binary: String,
        db: Option<String>,
        raw: Option<RawParams>,
        fat_arch: Option<String>,
        debug: crate::DebugOptions,
    ) -> Result<Arc<ProjectEntry>, ErrorData> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            this.cached_entry(
                &binary,
                db.as_deref(),
                raw.as_ref(),
                fat_arch.as_deref(),
                &debug,
            )
        })
        .await
        .map_err(join_error)?
    }
}

#[tool_handler(
    name = "binscout-mcp",
    instructions = "Headless agent-first binary analysis. Every tool takes a binary path and returns one JSON document as text."
)]
impl ServerHandler for BinscoutMcp {}

#[tool_router]
impl BinscoutMcp {
    #[tool(
        name = "project_info",
        description = "Open a binary and report arch, format, entry, and analysis counts"
    )]
    async fn project_info(&self, p: Parameters<BinaryParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        ok(serde_json::to_value(proj.query().project_info()).expect("project_info serializes"))
    }

    #[tool(
        name = "load",
        description = "Open a binary and persist the analysis snapshot to the project DB (binary untouched); CLI `load` parity, warms the sidecar so later opens replay it instead of re-analyzing"
    )]
    async fn load(&self, p: Parameters<BinaryParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let db_mutex = self.db_lock(&entry.key.db);
        let _db_guard = db_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let proj = entry.lock_project();
        // Same skip as CLI `load`: a fresh snapshot needs no rewrite.
        if !proj.snapshot().is_fresh() {
            proj.snapshot().save().map_err(error_data)?;
        }
        ok(serde_json::to_value(proj.query().project_info()).expect("project_info serializes"))
    }

    #[tool(
        name = "functions",
        description = "List functions with rename-resolved names, filtered by query/caller/callee/range, paged by offset/limit. range_lo/range_hi are inclusive, range_start/range_end half-open; give one pair. Result is the protocol-1 page envelope with an exact total; rows carry calls_count, and direct callees are one callees query away (depth 1). Pass a previous page's page_token to continue on the same snapshot (stale tokens are invalid; offset, if given, must repeat the token's)"
    )]
    async fn functions(&self, p: Parameters<FunctionsParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        if p.envelope == Some(false) {
            warn("warning: functions envelope is always on; envelope:false is ignored");
        }
        // Cloned before the move into the open so filter errors keep their
        // post-open precedence (a missing binary still reports first).
        let (
            query,
            caller,
            callee,
            range_lo,
            range_hi,
            range_start,
            range_end,
            offset,
            limit,
            page_token,
        ) = (
            p.query.clone(),
            p.caller.clone(),
            p.callee.clone(),
            p.range_lo.clone(),
            p.range_hi.clone(),
            p.range_start.clone(),
            p.range_end.clone(),
            p.offset,
            p.limit,
            p.page_token.clone(),
        );
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let range =
            match range_arg(range_lo, range_hi, range_start, range_end).map_err(invalid_params)? {
                None => None,
                Some(RangeArg::Inclusive(lo, hi)) => Some((lo, hi)),
                Some(RangeArg::HalfOpen(start, end)) => {
                    if end <= start {
                        return Err(invalid_params(
                            "empty range: range_end must be greater than range_start",
                        ));
                    }
                    Some((start, end - 1))
                }
            };
        let filter = FunctionFilter {
            query,
            caller: opt_addr(caller)?,
            callee: opt_addr(callee)?,
            range,
        };
        let page = proj
            .query()
            .functions_envelope_pinned(&filter, offset, limit.unwrap_or(50), page_token.as_deref())
            .map_err(error_data)?;
        ok(serde_json::to_value(page).expect("functions envelope serializes"))
    }

    #[tool(
        name = "func",
        description = "Compact metadata of one function: entry, name, and block/insn/call counts. Any address inside the function snaps to its containing entry"
    )]
    async fn func(&self, p: Parameters<AddrParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let addr_s = p.addr.clone();
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.query()
            .func_meta(addr)
            .map_err(error_data)
            .and_then(|m| ok(serde_json::to_value(m).expect("func_meta serializes")))
    }

    #[tool(
        name = "blocks",
        description = "Block summaries of one function ordered by block start, paged with total block count. Any address inside the function snaps to its containing entry"
    )]
    async fn blocks(&self, p: Parameters<BlocksParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, offset, limit) = (p.addr.clone(), p.offset, p.limit);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.query()
            .func_blocks_page(addr, offset.unwrap_or(0), limit.unwrap_or(50))
            .map_err(error_data)
            .and_then(|page| ok(serde_json::to_value(page).expect("blocks page serializes")))
    }

    #[tool(
        name = "block_insns",
        description = "Instructions of one function-owned block in address order, paged. Addr snaps to its containing function; block must be a block start belonging to that function"
    )]
    async fn block_insns(&self, p: Parameters<BlockInsnsParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, block_s, offset, limit) = (p.addr.clone(), p.block.clone(), p.offset, p.limit);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        let block = parse_addr(&block_s).map_err(error_data)?;
        proj.query()
            .func_block_insns_page(addr, block, offset.unwrap_or(0), limit.unwrap_or(50))
            .map_err(error_data)
            .and_then(|page| ok(serde_json::to_value(page).expect("block_insns page serializes")))
    }

    #[tool(
        name = "diagnostics",
        description = "Analysis provenance: unresolved indirect sites and decode failures, filtered by kind and containing function, paged under the protocol-1 envelope"
    )]
    async fn diagnostics(&self, p: Parameters<DiagnosticsParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (kind_s, func_s, offset, limit) = (p.kind.clone(), p.func.clone(), p.offset, p.limit);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let kind = kind_s
            .as_deref()
            .map(crate::parse_diagnostic_kind)
            .transpose()
            .map_err(error_data)?;
        let func = opt_addr(func_s)?;
        proj.query()
            .diagnostics(kind, func, offset.unwrap_or(0), limit.unwrap_or(50))
            .map_err(error_data)
            .and_then(|page| ok(serde_json::to_value(page).expect("diagnostics page serializes")))
    }

    #[tool(
        name = "disasm",
        description = "Disassemble len bytes at addr with the binary architecture; returns the valid prefix plus error_at for the first bad opcode (null on a clean range)"
    )]
    async fn disasm(&self, p: Parameters<RangeParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, len) = (p.addr.clone(), p.len);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.query()
            .disasm_at(addr, len)
            .map_err(error_data)
            .and_then(|v| ok(serde_json::to_value(v).expect("partial disasm serializes")))
    }

    #[tool(
        name = "bytes",
        description = "Read len bytes at addr with typed views and VA/file provenance; returns addr twins, file_off (null for zero-fill), section, bytes_hex, decoded values plus exact values_hex twins for integer views (ranges cap at 1 MiB). as_type takes a stored type-hint address and renders its struct fields over the range start (len must cover the struct size)"
    )]
    async fn bytes(&self, p: Parameters<BytesParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, len, as_s, endian_s, as_type_s) = (
            p.addr.clone(),
            p.len,
            p.r#as.clone(),
            p.endian.clone(),
            p.as_type.clone(),
        );
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        let as_type = as_type_s
            .map(|v| parse_addr(&v))
            .transpose()
            .map_err(error_data)?;
        let as_ = as_s
            .as_deref()
            .map(crate::parse_bytes_as)
            .transpose()
            .map_err(error_data)?
            .unwrap_or(crate::query::BytesAs::U8);
        let endian = endian_s
            .as_deref()
            .map(crate::parse_bytes_endian)
            .transpose()
            .map_err(error_data)?
            .unwrap_or(crate::query::BytesEndian::Le);
        match as_type {
            Some(hint) => proj
                .query()
                .bytes_view_as_type(addr, len, as_, endian, hint)
                .map_err(error_data)
                .and_then(ok),
            None => proj
                .query()
                .bytes_view(addr, len, as_, endian)
                .map_err(error_data)
                .and_then(|v| ok(serde_json::to_value(v).expect("bytes view serializes"))),
        }
    }

    #[tool(
        name = "cfg",
        description = "Control-flow graph of one function: block nodes plus block edges. Any address inside the function snaps to its containing entry"
    )]
    async fn cfg(&self, p: Parameters<AddrParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let addr_s = p.addr.clone();
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.query().cfg_of(addr).map_err(error_data).and_then(ok)
    }

    #[tool(
        name = "structure",
        description = "Approximate control-flow structure of one function: syntactic loops (back-edge headers with latches) and ifs (two-successor branch sites with then/else targets) plus an approximation warning. Any address inside the function snaps to its containing entry"
    )]
    async fn structure(&self, p: Parameters<AddrParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let addr_s = p.addr.clone();
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.query()
            .structure_of(addr)
            .map_err(error_data)
            .and_then(ok)
    }

    #[tool(
        name = "pseudo",
        description = "Approximate pseudo-C of one function: one lossy C-like line per IR row plus assembled text, with an approximation warning. Any address inside the function snaps to its containing entry"
    )]
    async fn pseudo(&self, p: Parameters<AddrParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let addr_s = p.addr.clone();
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.query()
            .pseudo_of(addr)
            .map_err(error_data)
            .and_then(ok)
    }

    #[tool(
        name = "callees",
        description = "Transitive callees of one function out to depth hops (direct callees are depth 1), ordered by entry with shortest distance, paged under the protocol-1 envelope. Addr snaps to its containing function"
    )]
    async fn callees(&self, p: Parameters<CallgraphParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, depth, offset, limit) = (p.addr.clone(), p.depth, p.offset, p.limit);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.query()
            .callees_page(
                addr,
                depth.unwrap_or(crate::engine::analysis::MAX_CALL_DEPTH),
                offset.unwrap_or(0),
                limit.unwrap_or(50),
            )
            .map_err(error_data)
            .and_then(|page| ok(serde_json::to_value(page).expect("callees page serializes")))
    }

    #[tool(
        name = "callers",
        description = "Transitive callers of one function out to depth hops (direct callers are depth 1), ordered by entry with shortest distance, paged under the protocol-1 envelope. Addr snaps to its containing function"
    )]
    async fn callers(&self, p: Parameters<CallgraphParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, depth, offset, limit) = (p.addr.clone(), p.depth, p.offset, p.limit);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.query()
            .callers_page(
                addr,
                depth.unwrap_or(crate::engine::analysis::MAX_CALL_DEPTH),
                offset.unwrap_or(0),
                limit.unwrap_or(50),
            )
            .map_err(error_data)
            .and_then(|page| ok(serde_json::to_value(page).expect("callers page serializes")))
    }

    #[tool(
        name = "slice",
        description = "Backward slice of one address: every instruction that can reach it via xref edges (any kind) and intra-function CFG predecessors, out to depth hops (direct predecessors are depth 1), ordered by address with shortest distance, paged under the protocol-1 envelope. Any mapped address is a valid root; unmapped roots error. depth defaults to 8 (max 64)."
    )]
    async fn slice(&self, p: Parameters<SliceParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, depth, offset, limit) = (p.addr.clone(), p.depth, p.offset, p.limit);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.query()
            .slice_page(
                addr,
                depth.unwrap_or(crate::engine::analysis::DEFAULT_SLICE_DEPTH),
                offset.unwrap_or(0),
                limit.unwrap_or(50),
            )
            .map_err(error_data)
            .and_then(|page| ok(serde_json::to_value(page).expect("slice page serializes")))
    }

    #[tool(
        name = "xrefs",
        description = "Cross-references filtered by to/from address and kind, under the protocol-1 page envelope; rows carry the containing function (from_func/from_func_name), the target display name (to_name), and the string preview for string-kind rows (to_string). Pass a previous page's page_token to continue on the same snapshot (stale tokens are invalid; offset, if given, must repeat the token's)"
    )]
    async fn xrefs(&self, p: Parameters<XrefsParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (kind_s, to_s, from_s, offset, limit, page_token) = (
            p.kind.clone(),
            p.to.clone(),
            p.from.clone(),
            p.offset,
            p.limit,
            p.page_token.clone(),
        );
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let kind = kind_s
            .as_deref()
            .map(parse_xref_kind)
            .transpose()
            .map_err(error_data)?;
        let (to, from) = (opt_addr(to_s)?, opt_addr(from_s)?);
        let page = proj
            .query()
            .xref_rows_envelope_pinned(
                to,
                from,
                kind,
                offset,
                limit.unwrap_or(50),
                page_token.as_deref(),
            )
            .map_err(error_data)?;
        ok(serde_json::to_value(page).expect("xrefs page serializes"))
    }

    #[tool(
        name = "strings",
        description = "Extracted strings ordered by address, filtered by pattern/min-len/section, paged by start/limit. Hits in executable memory are hidden unless pattern, section, or include_code is given. Decode renders a read-only obfuscated view: xor:<byte>, xor:0x<HEXKEY> (rolling multi-byte key), add:<byte>, rot:<0-7>, or bare base64 (blob plaintext). offset is a deprecated alias of start. Result is the protocol-1 page envelope with an exact total. With with_xrefs, each row carries its bounded referencing-instruction list. Pass a previous page's page_token to continue on the same snapshot (stale tokens are invalid; start, if given, must repeat the token's)"
    )]
    async fn strings(&self, p: Parameters<StringsParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        if p.offset.is_some() {
            warn("warning: strings offset is deprecated, use start");
        }
        if p.envelope == Some(false) {
            warn("warning: strings envelope is always on; envelope:false is ignored");
        }
        let decode = p
            .decode
            .as_deref()
            .map(crate::scan::strings::parse_decode_spec)
            .transpose()
            .map_err(error_data)?;
        // Cloned before the move into the open; the decode error above keeps
        // its pre-open precedence.
        let (pattern, min_len, section, include_code, start, offset, limit, with_xrefs, page_token) = (
            p.pattern.clone(),
            p.min_len,
            p.section.clone(),
            p.include_code,
            p.start,
            p.offset,
            p.limit,
            p.with_xrefs.unwrap_or(false),
            p.page_token.clone(),
        );
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let requested_start = start.or(offset);
        let filter = crate::protocol::StringsRequest {
            pattern,
            min_len,
            section,
            include_code,
            start,
            offset,
            limit,
        }
        .into();
        let page = match decode {
            Some(spec) => proj.query().strings_decoded_rows_envelope_pinned(
                &filter,
                spec,
                with_xrefs,
                requested_start,
                page_token.as_deref(),
            ),
            None => proj.query().strings_rows_envelope_pinned(
                &filter,
                with_xrefs,
                requested_start,
                page_token.as_deref(),
            ),
        }
        .map_err(error_data)?;
        ok(serde_json::to_value(page).expect("strings envelope serializes"))
    }

    #[tool(
        name = "stack_strings",
        description = "Recovered stack-constructed strings: runs of mov [rsp/rbp+off], imm within one block, reassembled with function and address; paged under the protocol-1 envelope"
    )]
    async fn stack_strings(&self, p: Parameters<PagedBinaryParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        ok(serde_json::to_value(
            entry
                .lock_project()
                .query()
                .stack_strings_page(p.offset.unwrap_or(0), p.limit.unwrap_or(50)),
        )
        .expect("stack strings serialize"))
    }

    #[tool(
        name = "symbols",
        description = "Imports, exports, and symbol-table code addresses of the binary"
    )]
    async fn symbols(&self, p: Parameters<BinaryParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        ok(entry.lock_project().query().symbols_json())
    }

    #[tool(
        name = "stats",
        description = "Storage stats: binary size, sidecar DB size, and analysis counts"
    )]
    async fn stats(&self, p: Parameters<BinaryParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        entry
            .lock_project()
            .query()
            .stats_json()
            .map_err(error_data)
            .and_then(ok)
    }

    #[tool(
        name = "headers",
        description = "Header metadata: triage staples (PE mitigations/imphash/PDB, ELF interpreter/needed/RELRO/NX/PIE, Mach-O load commands/codesign) plus sha256/md5. Computed on demand from the container bytes, never persisted"
    )]
    async fn headers(&self, p: Parameters<BinaryParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        entry
            .lock_project()
            .query()
            .headers_json()
            .map_err(error_data)
            .and_then(ok)
    }

    #[tool(
        name = "sections",
        description = "Section table: name, virtual address (PE: IMAGE_BASE + RVA), in-memory and file sizes, Shannon entropy (bits per byte), permissions"
    )]
    async fn sections(&self, p: Parameters<BinaryParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        ok(entry.lock_project().query().sections_json())
    }

    #[tool(
        name = "ir",
        description = "Lift len bytes at addr to P-code-inspired IR"
    )]
    async fn ir(&self, p: Parameters<RangeParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, len) = (p.addr.clone(), p.len);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.query()
            .ir_at(addr, len)
            .map_err(error_data)
            .and_then(ok)
    }

    #[tool(
        name = "ir_coverage",
        description = "Machine-readable IR lift coverage for one arch (implemented families, partial mappings, limitations); with binary/addr/len adds per-range decoded/lifted/unlifted counts from actual lifts plus a bounded mnemonic summary"
    )]
    async fn ir_coverage(&self, p: Parameters<IrCoverageParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let arch = crate::parse_raw_arch(&p.arch).map_err(error_data)?;
        match (p.binary, p.addr, p.len) {
            (None, None, None) => ok(crate::ir_coverage(arch)),
            (Some(binary), Some(addr_s), Some(len)) => {
                let entry = self
                    .open_owned(
                        binary,
                        p.db,
                        p.raw,
                        p.fat_arch,
                        debug_options(p.pdb, p.debug_file),
                    )
                    .await?;
                let proj = entry.lock_project();
                let addr = parse_addr(&addr_s).map_err(error_data)?;
                proj.query()
                    .ir_coverage_at(arch, addr, len)
                    .map_err(error_data)
                    .and_then(ok)
            }
            _ => Err(invalid_params(
                "ir_coverage range needs binary, addr, and len together",
            )),
        }
    }

    #[tool(
        name = "rename",
        description = "Rename a function in the project DB (binary untouched); empty name clears"
    )]
    async fn rename(&self, p: Parameters<RenameParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, name) = (p.addr.clone(), p.name.clone());
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let db_mutex = self.db_lock(&entry.key.db);
        let _db_guard = db_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let mut proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.annotate()
            .rename_function(addr, &name)
            .map_err(error_data)?;
        ok(proj.query().annotation_json(addr))
    }

    #[tool(
        name = "comment",
        description = "Comment any address in the project DB (binary untouched); empty comment clears"
    )]
    async fn comment(&self, p: Parameters<CommentParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, comment) = (p.addr.clone(), p.comment.clone());
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let db_mutex = self.db_lock(&entry.key.db);
        let _db_guard = db_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let mut proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.annotate()
            .set_comment(addr, &comment)
            .map_err(error_data)?;
        ok(proj.query().annotation_json(addr))
    }

    #[tool(
        name = "set_type_hint",
        description = "Store a structured struct-layout hint at any address from wire JSON {kind, name, size, fields} (binary untouched); empty hint clears the hint, plain comments are left alone"
    )]
    async fn set_type_hint(&self, p: Parameters<SetTypeHintParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, hint) = (p.addr.clone(), p.hint.clone());
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let db_mutex = self.db_lock(&entry.key.db);
        let _db_guard = db_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let mut proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.annotate()
            .set_type_hint_json(addr, &hint)
            .map_err(error_data)?;
        hint_envelope(&proj, addr).and_then(ok)
    }

    #[tool(
        name = "get_type_hint",
        description = "Read the structured struct-layout hint at one address (wire JSON or null; corrupt hints error, plain comments read as null). Read-only: never creates or modifies the sidecar"
    )]
    async fn get_type_hint(&self, p: Parameters<AddrParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let addr_s = p.addr.clone();
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        hint_envelope(&proj, addr).and_then(ok)
    }

    #[tool(
        name = "annotation",
        description = "Read the annotation at one address (rename/comment with addr twins; nulls when unset). Read-only: never creates or modifies the sidecar; CLI `annotate` without flags parity"
    )]
    async fn annotation(&self, p: Parameters<AddrParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let addr_s = p.addr.clone();
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        ok(proj.query().annotation_json(addr))
    }

    #[tool(
        name = "define_func",
        description = "Define a user function seed at any address (binary untouched) and re-analyze so the function materializes when the bytes decode; optional 32-bit ARM decode mode arm/thumb"
    )]
    async fn define_func(&self, p: Parameters<DefineFuncParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, mode_s) = (p.addr.clone(), p.mode.clone());
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let db_mutex = self.db_lock(&entry.key.db);
        let _db_guard = db_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let mut proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        let mode = mode_s
            .as_deref()
            .map(crate::parse_seed_mode)
            .transpose()
            .map_err(error_data)?;
        proj.annotate()
            .define_func(addr, mode)
            .map_err(error_data)?;
        ok(proj.query().seed_json(addr))
    }

    #[tool(
        name = "undefine_func",
        description = "Exclude a function seed at any address (binary untouched) and re-analyze; the row is kept as data"
    )]
    async fn undefine_func(&self, p: Parameters<UndefineFuncParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let addr_s = p.addr.clone();
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let db_mutex = self.db_lock(&entry.key.db);
        let _db_guard = db_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let mut proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        proj.annotate().undefine_func(addr).map_err(error_data)?;
        ok(proj.query().seed_json(addr))
    }

    #[tool(
        name = "search_bytes",
        description = "Search mapped file bytes for a whitespace-separated hex pattern (two hex digits or ?? per token), filtered by section/range, paged with total match count. range_lo/range_hi are inclusive, range_start/range_end half-open; give one pair"
    )]
    async fn search_bytes(&self, p: Parameters<SearchBytesParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (pattern, section, range_lo, range_hi, range_start, range_end, offset, limit) = (
            p.pattern.clone(),
            p.section.clone(),
            p.range_lo.clone(),
            p.range_hi.clone(),
            p.range_start.clone(),
            p.range_end.clone(),
            p.offset,
            p.limit,
        );
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let range =
            match range_arg(range_lo, range_hi, range_start, range_end).map_err(invalid_params)? {
                None => None,
                Some(RangeArg::HalfOpen(start, end)) => Some((start, end)),
                Some(RangeArg::Inclusive(lo, hi)) => {
                    let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
                    Some((lo, hi.saturating_add(1)))
                }
            };
        proj.query()
            .search_bytes(
                &pattern,
                section.as_deref(),
                range,
                offset.unwrap_or(0),
                limit.unwrap_or(50),
            )
            .map_err(error_data)
            .and_then(|page| ok(serde_json::to_value(page).expect("search_bytes page serializes")))
    }

    #[tool(
        name = "crypto_scan",
        description = "Scan mapped bytes for known crypto constants (AES/SHA/MD5 tables, ChaCha sigma, Blowfish P-array, TEA delta), filtered by name/section, paged with xref counts per hit"
    )]
    async fn crypto_scan(&self, p: Parameters<CryptoScanParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (name, section, offset, limit) = (p.name.clone(), p.section.clone(), p.offset, p.limit);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        proj.query()
            .crypto_scan(
                name.as_deref(),
                section.as_deref(),
                offset.unwrap_or(0),
                limit.unwrap_or(50),
            )
            .map_err(error_data)
            .and_then(|page| ok(serde_json::to_value(page).expect("crypto_scan page serializes")))
    }

    #[tool(
        name = "scan_yara",
        description = "Scan mapped bytes with user-supplied YARA rules (local path only, never fetched), paged with VA, section, and containing function per hit; requires the yara cargo feature"
    )]
    async fn scan_yara(&self, p: Parameters<YaraScanParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (rules, rule, section, offset, limit) = (
            p.rules.clone(),
            p.rule.clone(),
            p.section.clone(),
            p.offset,
            p.limit,
        );
        let rules_confined = self.confine(Path::new(&rules), "rules")?;
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        proj.query()
            .scan_yara(
                &rules_confined,
                rule.as_deref(),
                section.as_deref(),
                offset.unwrap_or(0),
                limit.unwrap_or(50),
            )
            .map_err(error_data)
            .and_then(|page| ok(serde_json::to_value(page).expect("scan_yara page serializes")))
    }

    #[tool(
        name = "annotations_export",
        description = "Emit the portable annotation interchange document (revision, sha256, size, mapping, sorted rows); read-only, never creates or modifies the sidecar"
    )]
    async fn annotations_export(&self, p: Parameters<BinaryParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let doc = proj.query().export_annotations().map_err(error_data)?;
        serde_json::from_str::<serde_json::Value>(&doc)
            .map_err(|e| {
                error_data(crate::error::Error::Storage(format!(
                    "encode annotation document: {e}"
                )))
            })
            .and_then(ok)
    }

    #[tool(
        name = "annotations_import",
        description = "Atomically merge a portable annotation document into the project DB; returns row/change counts. Default fails on conflicting fields, overwrite replaces supplied fields only"
    )]
    async fn annotations_import(
        &self,
        p: Parameters<AnnotationsImportParams>,
    ) -> Result<String, ErrorData> {
        let p = all_params(p);
        // Cloned before the move into the open so the transport note below
        // still holds: validation happens after the open, inside the entry
        // lock, before any write.
        let (document, overwrite) = (p.document.clone(), p.overwrite);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let db_mutex = self.db_lock(&entry.key.db);
        let _db_guard = db_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let mut proj = entry.lock_project();
        // Transport note: rmcp delivers `document` as a fully-materialized
        // `String` before this runs, so no pre-parse cap exists at this
        // layer; the core re-checks the 16 MiB serialized cap plus row/text
        // budgets during validation, before any write, and every failure
        // leaves the DB and memory unchanged.
        proj.annotate()
            .import_annotations(&document, overwrite.unwrap_or(false))
            .map_err(error_data)
            .and_then(|s| ok(serde_json::json!({"rows": s.rows, "changed": s.changed})))
    }

    #[tool(
        name = "flirt_hints",
        description = "FLIRT-like library hints: corpus signature matches over each function's leading bytes, paged under the protocol-1 envelope. Suggested names stay hints; read-only, never renames or writes the sidecar"
    )]
    async fn flirt_hints(&self, p: Parameters<FlirtHintsParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, sigs_s, offset, limit) = (p.addr.clone(), p.sigs.clone(), p.offset, p.limit);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = opt_addr(addr_s)?;
        let sigs_confined = sigs_s
            .as_deref()
            .map(|s| self.confine(Path::new(s), "--sigs"))
            .transpose()?;
        let extra = sigs_confined
            .as_deref()
            .map(crate::engine::flirt::load_signature_file)
            .transpose()
            .map_err(error_data)?
            .unwrap_or_default();
        proj.query()
            .flirt_hints_with(addr, offset.unwrap_or(0), limit.unwrap_or(50), &extra)
            .map_err(error_data)
            .and_then(|page| ok(serde_json::to_value(page).expect("flirt hints page serializes")))
    }

    #[tool(
        name = "sig_gen",
        description = "Emit a JSON signature document for the binary's named functions (masked leading bytes with len/crc): the sigs input that flirt_hints reads back. Read-only, never writes the binary or the sidecar"
    )]
    async fn sig_gen(&self, p: Parameters<BinaryParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        ok(serde_json::to_value(proj.query().generate_signatures())
            .expect("signature document serializes"))
    }

    #[tool(
        name = "go_funcs",
        description = "Recover Go functions from the pclntab table: linker names plus exact entry/end ranges for stripped Go binaries; paged under the protocol-1 envelope"
    )]
    async fn go_funcs(&self, p: Parameters<PagedBinaryParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        proj.query()
            .go_funcs_page(p.offset.unwrap_or(0), p.limit.unwrap_or(50))
            .map_err(error_data)
            .and_then(|page| ok(serde_json::to_value(page).expect("go funcs serialize")))
    }

    #[tool(
        name = "diff",
        description = "Function-level diff between two binaries: byte-identical pairs are matched, content-matched pairs are changed (with the match reason; neighbours of matched pairs propagate BinDiff-style), the rest is added (only in B) / removed (only in A). Each list pages under the protocol-1 envelope via offset/limit; transfer_renames embeds the side-B rename document for annotations_import. Both projects open read-only, never creating or modifying a sidecar"
    )]
    async fn diff(&self, p: Parameters<DiffParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        raw_options(p.raw.as_ref())?;
        let offset = p.offset.unwrap_or(0);
        let limit = p.limit.unwrap_or(50);
        let transfer = p.transfer_renames.unwrap_or(false);
        // Both sides open concurrently on the blocking pool; each lands on
        // its own cache entry (same binary twice shares one). Guards take
        // in pointer order below, so opposite-side concurrent diffs cannot
        // deadlock.
        let (entry_a, entry_b) = tokio::join!(
            self.open_owned(
                p.binary_a.clone(),
                p.db_a.clone(),
                p.raw.clone(),
                p.fat_arch.clone(),
                crate::DebugOptions::default(),
            ),
            self.open_owned(
                p.binary_b.clone(),
                p.db_b.clone(),
                p.raw.clone(),
                p.fat_arch.clone(),
                crate::DebugOptions::default(),
            )
        );
        let (entry_a, entry_b) = (entry_a?, entry_b?);
        let report = if Arc::ptr_eq(&entry_a, &entry_b) {
            let proj = entry_a.lock_project();
            let mut report = crate::diff::queries_page(&proj.query(), &proj.query(), offset, limit);
            if transfer {
                report.transfer = Some(
                    crate::diff::transfer_renames(&proj.query(), &proj.query())
                        .map_err(error_data)?,
                );
            }
            report
        } else if Arc::as_ptr(&entry_a) < Arc::as_ptr(&entry_b) {
            let a = entry_a.lock_project();
            let b = entry_b.lock_project();
            let mut report = crate::diff::queries_page(&a.query(), &b.query(), offset, limit);
            if transfer {
                report.transfer = Some(
                    crate::diff::transfer_renames(&a.query(), &b.query()).map_err(error_data)?,
                );
            }
            report
        } else {
            let b = entry_b.lock_project();
            let a = entry_a.lock_project();
            let mut report = crate::diff::queries_page(&a.query(), &b.query(), offset, limit);
            if transfer {
                report.transfer = Some(
                    crate::diff::transfer_renames(&a.query(), &b.query()).map_err(error_data)?,
                );
            }
            report
        };
        ok(serde_json::to_value(report).expect("diff report serializes"))
    }

    #[tool(
        name = "diff_func",
        description = "Block- and instruction-level delta between two functions, one from each binary: blocks match by hash then by position, and every matched block carries a bounded instruction edit script. Both addresses snap to their containing entries. Both projects open read-only, never creating or modifying a sidecar"
    )]
    async fn diff_func(&self, p: Parameters<DiffFuncParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        raw_options(p.raw.as_ref())?;
        let addr_a = crate::protocol::parse_addr(&p.addr_a).map_err(error_data)?;
        let addr_b = crate::protocol::parse_addr(&p.addr_b).map_err(error_data)?;
        let (entry_a, entry_b) = tokio::join!(
            self.open_owned(
                p.binary_a.clone(),
                p.db_a.clone(),
                p.raw.clone(),
                p.fat_arch.clone(),
                crate::DebugOptions::default(),
            ),
            self.open_owned(
                p.binary_b.clone(),
                p.db_b.clone(),
                p.raw.clone(),
                p.fat_arch.clone(),
                crate::DebugOptions::default(),
            )
        );
        let (entry_a, entry_b) = (entry_a?, entry_b?);
        let report = if Arc::ptr_eq(&entry_a, &entry_b) {
            let proj = entry_a.lock_project();
            crate::diff::diff_func(&proj.query(), addr_a, &proj.query(), addr_b)
                .map_err(error_data)?
        } else if Arc::as_ptr(&entry_a) < Arc::as_ptr(&entry_b) {
            let a = entry_a.lock_project();
            let b = entry_b.lock_project();
            crate::diff::diff_func(&a.query(), addr_a, &b.query(), addr_b).map_err(error_data)?
        } else {
            let b = entry_b.lock_project();
            let a = entry_a.lock_project();
            crate::diff::diff_func(&a.query(), addr_a, &b.query(), addr_b).map_err(error_data)?
        };
        ok(serde_json::to_value(report).expect("func diff report serializes"))
    }

    #[tool(
        name = "patch",
        description = "Assemble replacement bytes at one x86 or aarch64 address and export the patch (va, file_off, old_hex, new_hex, size_ok) without writing the binary. Exactly one of asm (x86: general-purpose integer Intel syntax, ;-separated for multiple instructions, including legacy nop/ret/int3/jmp ADDR/call ADDR; aarch64: nop, ret, brk #IMM, b ADDR, bl ADDR, encoded at addr) or bytes (whitespace-separated hex pairs); shorter replacements NOP-pad to the instruction boundary, longer ones report size_ok:false. Out optionally writes a json/ips patch file that must differ from the binary"
    )]
    async fn patch(&self, p: Parameters<PatchParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        let (addr_s, asm, bytes, out, format) = (
            p.addr.clone(),
            p.asm.clone(),
            p.bytes.clone(),
            p.out.clone(),
            p.format.clone(),
        );
        if format.is_some() && out.is_none() {
            return Err(invalid_params("patch format needs out"));
        }
        let out_confined = match &out {
            Some(o) => Some(self.confine(Path::new(o), "patch --out")?),
            None => None,
        };
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb, p.debug_file),
            )
            .await?;
        let proj = entry.lock_project();
        let addr = parse_addr(&addr_s).map_err(error_data)?;
        let input = match (asm, bytes) {
            (Some(text), None) => crate::patch::PatchInput::Asm(text),
            (None, Some(text)) => crate::patch::PatchInput::Bytes(
                crate::patch::parse_patch_bytes(&text).map_err(error_data)?,
            ),
            (Some(_), Some(_)) => {
                return Err(invalid_params("patch takes exactly one of asm/bytes"));
            }
            (None, None) => return Err(invalid_params("patch needs asm or bytes")),
        };
        let preview = proj
            .query()
            .patch_preview(addr, &input)
            .map_err(error_data)?;
        let mut value = serde_json::to_value(&preview).expect("patch preview serializes");
        if let Some(out) = &out_confined {
            let fmt = match format {
                Some(name) => crate::patch::parse_patch_format(&name).map_err(error_data)?,
                None => crate::patch::PatchFileFormat::Json,
            };
            let summary = proj
                .query()
                .write_patch_file(&preview, out, fmt)
                .map_err(error_data)?;
            for (key, val) in summary.as_object().expect("summary is an object") {
                value[key] = val.clone();
            }
        }
        ok(value)
    }

    #[tool(
        name = "batch",
        description = "Run up to 32 read-only ops over one open project: the envelope binary/db/raw/fat_arch applies to every op, ops run in order under a single open, and the result is {results: [{ok} | {error}]} with per-op limits unchanged and total output capped at 1 MiB (write tools and diff are rejected per op)"
    )]
    async fn batch(&self, p: Parameters<BatchParams>) -> Result<String, ErrorData> {
        let p = all_params(p);
        if p.ops.is_empty() || p.ops.len() > MAX_BATCH_OPS {
            return Err(invalid_params(format!(
                "batch holds 1..={MAX_BATCH_OPS} ops, got {}",
                p.ops.len()
            )));
        }
        let entry = self
            .open_owned(
                p.binary,
                p.db,
                p.raw,
                p.fat_arch,
                debug_options(p.pdb.clone(), p.debug_file.clone()),
            )
            .await?;
        let proj = entry.lock_project();
        // Sequential under one entry lock: deterministic order, one open,
        // no concurrent mutation mid-batch. Error elements count toward
        // the cap like values so the accounting stays uniform.
        let mut results = Vec::with_capacity(p.ops.len());
        let mut bytes = 0usize;
        let mut capped = false;
        for op in &p.ops {
            if capped {
                results.push(serde_json::json!({"error": "skipped: batch output cap exceeded"}));
                continue;
            }
            let element =
                match run_batch_op(&proj, &op.tool, &op.params, self.import_root.as_deref()) {
                    Ok(v) => serde_json::json!({"ok": v}),
                    Err(msg) => serde_json::json!({"error": msg}),
                };
            let size = serde_json::to_string(&element).map_or(0, |s| s.len());
            if bytes + size > MAX_BATCH_BYTES {
                capped = true;
                results.push(serde_json::json!({"error": format!("limit exceeded: batch output exceeds {MAX_BATCH_BYTES} bytes; remaining ops skipped")}));
                continue;
            }
            bytes += size;
            results.push(element);
        }
        ok(serde_json::json!({ "results": results }))
    }
}

/// `binscout-mcp setup`: register this server with known MCP clients.
///
/// Own writers (no reference implementation copied): detection is the
/// presence of a client's known config directory/file under the home
/// directory, writes merge one `mcpServers.binscout` entry into JSON
/// config files, and nothing outside those detected locations is touched.
/// The entry mirrors the README example exactly — an absolute path to the
/// current executable and no arguments — because that is how users launch
/// the server. `--print` reports the would-be content and writes nothing,
/// a changed existing file is backed up first, and a differing existing
/// `binscout` entry is only replaced with `--force`.
pub mod setup {
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use anyhow::{Context, Result, bail};
    use serde_json::{Map, Value, json};

    /// Server name written under `mcpServers` (the README example name).
    pub const SERVER_NAME: &str = "binscout";

    /// Suffix appended to a config file name for the pre-write backup.
    const BACKUP_SUFFIX: &str = ".binscout-backup";
    /// Suffix appended to a config file name for the atomic-write temp.
    const TEMP_SUFFIX: &str = ".binscout-setup-tmp";

    /// Binary usage text shared by `--help` and argument errors.
    pub const USAGE: &str = "\
Usage: binscout-mcp                serve MCP over stdio (default)
       binscout-mcp setup [--print] [--force] [--client NAME]

setup registers the absolute path of this executable with detected
Claude Code, Claude Desktop, and Cursor configuration under $HOME.
--client NAME (repeatable: claude-code, claude-desktop, cursor) selects
clients explicitly and creates their config directories; without it only
detected clients are configured. --print writes nothing and shows the
would-be content. --force replaces a differing existing binscout entry;
a changed existing file is first backed up to <file>.binscout-backup.
Running setup again when already configured changes nothing.";

    /// An MCP client `setup` can configure.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum SetupClient {
        /// Claude Code: user-scope `~/.claude.json`, detected via `~/.claude`
        /// or that file.
        ClaudeCode,
        /// Claude Desktop: OS config directory + `claude_desktop_config.json`.
        ClaudeDesktop,
        /// Cursor: `~/.cursor/mcp.json`, detected via `~/.cursor`.
        Cursor,
    }

    impl SetupClient {
        /// Every supported client, in report order.
        pub const ALL: [Self; 3] = [Self::ClaudeCode, Self::ClaudeDesktop, Self::Cursor];

        /// Human-readable client name for reports.
        #[must_use]
        pub fn label(self) -> &'static str {
            match self {
                Self::ClaudeCode => "Claude Code",
                Self::ClaudeDesktop => "Claude Desktop",
                Self::Cursor => "Cursor",
            }
        }

        /// `--client` value naming this client.
        #[must_use]
        pub fn name(self) -> &'static str {
            match self {
                Self::ClaudeCode => "claude-code",
                Self::ClaudeDesktop => "claude-desktop",
                Self::Cursor => "cursor",
            }
        }

        /// Parse a `--client` value (case-insensitive).
        ///
        /// # Errors
        /// Unknown names fail naming the supported clients.
        pub fn parse(value: &str) -> Result<Self> {
            match value.to_ascii_lowercase().as_str() {
                "claude-code" => Ok(Self::ClaudeCode),
                "claude-desktop" => Ok(Self::ClaudeDesktop),
                "cursor" => Ok(Self::Cursor),
                other => bail!(
                    "unknown client {other:?} (expected one of: claude-code, claude-desktop, cursor)"
                ),
            }
        }
    }

    /// Parsed `setup` arguments.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct SetupArgs {
        /// Print the would-be content; write nothing (not even directories).
        pub print: bool,
        /// Replace a differing existing `binscout` entry.
        pub force: bool,
        /// Explicitly selected clients, deduplicated, in first-seen order.
        /// Empty means "every detected client".
        pub clients: Vec<SetupClient>,
    }

    /// Parse the arguments after `setup`.
    ///
    /// # Errors
    /// Unknown flags/clients, positional arguments, and a missing
    /// `--client` value fail with the usage text.
    pub fn parse_args(args: &[String]) -> Result<SetupArgs> {
        let mut parsed = SetupArgs::default();
        let mut positional_only = false;
        let mut index = 0;
        while index < args.len() {
            let arg = &args[index];
            if positional_only {
                bail!("unexpected argument {arg:?} for setup\n{USAGE}");
            }
            match arg.as_str() {
                "--print" => parsed.print = true,
                "--force" => parsed.force = true,
                "--client" => {
                    index += 1;
                    let Some(value) = args.get(index) else {
                        bail!("--client requires a value\n{USAGE}");
                    };
                    let client = SetupClient::parse(value)?;
                    if !parsed.clients.contains(&client) {
                        parsed.clients.push(client);
                    }
                }
                "--" => positional_only = true,
                other if other.starts_with("--client=") => {
                    let client = SetupClient::parse(&other["--client=".len()..])?;
                    if !parsed.clients.contains(&client) {
                        parsed.clients.push(client);
                    }
                }
                other => bail!("unknown argument {other:?} for setup\n{USAGE}"),
            }
            index += 1;
        }
        Ok(parsed)
    }

    /// What `setup` did (or would do) for one client.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SetupOutcome {
        /// The entry was added or replaced and the file written.
        Written,
        /// `--print`: the entry would be added or replaced; nothing written.
        WouldWrite,
        /// The desired entry already exists; the file is untouched.
        Unchanged,
        /// A differing entry exists and `--force` was not given; file untouched.
        Kept,
        /// The client could not be configured; the file is untouched.
        Failed(String),
    }

    impl SetupOutcome {
        /// Whether this outcome makes the `setup` exit status a failure.
        #[must_use]
        pub fn is_failure(&self) -> bool {
            matches!(self, Self::Failed(_))
        }
    }

    /// Resolved locations `setup` reads/writes: home, platform config
    /// roots, and the absolute executable path written as `command`.
    #[derive(Debug, Clone)]
    pub struct SetupEnvironment {
        home: PathBuf,
        appdata: Option<PathBuf>,
        xdg_config: Option<PathBuf>,
        os: &'static str,
        command: PathBuf,
    }

    impl SetupEnvironment {
        /// Environment for `home` with no platform overrides (Claude
        /// Desktop falls back to `home`-relative defaults per OS).
        #[must_use]
        pub fn new(home: PathBuf, command: PathBuf) -> Self {
            Self {
                home,
                appdata: None,
                xdg_config: None,
                os: std::env::consts::OS,
                command,
            }
        }

        /// Environment from the process: `$HOME` (or `%USERPROFILE%`),
        /// `%APPDATA%`, `$XDG_CONFIG_HOME`, and the canonicalized current
        /// executable as the command to register.
        ///
        /// # Errors
        /// Neither home variable set/empty, or the current executable
        /// cannot be located.
        pub fn from_env() -> Result<Self> {
            let home = std::env::var_os("HOME")
                .filter(|value| !value.is_empty())
                .or_else(|| std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()))
                .map(PathBuf::from);
            let Some(home) = home else {
                bail!("neither HOME nor USERPROFILE is set; cannot locate client configuration");
            };
            let exe = std::env::current_exe().context("locating the current executable")?;
            let command = std::fs::canonicalize(&exe).unwrap_or(exe);
            Ok(Self {
                home,
                appdata: non_empty_var("APPDATA"),
                xdg_config: non_empty_var("XDG_CONFIG_HOME"),
                os: std::env::consts::OS,
                command,
            })
        }

        /// Config file `setup` writes for `client`.
        #[must_use]
        pub fn config_file(&self, client: SetupClient) -> PathBuf {
            match client {
                // User scope: Claude Code keeps user MCP servers in
                // ~/.claude.json alongside its own state keys; merging
                // preserves them.
                SetupClient::ClaudeCode => self.home.join(".claude.json"),
                SetupClient::ClaudeDesktop => {
                    self.config_dir(client).join("claude_desktop_config.json")
                }
                SetupClient::Cursor => self.config_dir(client).join("mcp.json"),
            }
        }

        /// Whether the client's known config presence exists under home.
        #[must_use]
        pub fn detected(&self, client: SetupClient) -> bool {
            match client {
                SetupClient::ClaudeCode => {
                    self.home.join(".claude").is_dir() || self.home.join(".claude.json").is_file()
                }
                SetupClient::ClaudeDesktop | SetupClient::Cursor => {
                    self.config_dir(client).is_dir()
                }
            }
        }

        fn config_dir(&self, client: SetupClient) -> PathBuf {
            match client {
                SetupClient::ClaudeCode => self.home.join(".claude"),
                SetupClient::ClaudeDesktop => match self.os {
                    "windows" => self
                        .appdata
                        .clone()
                        .unwrap_or_else(|| self.home.join("AppData").join("Roaming"))
                        .join("Claude"),
                    "macos" => self
                        .home
                        .join("Library")
                        .join("Application Support")
                        .join("Claude"),
                    _ => self
                        .xdg_config
                        .clone()
                        .unwrap_or_else(|| self.home.join(".config"))
                        .join("Claude"),
                },
                SetupClient::Cursor => self.home.join(".cursor"),
            }
        }

        /// The exact README entry shape: only `command`, absolute.
        fn desired_entry(&self) -> Result<Value> {
            let command = self.command.to_str().with_context(|| {
                format!(
                    "executable path {} is not valid UTF-8",
                    self.command.display()
                )
            })?;
            Ok(json!({ "command": command }))
        }
    }

    fn non_empty_var(name: &str) -> Option<PathBuf> {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }

    /// Run `setup`, writing the per-client report to `out`.
    ///
    /// Explicitly selected clients have their config directories created;
    /// with no `--client`, only detected clients are configured and, when
    /// none is detected, nothing is written and the manual entry is
    /// printed. Per-client failures (invalid JSON, a non-object document
    /// or `mcpServers`, I/O) are reported as [`SetupOutcome::Failed`]
    /// without touching other clients' files.
    ///
    /// # Errors
    /// Empty home, a non-absolute/non-UTF-8 executable path, or a report
    /// write failure. These abort before any client file is changed;
    /// per-client failures do not.
    pub fn run(
        args: &SetupArgs,
        env: &SetupEnvironment,
        out: &mut dyn Write,
    ) -> Result<Vec<(SetupClient, SetupOutcome)>> {
        if env.home.as_os_str().is_empty() {
            bail!("home directory is empty; cannot locate client configuration");
        }
        if !env.command.is_absolute() {
            bail!(
                "executable path {} is not absolute; refusing to register a relative command",
                env.command.display()
            );
        }
        let entry = env.desired_entry()?;
        let clients: Vec<SetupClient> = if args.clients.is_empty() {
            SetupClient::ALL
                .into_iter()
                .filter(|client| env.detected(*client))
                .collect()
        } else {
            args.clients.clone()
        };
        if clients.is_empty() {
            writeln!(
                out,
                "No supported MCP client configuration was found under {}; no file was changed. \\
                 Looked for Claude Code, Claude Desktop, and Cursor.",
                env.home.display()
            )?;
            writeln!(
                out,
                "Add this entry under \"mcpServers\" in your client's MCP configuration:"
            )?;
            let document = json!({ "mcpServers": { SERVER_NAME: entry } });
            writeln!(out, "{}", serde_json::to_string_pretty(&document)?)?;
            return Ok(Vec::new());
        }
        let mut outcomes = Vec::new();
        for client in clients {
            let (outcome, message) = configure(args, env, client, &entry);
            writeln!(out, "{}: {message}", client.label())?;
            outcomes.push((client, outcome));
        }
        Ok(outcomes)
    }

    fn configure(
        args: &SetupArgs,
        env: &SetupEnvironment,
        client: SetupClient,
        entry: &Value,
    ) -> (SetupOutcome, String) {
        let file = env.config_file(client);
        let (mut document, existed) = match read_document(&file) {
            Ok(pair) => pair,
            Err(reason) => {
                return (SetupOutcome::Failed(reason.clone()), reason);
            }
        };
        let Some(root) = document.as_object_mut() else {
            let reason = format!(
                "{} does not hold a JSON object; it was not changed",
                file.display()
            );
            return (SetupOutcome::Failed(reason.clone()), reason);
        };
        let servers = root
            .entry("mcpServers")
            .or_insert_with(|| Value::Object(Map::new()));
        let Value::Object(servers) = servers else {
            let reason = format!(
                "mcpServers in {} is not a JSON object; it was not changed",
                file.display()
            );
            return (SetupOutcome::Failed(reason.clone()), reason);
        };
        match servers.get(SERVER_NAME) {
            Some(existing) if existing == entry => {
                return (
                    SetupOutcome::Unchanged,
                    format!(
                        "{}: entry {SERVER_NAME} is already configured",
                        file.display()
                    ),
                );
            }
            Some(existing) if !args.force => {
                return (
                    SetupOutcome::Kept,
                    format!(
                        "{}: entry {SERVER_NAME} exists and differs, so it was kept \
                         (pass --force to replace it): {existing}",
                        file.display()
                    ),
                );
            }
            _ => {}
        }
        let replaced = servers
            .insert(SERVER_NAME.to_owned(), entry.clone())
            .is_some();
        let verb = if replaced { "replace" } else { "add" };
        let mut text = match serde_json::to_string_pretty(&document) {
            Ok(text) => text,
            Err(error) => {
                let reason = format!(
                    "serializing {} failed ({error}); it was not changed",
                    file.display()
                );
                return (SetupOutcome::Failed(reason.clone()), reason);
            }
        };
        text.push('\n');
        if args.print {
            return (
                SetupOutcome::WouldWrite,
                format!(
                    "{}: would {verb} entry {SERVER_NAME}\n--- would-be content ---\n{text}",
                    file.display()
                ),
            );
        }
        match write_document(env, &file, &text, existed) {
            Ok(note) => (
                SetupOutcome::Written,
                format!(
                    "{}: {}ed entry {SERVER_NAME}{note}",
                    file.display(),
                    verb.trim_end_matches('e')
                ),
            ),
            Err(reason) => (SetupOutcome::Failed(reason.clone()), reason),
        }
    }

    /// Read the existing config document. `Ok((document, existed))`:
    /// whitespace-only and missing files read as an empty object.
    fn read_document(file: &Path) -> std::result::Result<(Value, bool), String> {
        match std::fs::read(file) {
            Ok(bytes) if bytes.iter().all(u8::is_ascii_whitespace) => {
                Ok((Value::Object(Map::new()), true))
            }
            Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                Ok(document @ Value::Object(_)) => Ok((document, true)),
                Ok(_) => Err(format!(
                    "{} does not hold a JSON object; it was not changed",
                    file.display()
                )),
                Err(error) => Err(format!(
                    "{} is not valid JSON ({error}); it was not changed",
                    file.display()
                )),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok((Value::Object(Map::new()), false))
            }
            Err(error) => Err(format!(
                "{} could not be read ({error}); it was not changed",
                file.display()
            )),
        }
    }

    /// Create the config directory (confined to home, symlinks resolved)
    /// and write `text`, backing up an existing file first and replacing
    /// it via a same-directory temp so a failure cannot truncate it.
    fn write_document(
        env: &SetupEnvironment,
        file: &Path,
        text: &str,
        existed: bool,
    ) -> std::result::Result<String, String> {
        let parent = file.parent().unwrap_or_else(|| Path::new("."));
        prepare_parent(&env.home, parent, file)?;
        let mut note = String::new();
        if existed {
            let backup = sibling(file, BACKUP_SUFFIX);
            std::fs::copy(file, &backup).map_err(|error| {
                format!(
                    "backing up {} failed ({error}); it was not changed",
                    file.display()
                )
            })?;
            note = format!("; previous file backed up to {}", backup.display());
        }
        let temporary = sibling(file, TEMP_SUFFIX);
        let temp_named = temporary
            .file_name()
            .map(|name| format!(".{}", name.to_string_lossy()))
            .unwrap_or_else(|| ".binscout-setup-tmp".to_owned());
        let temporary = temporary.with_file_name(temp_named);
        let write_result =
            std::fs::write(&temporary, text).and_then(|()| std::fs::rename(&temporary, file));
        if write_result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        write_result.map_err(|error| {
            format!(
                "writing {} failed ({error}); it was left unchanged if possible",
                file.display()
            )
        })?;
        Ok(note)
    }

    fn sibling(file: &Path, suffix: &str) -> PathBuf {
        let name = file
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        file.with_file_name(format!("{name}{suffix}"))
    }

    /// Confine `parent` to `home`: lexical check on absolutized paths,
    /// then canonical checks on the longest existing ancestor (before
    /// creating anything through a symlink) and on the created directory.
    fn prepare_parent(home: &Path, parent: &Path, file: &Path) -> std::result::Result<(), String> {
        let absolute =
            |path: &Path| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        if !absolute(file).starts_with(absolute(home)) {
            return Err(format!(
                "{} is outside {}; refusing to write there",
                file.display(),
                home.display()
            ));
        }
        std::fs::create_dir_all(home)
            .map_err(|error| format!("creating {} failed ({error})", home.display()))?;
        let canonical_home = std::fs::canonicalize(home)
            .map_err(|error| format!("resolving {} failed ({error})", home.display()))?;
        let mut ancestor = parent;
        while !ancestor.exists() {
            let Some(next) = ancestor.parent() else {
                break;
            };
            ancestor = next;
        }
        if ancestor.exists() {
            let canonical_ancestor = std::fs::canonicalize(ancestor)
                .map_err(|error| format!("resolving {} failed ({error})", ancestor.display()))?;
            if !canonical_ancestor.starts_with(&canonical_home) {
                return Err(format!(
                    "{} resolves outside {}; refusing to write there",
                    ancestor.display(),
                    home.display()
                ));
            }
        }
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("creating {} failed ({error})", parent.display()))?;
        let canonical_parent = std::fs::canonicalize(parent)
            .map_err(|error| format!("resolving {} failed ({error})", parent.display()))?;
        if !canonical_parent.starts_with(&canonical_home) {
            return Err(format!(
                "{} resolves outside {}; refusing to write there",
                parent.display(),
                home.display()
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn scratch(tag: &str) -> PathBuf {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "binscout-setup-{tag}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&dir).expect("scratch dir");
            dir
        }

        fn env_for(home: &Path) -> SetupEnvironment {
            SetupEnvironment {
                home: home.to_path_buf(),
                appdata: None,
                xdg_config: None,
                os: "macos",
                command: PathBuf::from("/opt/binscout-mcp"),
            }
        }

        fn run_setup(
            home: &Path,
            print: bool,
            force: bool,
            clients: &[SetupClient],
        ) -> (Vec<(SetupClient, SetupOutcome)>, String) {
            let args = SetupArgs {
                print,
                force,
                clients: clients.to_vec(),
            };
            let mut report = Vec::new();
            let outcomes = run(&args, &env_for(home), &mut report).expect("setup runs");
            (outcomes, String::from_utf8(report).expect("report utf-8"))
        }

        fn read_json(path: &Path) -> Value {
            let bytes = std::fs::read(path).expect("config readable");
            serde_json::from_slice(&bytes).expect("config is valid JSON")
        }

        #[test]
        fn resolver_paths_per_os() {
            let home = PathBuf::from("/home/tester");
            let mut env = SetupEnvironment {
                home: home.clone(),
                appdata: Some(PathBuf::from("/home/tester/AppData/Roaming")),
                xdg_config: Some(PathBuf::from("/home/tester/.config")),
                os: "windows",
                command: PathBuf::from("/opt/binscout-mcp"),
            };
            assert_eq!(
                env.config_file(SetupClient::ClaudeDesktop),
                PathBuf::from("/home/tester/AppData/Roaming/Claude/claude_desktop_config.json")
            );
            env.os = "macos";
            assert_eq!(
                env.config_file(SetupClient::ClaudeDesktop),
                home.join("Library/Application Support/Claude/claude_desktop_config.json")
            );
            env.os = "linux";
            assert_eq!(
                env.config_file(SetupClient::ClaudeDesktop),
                home.join(".config/Claude/claude_desktop_config.json")
            );
            assert_eq!(
                env.config_file(SetupClient::ClaudeCode),
                home.join(".claude.json")
            );
            assert_eq!(
                env.config_file(SetupClient::Cursor),
                home.join(".cursor/mcp.json")
            );
        }

        #[test]
        fn parse_args_forms() {
            let parsed = parse_args(&[
                "--print".to_owned(),
                "--client=cursor".to_owned(),
                "--client".to_owned(),
                "Cursor".to_owned(),
                "--client".to_owned(),
                "cursor".to_owned(),
            ])
            .expect("args parse");
            assert!(parsed.print);
            assert_eq!(parsed.clients, vec![SetupClient::Cursor]);
            assert!(parse_args(&["--nope".to_owned()]).is_err());
            assert!(parse_args(&["--client".to_owned()]).is_err());
            assert!(parse_args(&["--client".to_owned(), "nope".to_owned()]).is_err());
            assert!(parse_args(&["extra".to_owned()]).is_err());
        }

        #[test]
        fn fresh_write_merges_and_is_idempotent() {
            let home = scratch("fresh");
            let file = home.join(".cursor/mcp.json");
            std::fs::create_dir_all(file.parent().expect("parent")).expect("cursor dir");
            let original = br#"{"other": {"command": "/bin/other"}, "top": true}"#;
            std::fs::write(&file, original).expect("seed");

            let (outcomes, report) = run_setup(&home, false, false, &[SetupClient::Cursor]);
            assert_eq!(
                outcomes,
                vec![(SetupClient::Cursor, SetupOutcome::Written)],
                "{report}"
            );
            let written = read_json(&file);
            assert_eq!(written["other"]["command"], "/bin/other");
            assert_eq!(written["top"], true);
            assert_eq!(
                written["mcpServers"]["binscout"],
                json!({"command": "/opt/binscout-mcp"})
            );
            assert_eq!(
                std::fs::read(home.join(".cursor/mcp.json.binscout-backup")).expect("backup"),
                original
            );

            let after_first = std::fs::read(&file).expect("config");
            let (outcomes, report) = run_setup(&home, false, false, &[SetupClient::Cursor]);
            assert_eq!(
                outcomes,
                vec![(SetupClient::Cursor, SetupOutcome::Unchanged)],
                "{report}"
            );
            assert_eq!(std::fs::read(&file).expect("config"), after_first);
            std::fs::remove_dir_all(&home).ok();
        }

        #[test]
        fn print_writes_nothing_and_force_gates_replace() {
            let home = scratch("print");
            let file = home.join(".cursor/mcp.json");
            std::fs::create_dir_all(file.parent().expect("parent")).expect("cursor dir");
            let original = br#"{"mcpServers": {"binscout": {"command": "/old/binscout-mcp"}, "other": {"command": "/bin/other"}}}"#;
            std::fs::write(&file, original).expect("seed");

            let (outcomes, report) = run_setup(&home, true, true, &[SetupClient::Cursor]);
            assert_eq!(outcomes[0].1, SetupOutcome::WouldWrite, "{report}");
            assert!(
                report.contains("\"command\": \"/opt/binscout-mcp\""),
                "{report}"
            );
            assert_eq!(std::fs::read(&file).expect("config"), original);
            assert!(!home.join(".cursor/mcp.json.binscout-backup").exists());

            let (outcomes, report) = run_setup(&home, false, false, &[SetupClient::Cursor]);
            assert_eq!(outcomes[0].1, SetupOutcome::Kept, "{report}");
            assert_eq!(std::fs::read(&file).expect("config"), original);

            let (outcomes, report) = run_setup(&home, false, true, &[SetupClient::Cursor]);
            assert_eq!(outcomes[0].1, SetupOutcome::Written, "{report}");
            let forced = read_json(&file);
            assert_eq!(
                forced["mcpServers"]["binscout"]["command"],
                "/opt/binscout-mcp"
            );
            assert_eq!(forced["mcpServers"]["other"]["command"], "/bin/other");
            assert_eq!(
                std::fs::read(home.join(".cursor/mcp.json.binscout-backup")).expect("backup"),
                original
            );
            std::fs::remove_dir_all(&home).ok();
        }

        #[test]
        fn no_detected_clients_reports_and_writes_nothing() {
            let home = scratch("none");
            let (outcomes, report) = run_setup(&home, false, false, &[]);
            assert!(outcomes.is_empty(), "{report}");
            assert!(
                report.contains("No supported MCP client configuration"),
                "{report}"
            );
            assert!(report.contains("\"binscout\""), "{report}");
            assert_eq!(std::fs::read_dir(&home).expect("home").count(), 0);
            std::fs::remove_dir_all(&home).ok();
        }

        #[test]
        fn invalid_json_is_left_untouched() {
            let home = scratch("invalid");
            let file = home.join(".cursor/mcp.json");
            std::fs::create_dir_all(file.parent().expect("parent")).expect("cursor dir");
            std::fs::write(&file, b"{ not json").expect("seed");
            let (outcomes, report) = run_setup(&home, false, true, &[SetupClient::Cursor]);
            assert!(outcomes[0].1.is_failure(), "{report}");
            assert_eq!(std::fs::read(&file).expect("config"), b"{ not json");
            assert!(!home.join(".cursor/mcp.json.binscout-backup").exists());
            std::fs::remove_dir_all(&home).ok();
        }

        #[cfg(unix)]
        #[test]
        fn symlinked_config_dir_escaping_home_is_refused() {
            let home = scratch("link-home");
            let outside = scratch("link-outside");
            std::fs::create_dir_all(outside.join(".cursor")).expect("outside cursor");
            std::os::unix::fs::symlink(outside.join(".cursor"), home.join(".cursor"))
                .expect("symlink");
            let (outcomes, report) = run_setup(&home, false, false, &[SetupClient::Cursor]);
            assert!(outcomes[0].1.is_failure(), "{report}");
            assert!(!outside.join(".cursor/mcp.json").exists(), "{report}");
            std::fs::remove_dir_all(&home).ok();
            std::fs::remove_dir_all(&outside).ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// Unique scratch dir for one test; removed afterwards.
    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "binscout-mcp-cache-{}-{}-{}",
            tag,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// Raw x86-64 blob (`nop; nop; ret`) at its own path: unrecognized
    /// bytes open through the raw fallback at base 0.
    fn write_blob(dir: &std::path::Path, name: &str, byte: u8) -> std::path::PathBuf {
        let mut bytes = vec![0x90, 0x90, 0xC3];
        bytes.push(byte);
        let path = dir.join(name);
        std::fs::write(&path, &bytes).expect("write blob");
        path
    }

    fn open_params(bin: &std::path::Path, db: &std::path::Path) -> (String, Option<String>) {
        (bin.display().to_string(), Some(db.display().to_string()))
    }

    #[test]
    fn repeat_open_returns_same_entry() {
        let dir = scratch("hit");
        let bin = write_blob(&dir, "a.bin", 0x90);
        let db = dir.join("a.redb");
        let (binary, db_s) = open_params(&bin, &db);
        let mcp = BinscoutMcp::new();
        let first = mcp
            .cached_entry(
                &binary,
                db_s.as_deref(),
                None,
                None,
                &crate::DebugOptions::default(),
            )
            .expect("first open");
        let second = mcp
            .cached_entry(
                &binary,
                db_s.as_deref(),
                None,
                None,
                &crate::DebugOptions::default(),
            )
            .expect("second open");
        assert!(Arc::ptr_eq(&first, &second), "hit must reuse the entry");
        assert!(!db.exists(), "reads never create the sidecar");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn edited_binary_reopens() {
        let dir = scratch("stale");
        let bin = write_blob(&dir, "a.bin", 0x90);
        let db = dir.join("a.redb");
        let (binary, db_s) = open_params(&bin, &db);
        let mcp = BinscoutMcp::new();
        let first = mcp
            .cached_entry(
                &binary,
                db_s.as_deref(),
                None,
                None,
                &crate::DebugOptions::default(),
            )
            .expect("first open");
        assert_eq!(
            first.lock_project().snapshot().analysis().summary().insns,
            3
        );
        // Same path, different length: the entry must revalidate.
        std::fs::write(&bin, [0x90, 0xC3]).expect("rewrite blob");
        let second = mcp
            .cached_entry(
                &binary,
                db_s.as_deref(),
                None,
                None,
                &crate::DebugOptions::default(),
            )
            .expect("second open");
        assert!(!Arc::ptr_eq(&first, &second), "edit must replace the entry");
        assert_eq!(
            second.lock_project().snapshot().analysis().summary().insns,
            2
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn mapping_and_db_split_entries() {
        let dir = scratch("keys");
        let bin = write_blob(&dir, "a.bin", 0x90);
        let db_a = dir.join("a.redb");
        let db_b = dir.join("b.redb");
        let mcp = BinscoutMcp::new();
        let raw = |base: &str| RawParams {
            arch: Some("x86_64".to_string()),
            base: Some(base.to_string()),
            entry: None,
        };
        let auto = mcp
            .cached_entry(
                &bin.display().to_string(),
                Some(&db_a.display().to_string()),
                None,
                None,
                &crate::DebugOptions::default(),
            )
            .expect("auto open");
        let raw_open = mcp
            .cached_entry(
                &bin.display().to_string(),
                Some(&db_a.display().to_string()),
                Some(&raw("0x1000")),
                None,
                &crate::DebugOptions::default(),
            )
            .expect("raw open");
        let other_db = mcp
            .cached_entry(
                &bin.display().to_string(),
                Some(&db_b.display().to_string()),
                None,
                None,
                &crate::DebugOptions::default(),
            )
            .expect("other db open");
        assert!(!Arc::ptr_eq(&auto, &raw_open), "mapping splits entries");
        assert!(!Arc::ptr_eq(&auto, &other_db), "db path splits entries");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn lru_evicts_past_capacity() {
        let dir = scratch("lru");
        let mcp = BinscoutMcp::new();
        let mut first_key = String::new();
        for i in 0..CACHE_CAPACITY + 1 {
            let bin = write_blob(&dir, &format!("f{i}.bin"), i as u8);
            let db = dir.join(format!("f{i}.redb"));
            let (binary, db_s) = open_params(&bin, &db);
            if i == 0 {
                first_key = binary.clone();
            }
            mcp.cached_entry(
                &binary,
                db_s.as_deref(),
                None,
                None,
                &crate::DebugOptions::default(),
            )
            .expect("open");
        }
        let state = mcp.cache.state.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(state.entries.len(), CACHE_CAPACITY);
        assert!(
            state.entries.keys().all(|k| k.binary != first_key),
            "least-recently-used entry must evict"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn batch_dispatch_ok_and_rejections() {
        let dir = scratch("batch");
        let bin = write_blob(&dir, "a.bin", 0x90);
        let db = dir.join("a.redb");
        let (binary, db_s) = open_params(&bin, &db);
        let mcp = BinscoutMcp::new();
        let entry = mcp
            .cached_entry(
                &binary,
                db_s.as_deref(),
                None,
                None,
                &crate::DebugOptions::default(),
            )
            .expect("open");
        let proj = entry.lock_project();
        let run = |tool: &str, params: serde_json::Value| {
            run_batch_op(&proj, tool, &params, mcp.import_root.as_deref())
        };

        let v = run("func", serde_json::json!({"addr": "0x0"})).expect("func op");
        assert_eq!(v["entry"], 0);
        let v = run("project_info", serde_json::json!({})).expect("project_info op");
        assert_eq!(v["format"], "raw");

        let e = run("nope", serde_json::json!({})).expect_err("unknown op");
        assert!(e.contains("unknown batch op"), "{e}");
        for w in [
            "load",
            "rename",
            "comment",
            "set_type_hint",
            "define_func",
            "undefine_func",
            "patch",
            "annotations_import",
        ] {
            let e = run(w, serde_json::json!({"addr": "0x0"})).expect_err("write rejected");
            assert!(e.contains("explicit"), "{w}: {e}");
        }
        let e = run("diff", serde_json::json!({})).expect_err("diff rejected");
        assert!(e.contains("two binaries"), "{e}");
        let e = run("batch", serde_json::json!({})).expect_err("nesting rejected");
        assert!(e.contains("cannot nest"), "{e}");
        let e = run(
            "func",
            serde_json::json!({"addr": "0x0", "binary": "other"}),
        )
        .expect_err("identity smuggling");
        assert!(e.contains("envelope"), "{e}");
        let e = run("func", serde_json::Value::Null).expect_err("non-object params");
        assert!(e.contains("must be an object"), "{e}");
        let e = run("func", serde_json::json!({"addr": "0xdead"})).expect_err("unknown func");
        assert!(e.contains("not found"), "{e}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
