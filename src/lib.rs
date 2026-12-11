#![warn(missing_docs)]
//! binscout core: headless agent-first binary analysis.

pub mod analysis;
pub mod annotate;
pub mod annotations;
pub mod crypto;
pub mod db;
pub mod demangle_swift;
pub mod diff;
pub mod disasm;
pub mod error;
pub mod flirt;
pub mod gopclntab;
pub mod headers;
pub mod ident;
pub mod ir;
pub mod loader;
pub mod mcp;
pub mod patch;
pub mod protocol;
pub mod pseudo;
pub mod query;
pub mod search;
pub mod snapshot;
pub mod stackstrings;
pub mod yara;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::analysis::{AnalysisSummary, DiagnosticKind, SeedMode, Xref, XrefKind};
use crate::annotate::Annotate;
use crate::error::{Error, Result};
use crate::loader::strings::StringHit;
use crate::loader::{LoadedBinary, RawOptions, load_raw, load_raw_vec, load_with_debug};
use crate::query::{BytesAs, BytesEndian, Query};
use crate::snapshot::{LoaderSnapshot, Snapshot, Source};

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

/// Canonicalize an import root once at startup.
///
/// The root must exist and be a directory; symlinks in the root path itself
/// resolve here, so later prefix checks compare canonical-to-canonical
/// (on macOS this also settles `/tmp` versus `/private/tmp` and APFS
/// case-insensitive spellings of the existing components).
///
/// # Errors
/// [`Error::Invalid`] when the root cannot be canonicalized or is not a
/// directory.
pub fn canonical_import_root(root: &Path) -> Result<PathBuf> {
    let canonical = std::fs::canonicalize(root)
        .map_err(|e| Error::Invalid(format!("import root {}: {e}", root.display())))?;
    if !canonical.is_dir() {
        return Err(Error::Invalid(format!(
            "import root {} is not a directory",
            root.display()
        )));
    }
    Ok(canonical)
}

/// Confine `candidate` to a canonical import `root`, returning the
/// canonical path for downstream use.
///
/// `root` must already be canonical (see [`canonical_import_root`]).
/// Resolution: a relative candidate joins the current directory; a
/// final-component symlink resolves through its target (including a
/// dangling target, which `canonicalize` alone rejects); then the longest
/// existing ancestor canonicalizes (resolving symlink ancestors and any
/// `..` the kernel can settle) and the nonexistent tail applies lexically
/// (`.` drops, `..` pops). The result must start with `root`
/// (component-wise), or the escape is [`Error::Invalid`] naming the root.
/// Nonexistent outputs (patch `--out`, explicit `--db`) confine the same
/// way; directories are never created, so a missing tail keeps the
/// downstream open/write error it would have without confinement.
///
/// The check runs just before use, so swapping a path component after it
/// (TOCTOU) can still redirect access; confinement is defense in depth for
/// a local-trust process, not isolation. Hard links carry no path to
/// check and are likewise out of scope.
///
/// # Errors
/// [`Error::Invalid`] naming `root` when the resolved candidate escapes
/// it, is empty or NUL-bearing, or loops through symlinks.
pub fn confine_to_import_root(root: &Path, candidate: &Path, purpose: &str) -> Result<PathBuf> {
    let escape = || {
        Error::Invalid(format!(
            "{purpose} path {} escapes import root {}",
            candidate.display(),
            root.display()
        ))
    };
    if candidate.as_os_str().is_empty() || candidate.to_string_lossy().contains('\0') {
        return Err(escape());
    }
    let mut current = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|_| escape())?;
        cwd.join(candidate)
    };
    for _ in 0..40 {
        if let Ok(meta) = std::fs::symlink_metadata(&current)
            && meta.file_type().is_symlink()
            && let Ok(target) = std::fs::read_link(&current)
        {
            current = if target.is_absolute() {
                target
            } else {
                match current.parent() {
                    Some(parent) => parent.join(target),
                    None => target,
                }
            };
            continue;
        }
        let resolved = resolve_existing_prefix(&current).ok_or_else(escape)?;
        return if resolved.starts_with(root) {
            Ok(resolved)
        } else {
            Err(escape())
        };
    }
    Err(escape())
}

/// Resolve `path`: canonicalize its longest existing ancestor and apply
/// the remaining tail lexically. Tail components do not exist, so they
/// hold no symlinks at check time. `None` only when no ancestor resolves.
fn resolve_existing_prefix(path: &Path) -> Option<PathBuf> {
    let mut prefix = path;
    loop {
        if let Ok(mut resolved) = std::fs::canonicalize(prefix) {
            let tail = path.strip_prefix(prefix).ok()?;
            for component in tail.components() {
                match component {
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        resolved.pop();
                    }
                    std::path::Component::Normal(name) => resolved.push(name),
                    std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                        return None;
                    }
                }
            }
            return Some(resolved);
        }
        prefix = prefix.parent()?;
    }
}

/// Open inputs after optional import-root confinement: the owned binary,
/// explicit DB, and debug paths the existing open logic consumes.
struct ConfinedOpenInputs {
    binary: PathBuf,
    db: Option<PathBuf>,
    debug: DebugOptions,
}

/// Apply import-root confinement to one open's binary, explicit DB, and
/// debug inputs. `None` (default local trust) copies inputs unchanged; the
/// default sidecar derives later from the confined binary, so it lands
/// beside an in-root binary without special casing.
fn confine_open_inputs(
    binary: &Path,
    db: Option<&Path>,
    debug: &DebugOptions,
    import_root: Option<&Path>,
) -> Result<ConfinedOpenInputs> {
    let Some(root) = import_root else {
        return Ok(ConfinedOpenInputs {
            binary: binary.to_path_buf(),
            db: db.map(Path::to_path_buf),
            debug: debug.clone(),
        });
    };
    let root = canonical_import_root(root)?;
    Ok(ConfinedOpenInputs {
        binary: confine_to_import_root(&root, binary, "binary")?,
        db: db
            .map(|p| confine_to_import_root(&root, p, "--db"))
            .transpose()?,
        debug: DebugOptions {
            pdb: debug
                .pdb
                .as_deref()
                .map(|p| confine_to_import_root(&root, p, "--pdb"))
                .transpose()?,
            debug_file: debug
                .debug_file
                .as_deref()
                .map(|p| confine_to_import_root(&root, p, "--debug-file"))
                .transpose()?,
        },
    })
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
    open_mapped_with_import_root(binary, db, raw, fat_arch, debug, None)
}

/// [`open_mapped`] with optional import-root confinement: when
/// `import_root` is set, the binary, an explicit `db`, and both debug
/// inputs must resolve (see [`confine_to_import_root`]) inside the
/// canonicalized root, and the open uses the canonical paths. `None`
/// preserves today's local-trust behavior byte-identically.
///
/// # Errors
/// Same as [`open_mapped`], plus [`Error::Invalid`] naming the root when
/// any confined path escapes it or the root itself is unusable.
pub fn open_mapped_with_import_root(
    binary: &Path,
    db: Option<&Path>,
    raw: Option<RawOptions>,
    fat_arch: Option<&str>,
    debug: &DebugOptions,
    import_root: Option<&Path>,
) -> Result<Project> {
    let confined = confine_open_inputs(binary, db, debug, import_root)?;
    let db_path = confined
        .db
        .unwrap_or_else(|| db::default_db_path(&confined.binary));
    match (raw, fat_arch) {
        (Some(_), Some(_)) => Err(Error::Invalid(
            "--raw and --fat-arch are exclusive (or MCP raw with fat_arch)".to_string(),
        )),
        // Raw plus `--pdb` is rejected: RVAs need an image base the
        // explicit mapping does not name. Raw plus `--debug-file` flows
        // through the debug-aware open below.
        (Some(opts), None) => {
            if confined.debug.pdb.is_some() {
                return Err(Error::Invalid(
                    "--pdb needs a container binary, not explicit --raw (no image base)"
                        .to_string(),
                ));
            }
            Snapshot::open_inner(
                &confined.binary,
                &db_path,
                Some(opts),
                None,
                &confined.debug,
            )
            .map(|snapshot| Project { snapshot })
        }
        (None, Some(arch)) => Snapshot::open_inner(
            &confined.binary,
            &db_path,
            None,
            Some(arch),
            &confined.debug,
        )
        .map(|snapshot| Project { snapshot }),
        (None, None) => {
            Snapshot::open_inner(&confined.binary, &db_path, None, None, &confined.debug)
                .map(|snapshot| Project { snapshot })
        }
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
    open_mapped_loader_only_with_import_root(binary, db, raw, fat_arch, debug, None)
}

/// [`open_mapped_loader_only`] with optional import-root confinement (see
/// [`open_mapped_with_import_root`]).
///
/// # Errors
/// Same as [`open_mapped_loader_only`], plus [`Error::Invalid`] naming the
/// root when any confined path escapes it or the root itself is unusable.
pub fn open_mapped_loader_only_with_import_root(
    binary: &Path,
    db: Option<&Path>,
    raw: Option<RawOptions>,
    fat_arch: Option<&str>,
    debug: &DebugOptions,
    import_root: Option<&Path>,
) -> Result<LoaderOpened> {
    let confined = confine_open_inputs(binary, db, debug, import_root)?;
    let db_path = confined
        .db
        .unwrap_or_else(|| db::default_db_path(&confined.binary));
    match (raw, fat_arch) {
        (Some(_), Some(_)) => Err(Error::Invalid(
            "--raw and --fat-arch are exclusive (or MCP raw with fat_arch)".to_string(),
        )),
        _ => Project::open_loader_only(&confined.binary, &db_path, raw, fat_arch, &confined.debug),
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

/// Filters for [`Query::functions_filtered`]: every present field must match.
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

/// Wire protocol revision served in every [`crate::protocol::Page`] envelope.
///
/// Frozen by `docs/book/src/json-protocol.md`: additive fields do not bump
/// it, any shape change or removal does. It is distinct from the crate
/// version and the sidecar schema version.
pub const WIRE_PROTOCOL: u32 = 1;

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
    /// Cache hit: serving needs no instruction decode (see [`LoaderSnapshot`]).
    Cached(Box<LoaderSnapshot>),
    /// Stale or missing snapshot: fully analyzed, same as [`Project::open`].
    Fresh(Box<Project>),
}

impl LoaderOpened {
    /// Borrow the read-only query view over either variant.
    ///
    /// Cache hits and fresh opens serve byte-identical JSON through the
    /// shared [`Source`] implementation.
    #[must_use]
    pub fn query(&self) -> Query<'_, dyn Source> {
        match self {
            LoaderOpened::Cached(p) => Query::new(p.as_ref()),
            LoaderOpened::Fresh(p) => Query::new(&p.snapshot),
        }
    }
}

/// Opened analysis project: binary plus its cached analysis and annotations.
///
/// Thin wrapper over one [`Snapshot`]: the open constructors live here;
/// reads go through [`Project::query`], writes through
/// [`Project::annotate`], and identity/persistence stays on the snapshot.
/// The binary file is only ever read; all persistence (analysis snapshot,
/// renames, comments, function seeds) goes to the `redb` sidecar at
/// [`Snapshot::db_path`], written solely by [`Snapshot::save`] and the
/// annotation/seed setters.
///
/// Former `Project` methods moved, mostly unchanged, to one view each.
/// `p.`-prefixed call sites become `p.query().`, `p.annotate().`, or
/// `p.snapshot().`:
///
/// | Old | New |
/// |---|---|
/// | `p.project_info()`, `p.stats_json()`, `p.headers_json()`, … (all reads) | `p.query().…` |
/// | `p.query_strings*()` | `p.query().strings*()` |
/// | `p.query_xrefs*()` | `p.query().xrefs*()` |
/// | `p.query_diagnostics()` | `p.query().diagnostics()` |
/// | `p.query_flirt_hints*()` | `p.query().flirt_hints*()` |
/// | `p.rename_function()`, `p.set_comment()`, `p.define_func()`, … (all writers) | `p.annotate().…` |
/// | `p.annotate(addr, rename, comment)` | `p.annotate().set(addr, rename, comment)` |
/// | `p.save()`, `p.path()`, `p.binary()`, … (identity/persistence) | `p.snapshot().…` |
/// | `p.snapshot_fresh()` | `p.snapshot().is_fresh()` |
/// | `binscout::Page`, `binscout::StringsFilter`, row types, `MAX_*` caps | `binscout::protocol::Page`, `binscout::protocol::StringsRequest`, `binscout::query::…` |
#[derive(Debug)]
pub struct Project {
    snapshot: Snapshot,
}

impl Project {
    /// Borrow the underlying snapshot: every read and write lives there.
    #[must_use]
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Borrow the read-only query view over this project's snapshot.
    #[must_use]
    pub fn query(&self) -> Query<'_, Snapshot> {
        self.snapshot.query()
    }

    /// Borrow the write view over this project's snapshot: renames,
    /// comments, seeds, and imports.
    #[must_use]
    pub fn annotate(&mut self) -> Annotate<'_> {
        Annotate::new(&mut self.snapshot)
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
                Ok(LoaderOpened::Cached(Box::new(LoaderSnapshot {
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

/// Machine-readable lift coverage for `arch`, without opening a binary.
///
/// Families publish the same mnemonic slices the [`crate::ir`] dispatch
/// predicates consult, with explicit implemented/partial/unmapped status
/// plus the engine-wide limitations; unknown mnemonics stay fallback NOP
/// with a warning. With a range, use [`Query::ir_coverage_at`], which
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
/// unchanged. Archive containers (ZIP/gzip/DMG/IMG4) are sniffed in the
/// loader and never fall back. LE images that parse flow to analysis as
/// x86_32.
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
    use super::{
        canonical_import_root, confine_to_import_root, open_mapped_with_import_root, parse_addr,
        parse_diagnostic_kind, parse_xref_kind, read_stream_capped,
    };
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

    /// Unique scratch dir for confinement tests (parallel-safe).
    fn confinement_scratch(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "binscout-confine-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn confine_in_root_ok_and_escapes_invalid() {
        let base = confinement_scratch("tree");
        let root = base.join("root");
        std::fs::create_dir_all(&root).expect("root dir");
        let inside = root.join("a.bin");
        std::fs::write(&inside, b"\x90\x90\xc3").expect("inside file");
        let outside = base.join("outside.bin");
        std::fs::write(&outside, b"\x90\x90\xc3").expect("outside file");
        let canon_root = canonical_import_root(&root).expect("canonical root");

        // Existing in-root file: canonical path returned.
        let got = confine_to_import_root(&canon_root, &inside, "binary").expect("in-root file");
        assert_eq!(
            got,
            std::fs::canonicalize(&inside).expect("canonical inside")
        );
        // Nonexistent output with an existing parent stays in-root.
        let got =
            confine_to_import_root(&canon_root, &root.join("new.redb"), "--db").expect("output");
        assert_eq!(got, canon_root.join("new.redb"));
        // `..` that resolves back inside is fine; `..` escaping is invalid.
        let got = confine_to_import_root(&canon_root, &root.join("sub/../a.bin"), "binary")
            .expect("traversal back inside");
        assert_eq!(
            got,
            std::fs::canonicalize(&inside).expect("canonical inside")
        );
        for escape in [root.join("../outside.bin"), outside.clone()] {
            let err = confine_to_import_root(&canon_root, &escape, "binary")
                .expect_err("escape must fail");
            assert!(matches!(err, Error::Invalid(_)), "got {err:?}");
            assert!(err.to_string().contains("import root"), "got {err}");
        }
        // Unusable roots fail typed, never panic.
        assert!(matches!(
            canonical_import_root(&base.join("missing")),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            canonical_import_root(&outside),
            Err(Error::Invalid(_))
        ));
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn confine_symlink_escapes_invalid() {
        let base = confinement_scratch("links");
        let root = base.join("root");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(&root).expect("root dir");
        std::fs::create_dir_all(&outside_dir).expect("outside dir");
        let outside_file = outside_dir.join("x.bin");
        std::fs::write(&outside_file, b"\x90\xc3").expect("outside file");
        let inside = root.join("a.bin");
        std::fs::write(&inside, b"\x90\xc3").expect("inside file");
        // Symlink file, dangling symlink file, symlink dir ancestor, loop.
        std::os::unix::fs::symlink(&outside_file, root.join("link.bin")).expect("link file");
        std::os::unix::fs::symlink(outside_dir.join("missing.bin"), root.join("dangling.bin"))
            .expect("dangling link");
        std::os::unix::fs::symlink(&outside_dir, root.join("linkdir")).expect("link dir");
        std::os::unix::fs::symlink("loop", root.join("loop")).expect("loop link");
        // The root itself reached through a symlink canonicalizes equal.
        let root_link = base.join("root-link");
        std::os::unix::fs::symlink(&root, &root_link).expect("root link");
        let canon_root = canonical_import_root(&root_link).expect("canonical root via link");

        for escape in [
            root.join("link.bin"),
            root.join("dangling.bin"),
            root.join("linkdir/x.bin"),
            root.join("loop"),
        ] {
            let err = confine_to_import_root(&canon_root, &escape, "binary")
                .expect_err("symlink escape must fail");
            assert!(matches!(err, Error::Invalid(_)), "got {err:?}");
        }
        // In-root file through the symlinked root spelling still opens.
        let got = confine_to_import_root(&canon_root, &root_link.join("a.bin"), "binary")
            .expect("in-root via root link");
        assert_eq!(
            got,
            std::fs::canonicalize(&inside).expect("canonical inside")
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn confined_open_rejects_db_and_pdb_escapes() {
        let base = confinement_scratch("open");
        let root = base.join("root");
        std::fs::create_dir_all(&root).expect("root dir");
        let inside = root.join("a.bin");
        std::fs::write(&inside, b"\x90\x90\xc3").expect("inside file");
        let debug_outside = crate::DebugOptions {
            pdb: Some(base.join("outside.pdb")),
            debug_file: None,
        };
        let err = open_mapped_with_import_root(
            &inside,
            Some(&root.join("t.redb")),
            None,
            None,
            &debug_outside,
            Some(&root),
        )
        .expect_err("pdb escape must fail");
        assert!(matches!(err, Error::Invalid(_)), "got {err:?}");
        assert!(err.to_string().contains("--pdb"), "got {err}");

        let no_debug = crate::DebugOptions::default();
        let err = open_mapped_with_import_root(
            &inside,
            Some(&base.join("outside.redb")),
            None,
            None,
            &no_debug,
            Some(&root),
        )
        .expect_err("db escape must fail");
        assert!(matches!(err, Error::Invalid(_)), "got {err:?}");
        assert!(err.to_string().contains("--db"), "got {err}");

        // Same paths without a root are not confinement failures (the open
        // itself may still fail downstream, here it succeeds on raw bytes).
        let opened = open_mapped_with_import_root(
            &inside,
            Some(&base.join("outside.redb")),
            None,
            None,
            &no_debug,
            None,
        )
        .expect("no-root open");
        assert_eq!(opened.query().project_info().arch, "x86_64");
        std::fs::remove_dir_all(&base).ok();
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
