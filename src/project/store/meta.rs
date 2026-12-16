use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use redb::TableDefinition;
use serde::{Deserialize, Serialize};
use xxhash_rust::xxh3::xxh3_64;

use crate::error::{Error, Result};
use crate::format::loader::BinaryFormat;

use super::open_db;

/// Schema version stored under `meta["version"]`.
///
/// Version 6 strengthens cache identity with SHA-256 plus size alongside
/// the content hash, so same bytes opened under different
/// raw options never share cached layouts and old snapshots re-analyze
/// rather than synthesizing clean diagnostics.
///
/// Version 7 adds the `func_seeds` table plus the `seeds_hash` snapshot
/// identity (see [`FuncSeed`]): user-defined function seeds persist
/// across opens and join analysis on every open.
///
/// Version 8 stores derived rows as compact binary: functions keep one
/// row per function (carrying its block layouts, no per-block keys) while
/// xrefs and strings pack many entries per small chunked blob row; key
/// twins, per-instruction JSON objects, and `format!`-built keys are gone.
/// Old sidecars stay readable as stale (the stale path never opens derived
/// tables), so they re-analyze instead of erroring.
///
/// Version 9 replaces the FNV-1a content hash with xxh3-64 (see
/// [`content_hash`]): v8 snapshots miss on the version gate and re-analyze,
/// so the hash change never replays stale layouts.
///
/// Version 10 adds the `decompiled` table (per-function decompiler output
/// keyed by entry, self-validating via a stored key; see [`DecompiledRow`]).
pub const SCHEMA_VERSION: u32 = 10;
/// Revision of the analysis engine covered by cached snapshots.
///
/// Re-exported from [`crate::engine::analysis`] so cache identity has one source:
/// a stored revision mismatch re-analyzes instead of replaying layouts.
pub use crate::engine::analysis::ANALYSIS_REVISION;
/// Cap on cached function rows (re-exported from analysis [`MAX_FUNCTIONS`](crate::engine::analysis::MAX_FUNCTIONS)).
pub use crate::engine::analysis::MAX_FUNCTIONS as MAX_SNAPSHOT_FUNCTIONS;
/// Cap on cached block rows (blocks never exceed decoded instructions).
pub const MAX_SNAPSHOT_BLOCKS: usize = 1_000_000;
/// Max xrefs per `xrefs` blob row (fixed 17-byte entries): small enough
/// to pack like small rows while row visits stay in the dozens.
pub(super) const XREFS_PER_ROW: usize = 512;
/// Max strings per `strings` blob row: small enough to pack like small
/// rows while row visits stay in the dozens.
pub(super) const STRINGS_PER_ROW: usize = 128;
/// Cap on cached xref rows (1M per kind times three kinds).
pub const MAX_SNAPSHOT_XREFS: usize = 3_000_000;
/// Cap on cached string rows (10k per segment times 256 segments, rounded up).
pub const MAX_SNAPSHOT_STRINGS: usize = 3_000_000;
/// Cap on stored annotation rows (user-created; 10k is 100x typical use).
pub const MAX_SNAPSHOT_ANNOTATIONS: usize = 10_000;
/// Cap on stored user-seed rows (user-created; mirrors annotations).
pub const MAX_SNAPSHOT_SEEDS: usize = 10_000;
/// Cap on stored decompiled rows (one per function entry).
pub const MAX_SNAPSHOT_DECOMPILED: usize = 100_000;
/// Cap on cached diagnostic rows (re-exported from analysis [`MAX_DIAGNOSTICS`](crate::engine::analysis::MAX_DIAGNOSTICS)).
pub use crate::engine::analysis::MAX_DIAGNOSTICS as MAX_SNAPSHOT_DIAGNOSTICS;
/// Cap on cached inferred-edge rows (re-exported from analysis [`MAX_INFERRED_EDGES`](crate::engine::analysis::MAX_INFERRED_EDGES)).
pub use crate::engine::analysis::MAX_INFERRED_EDGES as MAX_SNAPSHOT_INFERRED_EDGES;
/// Cap on one annotation name/comment in bytes.
///
/// 8 KiB holds pasted stack traces while keeping a single row trivial.
pub const MAX_ANNOTATION_BYTES: usize = 8192;

/// Reject one annotation field longer than [`MAX_ANNOTATION_BYTES`].
///
/// `what` is the site-specific subject rendered verbatim at the head of
/// the message (`"rename"`, `"annotation comment"`, `"transfer rename"`,
/// `"type hint"`, ...), so every call site keeps its exact error text:
/// `"{what} of {len} bytes exceeds {MAX_ANNOTATION_BYTES}"`.
///
/// # Errors
/// [`Error::Limit`] when `len` exceeds [`MAX_ANNOTATION_BYTES`].
pub(crate) fn check_annotation_len(what: &str, len: usize) -> Result<()> {
    if len > MAX_ANNOTATION_BYTES {
        return Err(Error::Limit(format!(
            "{what} of {len} bytes exceeds {MAX_ANNOTATION_BYTES}"
        )));
    }
    Ok(())
}

pub(super) const META: TableDefinition<&str, String> = TableDefinition::new("meta");
pub(super) const BINARIES: TableDefinition<u64, String> = TableDefinition::new("binaries");
pub(super) const FUNCTIONS: TableDefinition<u64, Vec<u8>> = TableDefinition::new("functions");
pub(super) const XREFS: TableDefinition<u64, Vec<u8>> = TableDefinition::new("xrefs");
pub(super) const STRINGS: TableDefinition<u64, Vec<u8>> = TableDefinition::new("strings");
pub(super) const ANNOTATIONS: TableDefinition<u64, String> = TableDefinition::new("annotations");
pub(super) const FUNC_SEEDS: TableDefinition<u64, String> = TableDefinition::new("func_seeds");
pub(super) const DIAGNOSTICS: TableDefinition<(u64, u8), ()> = TableDefinition::new("diagnostics");
pub(super) const DECOMPILED: TableDefinition<u64, Vec<u8>> = TableDefinition::new("decompiled");

/// Deterministic 64-bit xxh3 hash of the binary bytes.
///
/// Non-cryptographic: it only detects "binary changed, re-analyze", it is not
/// a tamper check. Deterministic across processes, unlike `DefaultHasher`.
/// Single pass at memory bandwidth (gigabytes per second), so opens hash
/// once up front instead of byte-at-a-time.
#[must_use]
pub fn content_hash(bytes: &[u8]) -> u64 {
    xxh3_64(bytes)
}

/// Sidecar DB path for a binary: `foo.exe` -> `foo.exe.rsdbg.redb`.
///
/// Appends `.rsdbg.redb` to the full file name so `foo.exe` and `foo.dll`
/// never share a sidecar. There is no fallback to the old colliding path.
#[must_use]
pub fn default_db_path(binary: &Path) -> PathBuf {
    let mut s = binary.as_os_str().to_owned();
    s.push(".rsdbg.redb");
    PathBuf::from(s)
}

/// Size of the project DB file in bytes.
///
/// Returns `0` when no sidecar exists yet (a project opened but never
/// saved has no file to measure). Used by the `stats` command so
/// operators see the storage cost of a cached snapshot.
///
/// # Errors
/// [`Error::Storage`] when the path exists but its metadata is unreadable.
pub fn db_file_size(path: &Path) -> Result<u64> {
    match std::fs::metadata(path) {
        Ok(m) => Ok(m.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(Error::Storage(format!("stat {}: {e}", path.display()))),
    }
}

/// Reclaim free pages in the project DB file (`redb` compaction).
///
/// `save` rewrites every table, so repeated re-analysis can leave free
/// pages behind; compaction shrinks the file back down. Returns `true`
/// when compaction reclaimed space. There is no separate vacuum step:
/// `redb` has no `VACUUM` command, `compact` is the equivalent.
///
/// # Errors
/// [`Error::Storage`] when the file cannot be opened or compacted
/// (e.g. another process holds a live transaction on it).
pub fn compact_db(path: &Path) -> Result<bool> {
    let mut db = open_db(path)?;
    db.compact(redb::CompactionMode::Balanced)
        .map_err(|e| Error::Storage(format!("compact {}: {e}", path.display())))
}

/// Arch-name vocabulary: the canonical table lives in [`crate::arch`];
/// re-exported here so persisted-meta callers keep one import site.
pub use crate::arch::{arch_name, parse_arch};

/// Canonical format string used in [`BinaryMeta`] and [`crate::protocol::ProjectInfo`].
#[must_use]
pub fn format_name(format: BinaryFormat) -> &'static str {
    match format {
        BinaryFormat::Elf => "elf",
        BinaryFormat::Pe => "pe",
        BinaryFormat::MachO => "macho",
        BinaryFormat::Coff => "coff",
        BinaryFormat::Le => "le",
        BinaryFormat::Raw => "raw",
    }
}

/// Inverse of [`format_name`].
///
/// # Errors
/// [`Error::Storage`] on an unknown persisted value (corrupt/forged DB).
pub fn parse_format(s: &str) -> Result<BinaryFormat> {
    match s {
        "elf" => Ok(BinaryFormat::Elf),
        "pe" => Ok(BinaryFormat::Pe),
        "macho" => Ok(BinaryFormat::MachO),
        "coff" => Ok(BinaryFormat::Coff),
        "le" => Ok(BinaryFormat::Le),
        "raw" => Ok(BinaryFormat::Raw),
        other => Err(Error::Storage(format!(
            "unknown format in project db: {other}"
        ))),
    }
}

/// Effective loader configuration recorded in a snapshot.
///
/// `Auto` means the binary was opened without explicit raw options
/// (container parse with raw x86-64-at-0 fallback for unrecognized bytes).
/// `Explicit` records the caller-supplied raw mapping. `Fat` records a fat
/// Mach-O slice open by canonical slice arch name: different slices never
/// share snapshots, even over identical container bytes. Auto, explicit,
/// and fat never alias each other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum StoredMapping {
    /// Opened without explicit raw options.
    Auto,
    /// Opened with explicit raw `arch`/`base`/`entry`.
    Explicit {
        /// Canonical arch string (see [`arch_name`]).
        arch: String,
        /// Virtual address of the first byte.
        base: u64,
        /// Entry-point address, if supplied.
        entry: Option<u64>,
    },
    /// Opened with a fat Mach-O slice selection.
    Fat {
        /// Canonical slice arch name (see
        /// [`crate::format::loader::load_with_slice`]).
        arch: String,
    },
}

impl StoredMapping {
    /// Mapping identity for an open request (`None` = auto detection).
    #[must_use]
    pub fn for_request(raw: Option<crate::format::loader::RawOptions>) -> Self {
        match raw {
            None => Self::Auto,
            Some(opts) => Self::Explicit {
                arch: arch_name(opts.arch).to_string(),
                base: opts.base,
                entry: opts.entry,
            },
        }
    }

    /// Mapping identity for a fat Mach-O slice open.
    ///
    /// `arch` is the caller-supplied slice selector (the CLI `--fat-arch` /
    /// MCP `fat_arch` value the follow-up plumbing passes through
    /// unchanged); it canonicalizes through
    /// [`crate::format::loader::normalize_fat_selector`] so aliases share one
    /// snapshot (`arm64` ≡ `aarch64`, `x86-64` ≡ `x86_64`,
    /// case-insensitively). Unknown spellings lowercase as before; the
    /// loader rejects them at open, so they never persist a snapshot.
    #[must_use]
    pub fn for_fat_slice(arch: &str) -> Self {
        Self::Fat {
            arch: crate::format::loader::normalize_fat_selector(arch)
                .map(str::to_string)
                .unwrap_or_else(|| arch.to_lowercase()),
        }
    }

    /// One-line description for mapping-conflict errors.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Auto => "auto".to_string(),
            Self::Explicit { arch, base, entry } => match entry {
                Some(e) => format!("explicit raw {arch} base {base:#x} entry {e:#x}"),
                None => format!("explicit raw {arch} base {base:#x}"),
            },
            Self::Fat { arch } => format!("fat slice {arch}"),
        }
    }
}

/// Identity of the explicit debug inputs a snapshot was taken over.
///
/// Content hash plus size per file: the same binary analyzed with different
/// (or absent) `--pdb` / `--debug-file` bytes never shares layouts. The all-
/// zero value means no explicit debug files (and decodes from pre-debug
/// snapshots via `serde(default)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DebugId {
    /// xxh3 hash of the `--pdb` bytes (0 when absent).
    pub pdb_hash: u64,
    /// `--pdb` file size in bytes (0 when absent).
    pub pdb_size: u64,
    /// xxh3 hash of the `--debug-file` bytes (0 when absent).
    pub dwarf_hash: u64,
    /// `--debug-file` size in bytes (0 when absent).
    pub dwarf_size: u64,
}

/// Mapping-conflict error: the sidecar holds `stored_count` live
/// annotation(s) under `stored`, but the current open requests `expected`.
///
/// Annotations are never remapped across address spaces; the caller must
/// open with a separate `--db PATH` for this mapping.
pub(super) fn mapping_conflict(
    stored: &StoredMapping,
    stored_count: usize,
    expected: &StoredMapping,
) -> Error {
    Error::Storage(format!(
        "mapping mismatch: project db holds {stored_count} annotation(s) under {}, but current open requests {}; use a separate --db PATH for this mapping (annotations are never remapped)",
        stored.describe(),
        expected.describe(),
    ))
}

/// Legacy-ambiguous error: a pre-mapping snapshot holds annotations whose
/// address space cannot be established, so no mapping can safely reuse it.
pub(super) fn legacy_ambiguous(stored_count: usize, version: u32) -> Error {
    Error::Storage(format!(
        "mapping mismatch: project db holds {stored_count} annotation(s) under an unknown legacy mapping (schema v{version}); use a separate --db PATH for this mapping (annotations are never remapped)"
    ))
}

/// What binary a snapshot was taken over; row 0 of the `binaries` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryMeta {
    /// Snapshot schema version.
    pub version: u32,
    /// Analyzed binary path.
    pub binary_path: String,
    /// Hash of the file contents.
    pub content_hash: u64,
    /// Hex SHA-256 of the file contents.
    ///
    /// Strengthens [`BinaryMeta::content_hash`] (xxh3-64) against
    /// collisions: cache identity compares both plus [`BinaryMeta::size`].
    /// Defaults to empty so pre-v6 snapshots without the field still
    /// decode; such snapshots never hit the cache (empty never equals a
    /// real digest) and re-analyze instead.
    #[serde(default)]
    pub content_sha256: String,
    /// File size in bytes.
    pub size: u64,
    /// Architecture string.
    pub arch: String,
    /// Format string.
    pub format: String,
    /// Entry-point address, if known.
    pub entry: Option<u64>,
    /// Whether the format is supported for analysis.
    ///
    /// Always true for persisted snapshots: only successfully opened
    /// (hence supported) formats are saved. Defaults to true so pre-L1
    /// snapshots without the field still decode.
    #[serde(default = "default_supported")]
    pub supported: bool,
    /// Why `supported` is false, if so.
    #[serde(default)]
    pub reason: Option<String>,
    /// Effective loader mapping the snapshot was taken over.
    ///
    /// `None` marks a pre-v3 snapshot whose mapping cannot be established;
    /// such snapshots are rebuilt, never trusted, and require a separate DB
    /// when they hold annotations.
    #[serde(default)]
    pub mapping: Option<StoredMapping>,
    /// Analysis revision the snapshot was taken over.
    ///
    /// `None` marks a pre-v3 snapshot; a mismatch re-analyzes while
    /// carrying same-mapping annotations forward.
    #[serde(default)]
    pub analysis_rev: Option<u64>,
    /// Hash of the active user-seed set the snapshot was taken over.
    ///
    /// Computed by [`seeds_hash`] over the non-excluded rows: a change
    /// (define/undefine) re-analyzes and rewrites the snapshot, so
    /// derived rows always match the stored seeds. Defaults to zero so
    /// pre-v7 snapshots without the field still decode; such snapshots
    /// never hit the cache (their schema version mismatches) and
    /// re-analyze instead.
    #[serde(default)]
    pub seeds_hash: u64,
    /// Whether discovery produced more diagnostics than the record cap.
    ///
    /// Defaults to false so pre-v4 snapshots without the field still
    /// decode; such snapshots never hit the cache (their schema version
    /// mismatches) and re-analyze instead.
    #[serde(default)]
    pub diagnostics_truncated: bool,
    /// Diagnostics omitted by the record cap (zero unless truncated).
    ///
    /// Defaults to zero for pre-v4 snapshots; see
    /// [`BinaryMeta::diagnostics_truncated`].
    #[serde(default)]
    pub diagnostics_omitted: usize,
    /// Whether indirect-jump resolution produced more inferred edges than
    /// the project cap.
    ///
    /// Defaults to false so pre-v5 snapshots without the field still
    /// decode; such snapshots never hit the cache (their schema version
    /// mismatches) and re-analyze instead.
    #[serde(default)]
    pub inferred_truncated: bool,
    /// Inferred edges omitted by the project cap (zero unless truncated).
    ///
    /// Defaults to zero for pre-v5 snapshots; see
    /// [`BinaryMeta::inferred_truncated`].
    #[serde(default)]
    pub inferred_omitted: usize,
    /// Debug inputs the snapshot was taken over.
    ///
    /// Defaults to empty for pre-debug snapshots; see [`DebugId`].
    #[serde(default)]
    pub debug: DebugId,
}

fn default_supported() -> bool {
    true
}

impl BinaryMeta {
    /// Equality for fast annotation writes: all content identity except host path.
    ///
    /// [`BinaryMeta::binary_path`] is display-only: opening the same file as
    /// `./a` versus `/abs/a` must take the single-row fast path, not force a
    /// full-snapshot fallback. Every other field (hash, SHA-256, size, arch,
    /// format, entry, mapping, revisions, seed identity, truncation flags)
    /// still gates the fast path.
    #[must_use]
    pub fn fast_write_eq(&self, other: &Self) -> bool {
        self.version == other.version
            && self.content_hash == other.content_hash
            && self.content_sha256 == other.content_sha256
            && self.size == other.size
            && self.arch == other.arch
            && self.format == other.format
            && self.entry == other.entry
            && self.supported == other.supported
            && self.reason == other.reason
            && self.mapping == other.mapping
            && self.analysis_rev == other.analysis_rev
            && self.diagnostics_truncated == other.diagnostics_truncated
            && self.diagnostics_omitted == other.diagnostics_omitted
            && self.inferred_truncated == other.inferred_truncated
            && self.inferred_omitted == other.inferred_omitted
            && self.seeds_hash == other.seeds_hash
            && self.debug == other.debug
    }
}

/// Whether stale user rows plausibly belong to the current binary.
///
/// True when the stored snapshot names the same host path, or when the
/// stored arch, format, and entry all match the freshly loaded binary.
/// Otherwise the sidecar was reused for an unrelated binary and its
/// renames/comments/seeds must be dropped rather than carried by address.
#[must_use]
pub fn stale_carry_plausible(
    stored: &BinaryMeta,
    current_path: &str,
    current_arch: &str,
    current_format: &str,
    current_entry: Option<u64>,
) -> bool {
    if stored.binary_path == current_path {
        return true;
    }
    stored.arch == current_arch && stored.format == current_format && stored.entry == current_entry
}

/// User annotation at one address: rename and/or free-text comment.
///
/// Stored only in the project DB; the analyzed binary is never modified.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotation {
    /// Function rename.
    pub name: Option<String>,
    /// Free-text comment.
    pub comment: Option<String>,
}

impl Annotation {
    /// Whether both fields are empty (row can be dropped).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.name.as_deref().is_none_or(str::is_empty)
            && self.comment.as_deref().is_none_or(str::is_empty)
    }
}

/// One user-defined function seed at one address.
///
/// `define-func` inserts (or re-activates) a row; `undefine-func` marks it
/// excluded. Excluded rows never seed analysis but are kept as data, so an
/// agent's "this isn't a function" verdict survives reloads and transfers.
/// Stored only in the project DB; the analyzed binary is never modified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuncSeed {
    /// Decode-mode override (`None` = project arch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<crate::engine::analysis::SeedMode>,
    /// Whether the address is excluded from seeding (kept as data).
    #[serde(default)]
    pub excluded: bool,
}

/// Stored decompile result for one function entry.
///
/// `body` is stored unresolved (name tokens intact); the validity `key`
/// is compared against the current key at read time, so a stale row is
/// discarded instead of replayed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompiledRow {
    /// Validity key the cached body was computed under.
    pub key: u64,
    /// Unresolved decompiler output.
    pub body: crate::engine::decompile::emit::Decompiled,
}

/// Snapshot identity of the active user-seed set.
///
/// Deterministic FNV-1a over the sorted non-excluded rows (`addr` plus
/// mode); excluded rows are kept as data but never seed analysis, so they
/// stay out of the identity. Stored in [`BinaryMeta::seeds_hash`]:
/// derived snapshot rows always match the stored seeds because every
/// seed change re-analyzes before saving.
#[must_use]
pub fn seeds_hash(seeds: &BTreeMap<u64, FuncSeed>) -> u64 {
    const OFFSET: u64 = 0xcbf29ce484222325;
    const PRIME: u64 = 0x100000001b3;
    let mut h = OFFSET;
    for (&addr, seed) in seeds {
        if seed.excluded {
            continue;
        }
        for b in addr.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(PRIME);
        }
        let m = match seed.mode {
            None => 0,
            Some(crate::engine::analysis::SeedMode::Arm) => 1,
            Some(crate::engine::analysis::SeedMode::Thumb) => 2,
        };
        h ^= m;
        h = h.wrapping_mul(PRIME);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::arch::Arch;

    #[test]
    fn hash_is_deterministic_and_sensitive() {
        assert_eq!(content_hash(b"abc"), content_hash(b"abc"));
        assert_ne!(content_hash(b"abc"), content_hash(b"abd"));
        assert_ne!(content_hash(b"abc"), content_hash(b""));
    }

    #[test]
    fn arch_and_format_round_trip() {
        for a in [
            Arch::X86_64,
            Arch::X86_32,
            Arch::Aarch64,
            Arch::Arm32,
            Arch::Thumb,
            Arch::Riscv32,
            Arch::Riscv64,
            Arch::Mips32,
            Arch::Ppc32,
            Arch::Ppc64,
        ] {
            assert_eq!(parse_arch(arch_name(a)).unwrap(), a);
        }
        for f in [
            BinaryFormat::Elf,
            BinaryFormat::Pe,
            BinaryFormat::MachO,
            BinaryFormat::Coff,
            BinaryFormat::Le,
            BinaryFormat::Raw,
        ] {
            assert_eq!(parse_format(format_name(f)).unwrap(), f);
        }
        assert!(parse_arch("mips").is_err());
        assert!(parse_format("wasm").is_err());
    }

    #[test]
    fn empty_annotation_prunes() {
        assert!(Annotation::default().is_empty());
        assert!(
            !Annotation {
                name: Some("f".to_string()),
                comment: None,
            }
            .is_empty()
        );
        assert!(
            !Annotation {
                name: Some(String::new()),
                comment: Some("c".to_string()),
            }
            .is_empty()
        );
    }

    #[test]
    fn default_db_path_appends_suffix() {
        assert_eq!(
            default_db_path(Path::new("foo.exe")),
            PathBuf::from("foo.exe.rsdbg.redb")
        );
        assert_eq!(
            default_db_path(Path::new("foo.dll")),
            PathBuf::from("foo.dll.rsdbg.redb")
        );
        assert_ne!(
            default_db_path(Path::new("foo.exe")),
            default_db_path(Path::new("foo.dll"))
        );
        assert_eq!(
            default_db_path(Path::new("ls.arm64e")),
            PathBuf::from("ls.arm64e.rsdbg.redb")
        );
        assert_eq!(
            default_db_path(Path::new("prog")),
            PathBuf::from("prog.rsdbg.redb")
        );
    }
}
