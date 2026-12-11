//! M4 analysis: function discovery, CFGs, callgraph, xrefs, queries.
//!
//! [`analyze`] runs recursive descent over [`LoadedBinary`]: starting from
//! the entry point and export addresses, it decodes one instruction at a time
//! (`decode_one()`), follows direct branches and calls, and falls back to a
//! prologue scan for functions unreachable from those seeds. Decoded code is
//! split into basic blocks, each function gets a CFG and the whole binary a
//! callgraph (both `petgraph` maps), and cross-references are split into
//! code, data, string, and import refs. Calls to known-noreturn imports
//! (`exit`, `abort`, `ExitProcess`, and similar) cut the fall-through CFG
//! edge and flag the function row; wrappers propagate to a bounded
//! fixpoint (see `plan_noreturn`).
//!
//! Control flow reuses the decode-layer classifier
//! ([`crate::decode::disasm::control_flow`]): `Branch`/`CBranch`/`Call`
//! carry their direct target, `Return` ends a path, everything else
//! (including unlifted `Nop`) falls through. Known gaps: indirect jumps and
//! `loop`-style branches have no target, so those edges are missing rather
//! than guessed.
//!
//! Function boundaries are entry/export addresses, direct call targets, and
//! prologue-scan hits outside already-decoded code; every other block belongs
//! to the nearest entry at or below its start. Shared tails can therefore be
//! attributed to one function only.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::sync::OnceLock;

use memchr::{memchr2, memchr3};
use petgraph::graphmap::DiGraphMap;
use serde::{Deserialize, Serialize};

use crate::arch::Arch;
use crate::decode::disasm::{
    ControlFlow, Insn, arm_base_mnem, control_flow, resolve_const_pair, resolve_movw_pair,
};
use crate::error::{Error, Result};
use crate::format::loader::{
    ArmHints, BinaryFormat, LoadedBinary, RawOptions, Section, Segment, load_raw,
};
use crate::protocol::clip_limit;
use crate::scan::strings::{self, Encoding, StringHit};

/// Cap on decoded instructions per [`analyze`] call.
pub const MAX_TOTAL_INSNS: usize = 1_000_000;
/// Cap on discovered function entries per [`analyze`] call.
pub const MAX_FUNCTIONS: usize = 100_000;
/// Cap on cross-references of each kind per [`analyze`] call.
pub const MAX_XREFS_PER_KIND: usize = 1_000_000;
/// Cap on discovery seeds (entry/exports/prologues) per call.
pub const MAX_SEEDS: usize = 100_000;
/// Cap on pointer-scan seeds per [`analyze_with_options`] call.
///
/// Lower-confidence aligned-pointer hits stop here so hostile data cannot
/// inflate the authoritative seed budget; the global [`MAX_SEEDS`] cap
/// still bounds the combined set.
pub const MAX_POINTER_SEEDS: usize = 10_000;
/// Revision of the analysis engine covered by cached snapshots.
///
/// Derived at build time (see `build.rs`): an FNV-1a hash over every
/// `.rs` file under `src/`, the resolved dependency versions in
/// `Cargo.lock`, and the build script itself. It intentionally
/// over-invalidates (a comment-only edit also re-analyzes); the frozen
/// golden test in `tests/analysis_revision.rs` records whether output
/// actually changed. [`crate::db`] treats a stored revision mismatch as
/// stale and re-analyzes while carrying same-mapping annotations forward.
pub const ANALYSIS_REVISION: u64 = include!(concat!(env!("OUT_DIR"), "/analysis_revision.rs"));
/// Cap on retained diagnostic records per [`analyze`] call.
///
/// When discovery yields more sites than this, analysis continues and the
/// excess is counted in [`Diagnostics::omitted`] with [`Diagnostics::truncated`]
/// set; hard analysis budgets still
/// return [`Error::Limit`].
pub const MAX_DIAGNOSTICS: usize = 100_000;
/// Cap on recovered single-slot indirect-jump edges per site.
///
/// The approved single-slot pattern is a singleton by construction (one slot
/// holds one target), so a site yields at most one edge; the constant states
/// that structural bound against the investigation's 1024/site ceiling
/// (`1 <= 1024`). Multi-entry tables have their own per-site cap (see
/// [`MAX_TABLE_ENTRIES_PER_SITE`]).
pub const MAX_INFERRED_PER_SITE: usize = 1;
/// Cap on recovered table entries per guarded switch site.
///
/// The scan reads exactly the guard bound (`cmp idx, max; ja/jb default`
/// gives `max + 1` entries) up to this ceiling; every slot must validate
/// (mapped, file-backed, executable, decodable, same-function) or the whole
/// site stays unresolved (exact-or-reject). Bounds above the ceiling are
/// unrecoverable without truncating the table, so those sites stay
/// unresolved too. Runs shorter than [`MIN_TABLE_ENTRIES_PER_SITE`]
/// are indistinguishable from stray pointers and stay unresolved.
pub const MAX_TABLE_ENTRIES_PER_SITE: usize = 1024;
/// Minimum consecutive valid slots for a table site to resolve.
///
/// Singleton runs fall back to the single-slot path (which owns the typed
/// `mem_target` shapes); an indexed site with fewer valid slots than this
/// keeps its diagnostic.
pub const MIN_TABLE_ENTRIES_PER_SITE: usize = 2;
/// How far back from a table site the index-guard and sequence search walks.
///
/// Counts decoded instructions in reverse address order within the site's
/// function. A guarded switch checks its index just before indexing
/// (`cmp` + a direct conditional branch to the default path); multi-step
/// dispatch sequences (PIE `lea`/`movsxd`/`add`, AArch64
/// `adrp`/`add`/`adr`/`ldrb`/`add`) span up to eight instructions, so the
/// window covers the whole shape. An unguarded index has an unbounded index
/// and is unrecoverable; detected-but-unbounded sites keep their
/// [`DiagnosticKind::UnresolvedIndirectJump`].
pub const MAX_TABLE_GUARD_BACKTRACK: usize = 10;
/// Cap on recovered single-slot indirect-jump edges per [`analyze`] call.
///
/// On exhaustion the site stays unresolved with its diagnostic retained and
/// the excess is counted in [`Diagnostics::inferred_omitted`] with
/// [`Diagnostics::inferred_truncated`] set, never silently clipped from the
/// inferred graph.
pub const MAX_INFERRED_EDGES: usize = 100_000;
/// Cap on transitive callgraph hops per query.
///
/// Bounds BFS in [`Analysis::callees_transitive`] and
/// [`Analysis::callers_transitive`]: deeper requests clip to this depth
/// so a large depth cannot inflate work past one bounded walk over the
/// function set.
pub const MAX_CALL_DEPTH: usize = 64;
/// Cap on backward-slice hops per query.
///
/// Bounds BFS in [`Analysis::slice_to`]: deeper requests clip to this
/// depth so a large depth cannot inflate work past one bounded walk
/// over the instruction set. Mirrors [`MAX_CALL_DEPTH`]: direct
/// predecessors are depth 1, zero yields an empty set.
pub const MAX_SLICE_DEPTH: usize = 64;
/// Default `slice` depth for the CLI and MCP: wide enough for a few hops
/// of xrefs, narrow enough to stay readable.
pub const DEFAULT_SLICE_DEPTH: usize = 8;
/// Cap on noreturn propagation rounds per `plan_noreturn` call.
///
/// Each round marks every dirty function whose entry can no longer reach
/// a return; a chain of wrappers around `exit` needs one round per link.
/// Real chains are a handful deep; past this bound the leftovers stay
/// returning (today's behavior), never guessed noreturn.
pub const MAX_NORETURN_ROUNDS: usize = 64;

/// Largest Mach-O stub entry (`__auth_stubs` is 16 bytes, arm64 `__stubs`
/// 12, x86-64 6).
const MACHO_STUB_MAX: u64 = 16;

/// What a cross-reference points through.
///
/// Discriminants are the sidecar wire codes (append-only: new variants take
/// `max + 1`, never renumber existing codes). Discriminant order is also the
/// sort order: derived `Ord` compares discriminants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum XrefKind {
    /// Branch/call target reference.
    Code = 0,
    /// Data access reference (PC-relative slot or absolute pointer).
    Data = 1,
    /// Reference into an extracted string.
    String = 2,
    /// Import call-site reference: an indirect `call`/`jmp` through a PE
    /// IAT or ELF GOT slot, or a direct `call`/`jmp` to a PLT stub or
    /// import thunk. `to` is the import's slot address (see
    /// [`ImportRef::address`](crate::format::loader::ImportRef::address)); the
    /// `Data` slot row (indirect sites) and the `Code` stub row (direct
    /// sites) are retained alongside, so import rows are purely additive.
    Import = 3,
    /// Provenance-marked inferred code edge: a resolved single-slot
    /// absolute indirect jump or a resolved guarded table entry
    /// (`site -> target`). Direct edges stay
    /// [`XrefKind::Code`]; counts jointly against the `Code` per-kind
    /// budget so inferred rows cannot evade the cap by relabeling.
    /// Wire form is kebab-case (`inferred-code`); the direct kinds keep
    /// their historical CamelCase spelling.
    #[serde(rename = "inferred-code")]
    InferredCode = 4,
}

/// One cross-reference: instruction at `from` refers to `to`.
///
/// JSON pairs each endpoint with its `0x`-hex twin (`from_hex`, `to_hex`);
/// old rows without the twins still deserialize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Xref {
    /// Address of the referring instruction.
    pub from: u64,
    /// Referenced address (code target, data address, or string start).
    pub to: u64,
    /// How the reference is made.
    pub kind: XrefKind,
}

impl Serialize for Xref {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("Xref", 5)?;
        st.serialize_field("from", &self.from)?;
        st.serialize_field("from_hex", &crate::protocol::addr_hex(self.from))?;
        st.serialize_field("to", &self.to)?;
        st.serialize_field("to_hex", &crate::protocol::addr_hex(self.to))?;
        st.serialize_field("kind", &self.kind)?;
        st.end()
    }
}

/// Why a function entry was discovered.
///
/// Evidence about how analysis reached an entry, not a confidence score
/// or a verified-boundary claim. Reasons coexist: one entry can be the
/// binary entry point, an export, a direct-call target, and a prologue
/// hit at once. Stored sorted and deduplicated.
///
/// Wire form is kebab-case (`entry`, `export`, `symbol`, `direct-call`,
/// `prologue`, `pdata`, `tls-callback`, `init-array`, `function-starts`,
/// `pointer`); pre-provenance rows in the historical CamelCase spelling
/// still decode via aliases.
///
/// Discriminants are the sidecar wire codes (append-only: new variants take
/// `max + 1`, never renumber existing codes). Discriminant order is also the
/// sort order: derived `Ord` compares discriminants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum DiscoveryReason {
    /// Binary entry point (or the fallback first executable byte when no
    /// entry or export seeds analysis).
    #[serde(alias = "Entry")]
    Entry = 0,
    /// Export address resolving to executable code.
    #[serde(alias = "Export")]
    Export = 1,
    /// Symbol-table address (locals included) resolving to executable
    /// code.
    #[serde(alias = "Symbol")]
    Symbol = 2,
    /// Direct call target followed during recursive descent.
    #[serde(alias = "DirectCall")]
    DirectCall = 3,
    /// Prologue-scan hit outside round-one reached code.
    #[serde(alias = "Prologue")]
    Prologue = 4,
    /// User-defined seed from `define-func`: an agent asserted there is
    /// code at this address (shellcode, firmware vectors, obfuscated
    /// code, missed callbacks).
    #[serde(alias = "User")]
    User = 5,
    /// PE `.pdata` `RUNTIME_FUNCTION` start resolving to executable code.
    ///
    /// Exact starts for every non-leaf function on 64-bit Windows.
    #[serde(alias = "Pdata")]
    Pdata = 6,
    /// PE TLS callback resolving to executable code.
    ///
    /// `IMAGE_TLS_DIRECTORY.AddressOfCallBacks` entry: a common
    /// malware anti-debug entry point.
    #[serde(alias = "TlsCallback")]
    TlsCallback = 7,
    /// ELF init/fini address resolving to executable code.
    ///
    /// `.init_array`/`.fini_array`/`.ctors`/`.dtors` entries plus `DT_INIT`,
    /// `DT_FINI`, and `DT_INIT_ARRAY`/`DT_FINI_ARRAY` slots.
    #[serde(alias = "InitArray")]
    InitArray = 8,
    /// Mach-O `LC_FUNCTION_STARTS` address resolving to executable code.
    ///
    /// Exact starts decoded from ULEB deltas off the `__TEXT` base.
    #[serde(alias = "FunctionStarts")]
    FunctionStarts = 9,
    /// Aligned pointer-sized value in non-executable data landing on
    /// decodable executable code (vtables, callback tables).
    ///
    /// Lower confidence than table-derived seeds: opt-in via
    /// [`AnalyzeOptions::pointer_scan`], never on by default.
    #[serde(alias = "Pointer")]
    Pointer = 10,
    /// Debug-info address (DWARF `DW_TAG_subprogram` or PDB public /
    /// procedure row) resolving to executable code.
    ///
    /// Compiler-emitted starts and names; exact like symbol-table seeds.
    #[serde(alias = "Debug")]
    Debug = 11,
}

/// Decode mode of one user-defined function seed (`define-func --mode`).
///
/// Only meaningful on 32-bit ARM projects (`Arm32`/`Thumb`): `Thumb`
/// decodes the seed's function as Thumb instead of masking the
/// interworking bit and decoding as ARM. On other architectures the
/// mode is rejected at the project boundary and coerced away here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SeedMode {
    /// Decode as 32-bit ARM.
    Arm,
    /// Decode as Thumb.
    Thumb,
}

impl SeedMode {
    /// Canonical flag spelling (`arm`/`thumb`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Arm => "arm",
            Self::Thumb => "thumb",
        }
    }

    /// Disassembler target this mode decodes with.
    #[must_use]
    pub fn arch(self) -> Arch {
        match self {
            Self::Arm => Arch::Arm32,
            Self::Thumb => Arch::Thumb,
        }
    }

    /// Parse a `--mode`/`mode` value (case-insensitive, trimmed).
    ///
    /// # Errors
    /// [`Error::Invalid`] for anything but `arm`/`thumb`.
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "arm" => Ok(Self::Arm),
            "thumb" => Ok(Self::Thumb),
            _ => Err(Error::Invalid(format!(
                "unknown seed mode: {s:?} (expected one of arm, thumb)"
            ))),
        }
    }
}

/// One user-defined function seed: an agent-asserted code address plus an
/// optional 32-bit ARM decode-mode override.
///
/// `mode` is `None` for the default decode (project arch with the usual
/// ARM Thumb-bit normalization); `excluded` rows never reach analysis
/// (see [`crate::db::FuncSeed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserSeed {
    /// Seed address (canonical: Thumb bit cleared on 32-bit ARM).
    pub addr: u64,
    /// Decode-mode override, if any.
    pub mode: Option<SeedMode>,
}

/// Analysis options selecting opt-in discovery sources.
///
/// Only the pointer scan is gated: table-derived seeds (`.pdata`, TLS
/// callbacks, ELF init/fini, `LC_FUNCTION_STARTS`) are authoritative and
/// always on, while aligned-pointer hits are lower confidence and stay
/// off unless requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AnalyzeOptions {
    /// Scan aligned pointer-sized values in non-executable data for
    /// decodable executable targets ([`DiscoveryReason::Pointer`]).
    ///
    /// Off by default; enable only when hunting vtables or callback
    /// tables that no table names.
    pub pointer_scan: bool,
}

impl AnalyzeOptions {
    /// Default options: pointer scan off.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Options with the pointer scan enabled.
    #[must_use]
    pub fn with_pointer_scan() -> Self {
        Self { pointer_scan: true }
    }
}

/// What an analysis diagnostic records.
///
/// Evidence about where analysis is incomplete, not a confidence score.
/// Unresolved sites stay unresolved: they never become proven CFG or
/// callgraph edges. A clean decode with a `Return` terminator is valid
/// termination, never a [`DiagnosticKind::DecodeFailure`].
///
/// Wire form is kebab-case (`unresolved-indirect-jump`,
/// `unresolved-indirect-call`, `decode-failure`, `noreturn-cut`); rows
/// persisted under the historical CamelCase spelling still decode via
/// aliases.
///
/// Discriminants are the sidecar wire codes (append-only: new variants take
/// `max + 1`, never renumber existing codes). Discriminant order is also the
/// sort order: derived `Ord` compares discriminants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum DiagnosticKind {
    /// Branch without a direct target (`Branch`/`CBranch` with no target
    /// from the lift: indirect forms and unsupported `loop`-style
    /// branches). The site stays edgeless.
    #[serde(alias = "UnresolvedIndirectJump")]
    UnresolvedIndirectJump = 0,
    /// Call without a direct target. The site stays edgeless.
    #[serde(alias = "UnresolvedIndirectCall")]
    UnresolvedIndirectCall = 1,
    /// Executable bytes at a discovery address that did not decode.
    /// Only queued discovery addresses are recorded, never every
    /// undecoded byte in the binary.
    #[serde(alias = "DecodeFailure")]
    DecodeFailure = 2,
    /// Call to a target that never returns (a known-noreturn import or a
    /// function with no return-reachable exit). The fall-through edge is
    /// cut: the site keeps its callgraph and import edges, but the next
    /// instruction is not a successor.
    #[serde(alias = "NoreturnCut")]
    NoreturnCut = 3,
}

/// One analysis diagnostic: an incomplete-analysis site.
///
/// JSON pairs `addr` with `addr_hex`; old rows without the twin still
/// deserialize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
pub struct Diagnostic {
    /// Address of the unresolved instruction or failed decode.
    pub addr: u64,
    /// What is incomplete at `addr`.
    pub kind: DiagnosticKind,
}

impl Serialize for Diagnostic {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("Diagnostic", 3)?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("addr_hex", &crate::protocol::addr_hex(self.addr))?;
        st.serialize_field("kind", &self.kind)?;
        st.end()
    }
}

/// One diagnostics row: the site plus its containing function and detail.
///
/// JSON pairs `addr` with `addr_hex` and `func` with `func_hex` (`func`
/// is null on both sides when the site lies in no function).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DiagnosticRow {
    /// What is incomplete at `addr`.
    pub kind: DiagnosticKind,
    /// Address of the unresolved instruction or failed decode.
    pub addr: u64,
    /// Entry of the function containing `addr`, if any.
    pub func: Option<u64>,
    /// Kind-specific detail: what is incomplete at the site.
    pub detail: String,
}

impl Serialize for DiagnosticRow {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("DiagnosticRow", 6)?;
        st.serialize_field("kind", &self.kind)?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("addr_hex", &crate::protocol::addr_hex(self.addr))?;
        st.serialize_field("func", &self.func)?;
        st.serialize_field("func_hex", &self.func.map(crate::protocol::addr_hex))?;
        st.serialize_field("detail", &self.detail)?;
        st.end()
    }
}

/// Kind-specific detail for a diagnostics row: what is incomplete at the site.
///
/// Static evidence text derived from the kind itself, never a fabricated
/// confidence claim or a proof of complete recovery.
#[must_use]
pub fn diagnostic_detail(kind: DiagnosticKind) -> &'static str {
    match kind {
        DiagnosticKind::UnresolvedIndirectJump => {
            "indirect jump without a direct target; the site stays edgeless"
        }
        DiagnosticKind::UnresolvedIndirectCall => {
            "indirect call without a direct target; the site stays edgeless"
        }
        DiagnosticKind::DecodeFailure => {
            "executable bytes at a queued discovery address that did not decode"
        }
        DiagnosticKind::NoreturnCut => "call to a noreturn target; the fall-through edge is cut",
    }
}

/// Bounded diagnostic record set for one analysis.
///
/// `records` stay sorted by `(addr, kind)` with at most [`MAX_DIAGNOSTICS`]
/// entries; on cap exhaustion analysis continues and the excess is counted
/// in [`Diagnostics::omitted`] with [`Diagnostics::truncated`] set. Hard
/// analysis budgets still return [`Error::Limit`]
/// rather than a truncated partial result.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diagnostics {
    /// Retained records sorted by `(addr, kind)`.
    pub records: Vec<Diagnostic>,
    /// Whether discovery produced more records than [`MAX_DIAGNOSTICS`].
    pub truncated: bool,
    /// Records omitted by the [`MAX_DIAGNOSTICS`] cap (zero unless
    /// [`Diagnostics::truncated`]).
    pub omitted: usize,
    /// Whether indirect-jump resolution produced more edges than
    /// [`MAX_INFERRED_EDGES`].
    pub inferred_truncated: bool,
    /// Edges omitted by the [`MAX_INFERRED_EDGES`] cap (zero unless
    /// [`Diagnostics::inferred_truncated`]); skipped sites stay unresolved
    /// with their diagnostic retained.
    pub inferred_omitted: usize,
}

impl Diagnostics {
    /// Empty record set: no diagnostics, nothing omitted.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Sort, deduplicate, and cap `records`.
    ///
    /// Fresh analysis passes `false`/`0` and learns the flags here; the
    /// rebuild path re-applies the cap defensively so a forged snapshot
    /// cannot smuggle an unbounded record list past the reader.
    #[must_use]
    pub fn collect(records: Vec<Diagnostic>, truncated: bool, omitted: usize) -> Self {
        let mut sorted = records;
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() > MAX_DIAGNOSTICS {
            let excess = sorted.len() - MAX_DIAGNOSTICS;
            sorted.truncate(MAX_DIAGNOSTICS);
            Self {
                records: sorted,
                truncated: true,
                omitted: omitted.saturating_add(excess),
                inferred_truncated: false,
                inferred_omitted: 0,
            }
        } else {
            Self {
                records: sorted,
                truncated,
                omitted,
                inferred_truncated: false,
                inferred_omitted: 0,
            }
        }
    }
}

/// One basic block: a maximal run with a single entry at `start`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicBlock {
    /// Address of the first instruction; the block's stable key.
    pub start: u64,
    /// Decoded instructions in address order.
    pub insns: Vec<Insn>,
}

impl BasicBlock {
    /// End address (one past the last instruction's last byte).
    #[must_use]
    pub fn end(&self) -> u64 {
        self.insns
            .last()
            .map(|i| i.addr.wrapping_add(u64::from(i.size)))
            .unwrap_or(self.start)
    }

    /// Stable ID: `block@{func_entry:#x}+{start:#x}`.
    #[must_use]
    pub fn id(&self, func_entry: u64) -> String {
        format!("block@{func_entry:#x}+{:#x}", self.start)
    }
}

/// One discovered function with its control-flow graph.
#[derive(Debug, Clone)]
pub struct Function {
    /// Function entry address; the stable key.
    pub entry: u64,
    /// Export, debug-info, symbol, stub-import, PLT (`sym@plt`), or thunk
    /// name when one resolves to `entry`.
    pub name: Option<String>,
    /// Basic blocks keyed by start address.
    pub blocks: BTreeMap<u64, BasicBlock>,
    cfg: DiGraphMap<u64, ()>,
    /// Provenance-marked inferred block edges (`from_block -> to_block`)
    /// from resolved single-slot indirect jumps and guarded table entries.
    /// Direct edges stay in
    /// `cfg` (see [`Function::edges`]); inferred edges never become
    /// callgraph edges or new function entries.
    inferred: BTreeSet<(u64, u64)>,
    /// How this entry was discovered, sorted and deduplicated.
    ///
    /// Evidence, not confidence: coexisting [`DiscoveryReason`]s record
    /// every seed path that reached this entry.
    pub reasons: BTreeSet<DiscoveryReason>,
    /// Decode-arch override for this function, if it differs from the
    /// project arch.
    ///
    /// Set when the entry decoded under an explicit [`SeedMode`], an
    /// ARM interworking seed (Thumb bit, mapping symbol, Thumb-function
    /// mark), or a mode-switch edge (direct `blx`, resolved `bx`).
    /// `None` means the project arch. Persisted per function so snapshot
    /// reload re-decodes identical bytes.
    pub decode_arch: Option<Arch>,
    /// Whether this function never returns: no path from the entry
    /// reaches a return or an unknown exit (see `plan_noreturn`).
    pub noreturn: bool,
}

impl Function {
    /// Stable ID: `func@{entry:#x}`.
    #[must_use]
    pub fn id(&self) -> String {
        format!("func@{:#x}", self.entry)
    }

    /// Total instructions across all blocks.
    #[must_use]
    pub fn insn_count(&self) -> usize {
        self.blocks.values().map(|b| b.insns.len()).sum()
    }

    /// Successor block starts of `block`, sorted.
    ///
    /// Sorted so fresh and snapshot-rebuilt analyses answer identically:
    /// graph neighbor order follows edge insertion, which differs between
    /// the walk (target before fallthrough) and the snapshot replay.
    #[must_use]
    pub fn successors(&self, block: u64) -> Vec<u64> {
        let mut succs: Vec<u64> = self.cfg.neighbors(block).collect();
        succs.sort_unstable();
        succs
    }

    /// Predecessor block starts of `block`.
    ///
    /// Reverse of [`Function::successors`] over the direct CFG only;
    /// inferred single-slot resolutions are covered separately through
    /// their provenance-marked [`XrefKind::InferredCode`] xrefs, so the
    /// backward slice needs no second edge set here.
    #[must_use]
    pub fn predecessors(&self, block: u64) -> Vec<u64> {
        self.cfg
            .neighbors_directed(block, petgraph::Direction::Incoming)
            .collect()
    }

    /// All CFG edges as sorted `(from_block, to_block)` pairs.
    ///
    /// Direct edges only; inferred single-slot resolutions live in
    /// [`Function::inferred_edges`]. Sorted for the same fresh/rebuilt
    /// determinism as [`Function::successors`].
    #[must_use]
    pub fn edges(&self) -> Vec<(u64, u64)> {
        let mut edges: Vec<(u64, u64)> = self.cfg.all_edges().map(|(a, b, _)| (a, b)).collect();
        edges.sort_unstable();
        edges
    }

    /// Inferred block edges as sorted `(from_block, to_block)` pairs.
    ///
    /// Provenance-marked indirect-jump resolutions: at most one per site
    /// for the single-slot shape (see [`MAX_INFERRED_PER_SITE`]), up to
    /// [`MAX_TABLE_ENTRIES_PER_SITE`] for a guarded table site.
    /// Same-function only: these never become callgraph edges or new
    /// function entries.
    #[must_use]
    pub fn inferred_edges(&self) -> Vec<(u64, u64)> {
        self.inferred.iter().copied().collect()
    }

    /// Targets inferred from `block`, in address order.
    ///
    /// The same rows [`Function::inferred_edges`] reports, restricted to one
    /// source block without materializing the whole set.
    #[must_use]
    pub fn inferred_succs(&self, block: u64) -> Vec<u64> {
        self.inferred
            .range((block, 0)..=(block, u64::MAX))
            .map(|(_, t)| *t)
            .collect()
    }

    /// Count of inferred block edges (see [`Function::inferred_edges`]).
    ///
    /// The same count `inferred_edges().len()` reports, without allocating
    /// the pair vector.
    #[must_use]
    pub fn inferred_len(&self) -> usize {
        self.inferred.len()
    }

    /// Sorted, deduplicated discovery reasons.
    #[must_use]
    pub fn reason_list(&self) -> Vec<DiscoveryReason> {
        self.reasons.iter().copied().collect()
    }

    /// Rebuild a function from persisted rows (M5 redb round-trip).
    ///
    /// `edges` are `(from_block, to_block)` pairs within this function;
    /// `inferred` are the provenance-marked inferred pairs, replayed with
    /// the same unknown-endpoint drop as `edges`. `reasons` may arrive in
    /// any order with duplicates and are stored sorted and deduplicated.
    /// `decode_arch` is the per-function decode override (`None` means the
    /// project arch); callers replaying a snapshot pass the persisted
    /// value so mixed-mode functions re-decode identically.
    #[must_use]
    pub fn from_parts(
        entry: u64,
        name: Option<String>,
        blocks: BTreeMap<u64, BasicBlock>,
        edges: &[(u64, u64)],
        reasons: Vec<DiscoveryReason>,
        inferred: &[(u64, u64)],
        decode_arch: Option<Arch>,
    ) -> Self {
        let mut cfg = DiGraphMap::new();
        for &start in blocks.keys() {
            cfg.add_node(start);
        }
        for &(a, b) in edges {
            if blocks.contains_key(&a) && blocks.contains_key(&b) {
                cfg.add_edge(a, b, ());
            }
        }
        let mut inferred_set = BTreeSet::new();
        for &(a, b) in inferred {
            if blocks.contains_key(&a) && blocks.contains_key(&b) {
                inferred_set.insert((a, b));
            }
        }
        Self {
            entry,
            name,
            blocks,
            cfg,
            inferred: inferred_set,
            reasons: reasons.into_iter().collect(),
            decode_arch,
            noreturn: false,
        }
    }
}

/// Approximate per-function structural warning.
///
/// Loops and ifs are syntactic patterns over the direct CFG plus the M3
/// lift (`Branch`/`CBranch` targets): a back edge is not a proven loop and
/// a two-successor `CBranch` site is not a proven if. Agents must treat the
/// rows as hints, never as decompiler output.
pub const STRUCTURE_WARNING: &str = "approximate structure over CFG+IR: back edges and two-successor branch sites are syntactic hints, not verified loops/ifs; not a decompiler";

/// One syntactic loop: CFG back edges into a shared header.
///
/// `header` is the back-edge target (the cycle entry); `latches` are the
/// sorted sources of back edges into it. A self-edge (`header` in
/// `latches`) is the tightest loop shape.
///
/// JSON pairs `header` with `header_hex`; `latches` stays a plain integer
/// array.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LoopInfo {
    /// Back-edge target: the loop header block start.
    pub header: u64,
    /// Sorted sources of back edges into `header`.
    pub latches: Vec<u64>,
}

impl Serialize for LoopInfo {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("LoopInfo", 3)?;
        st.serialize_field("header", &self.header)?;
        st.serialize_field("header_hex", &crate::protocol::addr_hex(self.header))?;
        st.serialize_field("latches", &self.latches)?;
        st.end()
    }
}

/// One syntactic if: a `CBranch`-terminated block with two successors.
///
/// `then_target` is the taken branch (the lift's direct target when it is
/// one of the successors, else the lower successor); `else_target` is the
/// other successor (usually fallthrough).
///
/// JSON pairs each address with its `0x`-hex twin (`cond`/`cond_hex`,
/// `then_target`/`then_hex`, `else_target`/`else_hex`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IfInfo {
    /// Start of the branching block.
    pub cond: u64,
    /// Taken-branch successor.
    pub then_target: u64,
    /// Fallthrough/other successor.
    pub else_target: u64,
}

impl Serialize for IfInfo {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("IfInfo", 6)?;
        st.serialize_field("cond", &self.cond)?;
        st.serialize_field("cond_hex", &crate::protocol::addr_hex(self.cond))?;
        st.serialize_field("then_target", &self.then_target)?;
        st.serialize_field("then_hex", &crate::protocol::addr_hex(self.then_target))?;
        st.serialize_field("else_target", &self.else_target)?;
        st.serialize_field("else_hex", &crate::protocol::addr_hex(self.else_target))?;
        st.end()
    }
}

/// Approximate control-flow structure of one function.
///
/// `loops` sort by header, `ifs` by `cond`, so repeated queries agree.
/// `warning` is always [`STRUCTURE_WARNING`]: the rows are syntactic
/// hints over the CFG plus the M3 lift, never verified control flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuncStructure {
    /// Syntactic loops ordered by header.
    pub loops: Vec<LoopInfo>,
    /// Syntactic ifs ordered by `cond`.
    pub ifs: Vec<IfInfo>,
    /// Always [`STRUCTURE_WARNING`].
    pub warning: String,
}

impl Function {
    /// Approximate control-flow structure: syntactic loops and ifs.
    ///
    /// Loops are direct-CFG back edges: one iterative depth-first walk over
    /// ascending block starts (gray means on the DFS stack); an edge to a
    /// gray node closes a cycle, grouped by header with sorted latches.
    /// Ifs are blocks whose terminator classifies (see
    /// [`crate::decode::disasm::control_flow`]) as
    /// [`ControlFlow::CBranch`](crate::decode::disasm::ControlFlow) with exactly two
    /// direct-CFG successors. Pure
    /// read-only pass over `blocks`/`cfg` plus the control-flow check; inferred
    /// single-slot edges never participate.
    #[must_use]
    pub fn structure(&self, arch: Arch) -> FuncStructure {
        // Iterative DFS with sorted successors for deterministic output.
        // `gray` holds the current stack path; an edge into it is a back
        // edge (latch = source, header = target).
        let mut gray: BTreeSet<u64> = BTreeSet::new();
        let mut black: BTreeSet<u64> = BTreeSet::new();
        let mut back_edges: Vec<(u64, u64)> = Vec::new();
        for &root in self.blocks.keys() {
            if gray.contains(&root) || black.contains(&root) {
                continue;
            }
            gray.insert(root);
            let mut stack: Vec<(u64, std::vec::IntoIter<u64>)> =
                vec![(root, sorted_succs(self, root))];
            while let Some((node, nexts)) = stack.last_mut() {
                let node = *node;
                match nexts.next() {
                    Some(next) => {
                        if gray.contains(&next) {
                            back_edges.push((node, next));
                        } else if !black.contains(&next) {
                            gray.insert(next);
                            stack.push((next, sorted_succs(self, next)));
                        }
                    }
                    None => {
                        let (done, _) = stack.pop().expect("nonempty stack pops");
                        gray.remove(&done);
                        black.insert(done);
                    }
                }
            }
        }
        let mut by_header: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for (latch, header) in back_edges {
            by_header.entry(header).or_default().push(latch);
        }
        let loops = by_header
            .into_iter()
            .map(|(header, mut latches)| {
                latches.sort_unstable();
                latches.dedup();
                LoopInfo { header, latches }
            })
            .collect();

        let mut ifs: Vec<IfInfo> = Vec::new();
        for (start, block) in &self.blocks {
            let Some(ctrl) = block_control(arch, block) else {
                continue;
            };
            let Some(ControlFlow::CBranch(target)) = control_flow(arch, ctrl) else {
                continue;
            };
            let mut succs = self.successors(*start);
            if succs.len() != 2 {
                continue;
            }
            succs.sort_unstable();
            let (then_target, else_target) = match target {
                Some(t) if succs.contains(&t) => {
                    (t, if succs[0] == t { succs[1] } else { succs[0] })
                }
                _ => (succs[0], succs[1]),
            };
            ifs.push(IfInfo {
                cond: *start,
                then_target,
                else_target,
            });
        }
        ifs.sort_by_key(|i| i.cond);

        FuncStructure {
            loops,
            ifs,
            warning: STRUCTURE_WARNING.to_string(),
        }
    }
}

/// Sorted direct-CFG successors of `block` for deterministic DFS order.
fn sorted_succs(func: &Function, block: u64) -> std::vec::IntoIter<u64> {
    let mut succs = func.successors(block);
    succs.sort_unstable();
    succs.into_iter()
}

/// Whole-binary analysis result.
#[derive(Debug, Clone)]
pub struct Analysis {
    /// Disassembler target the binary was decoded as.
    pub arch: Arch,
    /// Discovered functions keyed by entry address.
    pub functions: BTreeMap<u64, Function>,
    callgraph: DiGraphMap<u64, ()>,
    /// Code, data, string, and import xrefs sorted by `(from, kind, to)`.
    pub xrefs: Vec<Xref>,
    /// Lazily built secondary index: positions into [`xrefs`](Self::xrefs)
    /// sorted by (`to`, `from`, `kind`), so `to` queries binary-search
    /// instead of scanning. Built once on first use; never persisted (the
    /// sidecar stores rows in `from` order and the index rebuilds on open).
    to_index: OnceLock<Vec<u32>>,
    /// PLT-stub/import-thunk sites: `jmp [slot]` address to `imports`
    /// index on x86 PE/ELF (see [`import_slots`]), stub-entry address to
    /// `imports` index on Mach-O (see `macho_import_stubs`).
    pub import_stubs: BTreeMap<u64, usize>,
    /// Extracted strings sorted by address.
    pub strings: Vec<StringHit>,
    /// Bounded discovery evidence: unresolved sites and decode failures.
    pub diagnostics: Diagnostics,
}

impl Analysis {
    /// Entry of the function containing `va`, if any.
    ///
    /// Takes the nearest entry at or below `va` (the same attribution
    /// [`analyze`] uses for block ownership) and returns it only when `va`
    /// lies inside one of that function's blocks. Gaps between functions
    /// report `None` rather than snapping to a neighbor.
    #[must_use]
    pub fn containing_function(&self, va: u64) -> Option<u64> {
        let (&entry, func) = self.functions.range(..=va).next_back()?;
        func.blocks
            .range(..=va)
            .next_back()
            .filter(|(_, b)| va < b.end())
            .map(|_| entry)
    }

    /// Direct callees of `entry` (function entries only).
    #[must_use]
    pub fn calls_of(&self, entry: u64) -> Vec<u64> {
        let mut v: Vec<u64> = self.callgraph.neighbors(entry).collect();
        v.sort_unstable();
        v
    }

    /// Count of direct callees of `entry` (function entries only).
    ///
    /// The same set as [`Analysis::calls_of`] without materializing the
    /// sorted target array, for compact metadata over large callgraphs.
    #[must_use]
    pub fn calls_count(&self, entry: u64) -> usize {
        self.callgraph.neighbors(entry).count()
    }

    /// Direct callers of `entry` (function entries only).
    #[must_use]
    pub fn callers_of(&self, entry: u64) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .callgraph
            .neighbors_directed(entry, petgraph::Direction::Incoming)
            .collect();
        v.sort_unstable();
        v
    }

    /// Transitive callees of `entry` as `(target, depth)` pairs.
    ///
    /// Breadth-first walk over the callgraph out to `max_depth` edges from
    /// `entry`; `depth` is the shortest distance (direct callees are depth
    /// 1). The walk clips `max_depth` to [`MAX_CALL_DEPTH`], guards cycles
    /// with a visited set, and never reports `entry` itself even when a
    /// cycle reaches it. Pairs sort by target entry for deterministic
    /// paging; a depth of zero yields an empty set, as does an unknown
    /// entry.
    #[must_use]
    pub fn callees_transitive(&self, entry: u64, max_depth: usize) -> Vec<(u64, usize)> {
        self.reachable(entry, max_depth, petgraph::Direction::Outgoing)
    }

    /// Transitive callers of `entry` as `(target, depth)` pairs.
    ///
    /// Mirror of [`Analysis::callees_transitive`] over incoming edges:
    /// breadth-first, clipped to [`MAX_CALL_DEPTH`], cycle-guarded, never
    /// reporting `entry` itself, sorted by target entry. Depth zero or an
    /// unknown entry yields an empty set.
    #[must_use]
    pub fn callers_transitive(&self, entry: u64, max_depth: usize) -> Vec<(u64, usize)> {
        self.reachable(entry, max_depth, petgraph::Direction::Incoming)
    }

    /// Backward slice of `addr` as `(addr, depth)` pairs.
    ///
    /// Bounded reverse walk over xref edges (every [`XrefKind`]: code,
    /// data, string, and inferred-code) plus intra-function CFG
    /// predecessors at instruction granularity: the previous
    /// instruction in the same block, or the last instruction of each
    /// predecessor block (see [`Function::predecessors`]) at block
    /// starts. Breadth-first out to `max_depth` hops, clipped to
    /// [`MAX_SLICE_DEPTH`], cycle-guarded with a visited set, never
    /// reporting `addr` itself even when a cycle reaches it. Pairs sort
    /// by address for deterministic paging; a depth of zero yields an
    /// empty set. Any address is a valid root (data/string targets lie
    /// in no function and contribute only xref predecessors), so unlike
    /// the callgraph walks there is no unknown-entry case.
    #[must_use]
    pub fn slice_to(&self, addr: u64, max_depth: usize) -> Vec<(u64, usize)> {
        use std::collections::{HashSet, VecDeque};
        let cap = max_depth.min(MAX_SLICE_DEPTH);
        if cap == 0 {
            return Vec::new();
        }
        let idx = self.to_index();
        let mut seen: HashSet<u64> = HashSet::from([addr]);
        let mut queue: VecDeque<(u64, usize)> = VecDeque::from([(addr, 0)]);
        let mut out: Vec<(u64, usize)> = Vec::new();
        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= cap {
                continue;
            }
            let mut next: Vec<u64> = Vec::new();
            let (lo, hi) = self.span_to(idx, cur);
            next.extend(idx[lo..hi].iter().map(|&i| self.xrefs[i as usize].from));
            next.extend(self.insn_preds(cur));
            next.sort_unstable();
            next.dedup();
            for n in next {
                if seen.insert(n) {
                    out.push((n, depth + 1));
                    queue.push_back((n, depth + 1));
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Instruction predecessors of `cur` within its function, if any.
    ///
    /// The previous instruction in the same block, or at a block start
    /// the last instruction of each direct predecessor block. Empty
    /// when `cur` lies in no function, in no block, or mid-instruction
    /// (an arbitrary root with only xref predecessors).
    fn insn_preds(&self, cur: u64) -> Vec<u64> {
        let Some(entry) = self.containing_function(cur) else {
            return Vec::new();
        };
        let Some(f) = self.functions.get(&entry) else {
            return Vec::new();
        };
        let Some((&start, block)) = f
            .blocks
            .range(..=cur)
            .next_back()
            .filter(|(_, b)| cur < b.end())
        else {
            return Vec::new();
        };
        match block.insns.iter().position(|i| i.addr == cur) {
            Some(i) if i > 0 => vec![block.insns[i - 1].addr],
            Some(_) => {
                let mut preds = f.predecessors(start);
                preds.sort_unstable();
                let mut out = Vec::new();
                for p in preds {
                    if let Some(last) = f.blocks.get(&p).and_then(|b| b.insns.last()) {
                        out.push(last.addr);
                    }
                }
                out
            }
            None => Vec::new(),
        }
    }

    /// Breadth-first reachable set in one callgraph direction.
    fn reachable(
        &self,
        entry: u64,
        max_depth: usize,
        dir: petgraph::Direction,
    ) -> Vec<(u64, usize)> {
        use std::collections::{HashSet, VecDeque};
        let cap = max_depth.min(MAX_CALL_DEPTH);
        if cap == 0 || !self.callgraph.contains_node(entry) {
            return Vec::new();
        }
        let mut seen: HashSet<u64> = HashSet::from([entry]);
        let mut queue: VecDeque<(u64, usize)> = VecDeque::new();
        queue.push_back((entry, 0));
        let mut out: Vec<(u64, usize)> = Vec::new();
        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= cap {
                continue;
            }
            let mut next: Vec<u64> = self.callgraph.neighbors_directed(cur, dir).collect();
            next.sort_unstable();
            for n in next {
                if seen.insert(n) {
                    out.push((n, depth + 1));
                    queue.push_back((n, depth + 1));
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Approximate control-flow structure of the function at `entry`, if known.
    ///
    /// Read-only [`Function::structure`] over the direct CFG plus the M3
    /// lift: syntactic loops and ifs with the [`STRUCTURE_WARNING`]
    /// marker. Decodes control ops with the function's own decode arch
    /// when a user seed mode overrode it. `None` for an unknown entry
    /// (callers snap addresses with
    /// [`Analysis::containing_function`] first, as
    /// [`crate::query::Query::structure_of`] does).
    #[must_use]
    pub fn structure_of(&self, entry: u64) -> Option<FuncStructure> {
        self.functions
            .get(&entry)
            .map(|f| f.structure(f.decode_arch.unwrap_or(self.arch)))
    }

    /// All callgraph edges as `(caller, callee)` pairs.
    #[must_use]
    pub fn call_edges(&self) -> Vec<(u64, u64)> {
        self.callgraph.all_edges().map(|(a, b, _)| (a, b)).collect()
    }

    /// Rebuild analysis from persisted rows (M5 redb round-trip).
    ///
    /// Drops call edges pointing at unknown functions, mirroring [`analyze`].
    /// `diagnostics` records are sorted, deduplicated, and capped at
    /// [`MAX_DIAGNOSTICS`] via [`Diagnostics::collect`]. `xrefs` are sorted
    /// into `(from, kind, to)` order when the caller passes them unsorted
    /// (snapshot rows already arrive sorted, so the check is one linear
    /// pass); the binary-search queries require that order.
    #[must_use]
    pub fn from_parts(
        arch: Arch,
        functions: BTreeMap<u64, Function>,
        call_edges: &[(u64, u64)],
        xrefs: Vec<Xref>,
        strings: Vec<StringHit>,
        diagnostics: Diagnostics,
    ) -> Self {
        let mut xrefs = xrefs;
        if !xrefs.is_sorted_by_key(|x| (x.from, x.kind, x.to)) {
            xrefs.sort_by_key(|x| (x.from, x.kind, x.to));
        }
        let mut callgraph = DiGraphMap::<u64, ()>::new();
        for e in functions.keys() {
            callgraph.add_node(*e);
        }
        for &(a, b) in call_edges {
            if functions.contains_key(&a) && functions.contains_key(&b) {
                callgraph.add_edge(a, b, ());
            }
        }
        let inferred_truncated = diagnostics.inferred_truncated;
        let inferred_omitted = diagnostics.inferred_omitted;
        let mut diagnostics = Diagnostics::collect(
            diagnostics.records,
            diagnostics.truncated,
            diagnostics.omitted,
        );
        diagnostics.inferred_truncated = inferred_truncated;
        diagnostics.inferred_omitted = inferred_omitted;
        Self {
            arch,
            functions,
            callgraph,
            xrefs,
            to_index: OnceLock::new(),
            import_stubs: BTreeMap::new(),
            strings,
            diagnostics,
        }
    }
}

/// Persisted block shape: address range, per-instruction boundaries, and
/// successors — no rendered instructions.
///
/// Snapshots store layouts and re-decode instructions from the binary on
/// open (see [`rebuild`]): caching rendered [`Insn`] rows as JSON made a
/// 1.5 MB binary produce a 70+ MB snapshot, so derived text is never
/// persisted. Boundaries are per instruction (not just the range) because
/// recursive descent can record overlapping decodes of one region from
/// different paths; replaying each recorded address reproduces the block
/// bit-identically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockLayout {
    /// Address of the first instruction.
    pub start: u64,
    /// End address (one past the last byte).
    pub end: u64,
    /// `(address, size)` of every instruction in address order.
    pub insns: Vec<InsnLayout>,
    /// Successor block starts.
    pub succs: Vec<u64>,
    /// Inferred successor block starts from resolved single-slot indirect
    /// jumps and guarded table entries; direct successors stay in
    /// [`BlockLayout::succs`].
    ///
    /// Defaults to empty so layouts written before inference still decode;
    /// such snapshots never hit the cache (their analysis revision
    /// mismatches) and re-analyze instead.
    #[serde(default)]
    pub inferred_succs: Vec<u64>,
}

/// Persisted instruction boundary: address plus byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsnLayout {
    /// Virtual address of the first byte.
    pub addr: u64,
    /// Length in bytes.
    pub size: u8,
}

/// Persisted function shape: entry, name, callees, and block layouts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionLayout {
    /// Function entry address.
    pub entry: u64,
    /// Export name or rename, if any.
    pub name: Option<String>,
    /// Sorted direct callees.
    pub calls: Vec<u64>,
    /// Block layouts in address order.
    pub blocks: Vec<BlockLayout>,
    /// Sorted, deduplicated discovery reasons.
    ///
    /// Defaults to empty so layouts written before provenance tracking
    /// still decode; such snapshots never hit the cache (their analysis
    /// revision mismatches) and re-analyze instead.
    #[serde(default)]
    pub reasons: Vec<DiscoveryReason>,
    /// Canonical decode-arch override (`"arm32"`/`"thumb"`), if the
    /// function decoded under a user seed mode rather than the project
    /// arch.
    ///
    /// Defaults to `None` (project arch) so older rows still decode;
    /// such snapshots never hit the cache (their analysis revision
    /// mismatches) and re-analyze instead.
    #[serde(default)]
    pub arch: Option<String>,
}

/// Flatten an analysis into persistable layouts.
///
/// Successor lists and call targets are sorted so snapshots are
/// deterministic across processes.
#[must_use]
pub fn layout(analysis: &Analysis) -> Vec<FunctionLayout> {
    analysis
        .functions
        .values()
        .map(|f| {
            let mut calls = analysis.calls_of(f.entry);
            calls.sort_unstable();
            let blocks = f
                .blocks
                .values()
                .map(|b| {
                    let mut succs = f.successors(b.start);
                    succs.sort_unstable();
                    let insns = b
                        .insns
                        .iter()
                        .map(|i| InsnLayout {
                            addr: i.addr,
                            size: i.size,
                        })
                        .collect();
                    let inferred_succs: Vec<u64> = f.inferred_succs(b.start);
                    BlockLayout {
                        start: b.start,
                        end: b.end(),
                        insns,
                        succs,
                        inferred_succs,
                    }
                })
                .collect();
            FunctionLayout {
                entry: f.entry,
                name: f.name.clone(),
                calls,
                blocks,
                reasons: f.reason_list(),
                arch: match f.decode_arch {
                    Some(a) if a != analysis.arch => Some(crate::db::arch_name(a).to_string()),
                    _ => None,
                },
            }
        })
        .collect()
}

/// Rebuild an analysis from persisted layouts by re-decoding each recorded
/// instruction address from `bin`.
///
/// Each address decodes independently with [`crate::decode::disasm::disasm_first`]
/// exactly as the analysis walker does, so the reproduced instructions are
/// bit-identical to a fresh analysis of the same bytes — including blocks
/// where recursive descent recorded overlapping decodes from different
/// paths. A boundary that does not decode, or decodes to a different size,
/// is snapshot corruption and errors with [`Error::Storage`]. Total range
/// bytes are bounded by the mapped segments, so a forged snapshot cannot
/// decode past the binary.
///
/// `diagnostics` records are sorted, deduplicated, and capped at
/// [`MAX_DIAGNOSTICS`] via [`Diagnostics::collect`].
///
/// # Errors
/// [`Error::Storage`] on corrupt layouts (unknown function references are
/// dropped as in [`analyze`], but undecodable ranges error),
/// [`Error::Limit`] when layouts exceed analysis budgets.
pub fn rebuild(
    arch: Arch,
    bin: &LoadedBinary,
    functions: &[FunctionLayout],
    call_edges: &[(u64, u64)],
    xrefs: Vec<Xref>,
    strings: Vec<StringHit>,
    diagnostics: Diagnostics,
) -> Result<Analysis> {
    if functions.len() > MAX_FUNCTIONS {
        return Err(Error::Limit(format!("more than {MAX_FUNCTIONS} functions")));
    }
    if diagnostics.records.len() > MAX_DIAGNOSTICS + diagnostics.omitted {
        // Defensive: a forged snapshot cannot smuggle an unbounded list;
        // the db reader already caps rows, this guards direct callers.
        return Err(Error::Limit(format!(
            "more than {MAX_DIAGNOSTICS} diagnostics"
        )));
    }
    let space = AddrSpace::new(bin);
    let mapped: u64 = bin.segments.iter().map(|s| s.data.len() as u64).sum();
    let mut ranged: u64 = 0;
    let mut rebuilt: BTreeMap<u64, Function> = BTreeMap::new();
    for f in functions {
        let mut blocks: BTreeMap<u64, BasicBlock> = BTreeMap::new();
        let mut edges: Vec<(u64, u64)> = Vec::new();
        let mut inferred: Vec<(u64, u64)> = Vec::new();
        let func_arch = f
            .arch
            .as_deref()
            .map(crate::db::parse_arch)
            .transpose()?
            .unwrap_or(arch);
        for b in &f.blocks {
            let len = b.end.wrapping_sub(b.start);
            ranged = ranged
                .checked_add(len)
                .filter(|m| *m <= mapped)
                .ok_or_else(|| {
                    Error::Storage(format!(
                        "snapshot block {:#x} exceeds mapped bytes",
                        b.start
                    ))
                })?;
            blocks.insert(b.start, decode_block(func_arch, &space, b)?);
            edges.extend(b.succs.iter().map(|s| (b.start, *s)));
            inferred.extend(b.inferred_succs.iter().map(|s| (b.start, *s)));
        }
        rebuilt.insert(
            f.entry,
            Function::from_parts(
                f.entry,
                f.name.clone(),
                blocks,
                &edges,
                f.reasons.clone(),
                &inferred,
                (func_arch != arch).then_some(func_arch),
            ),
        );
    }
    Ok({
        let mut analysis =
            Analysis::from_parts(arch, rebuilt, call_edges, xrefs, strings, diagnostics);
        // Snapshots persist layouts, not rendered rows: re-decoded
        // instructions need the same import tags and stub map `analyze`
        // applies, so cached opens answer identically to fresh ones.
        let slots = import_slots(bin);
        let stubs: BTreeMap<u64, usize> = if bin.format == BinaryFormat::MachO {
            macho_import_stubs(bin)
        } else if matches!(arch, Arch::X86_64 | Arch::X86_32) {
            collect_stubs(
                analysis
                    .functions
                    .values()
                    .flat_map(|f| f.blocks.values())
                    .flat_map(|b| b.insns.iter())
                    .map(|insn| {
                        (
                            insn.addr,
                            flow_of(arch, insn),
                            insn.mem_target,
                            insn.mnem.as_str(),
                            insn.size,
                        )
                    }),
                &slots,
            )
        } else {
            BTreeMap::new()
        };
        for f in analysis.functions.values_mut() {
            for b in f.blocks.values_mut() {
                for insn in &mut b.insns {
                    if let Some(i) =
                        import_index(&slots, &stubs, insn.branch_target, insn.mem_target)
                        && let Some(imp) = bin.imports.get(i)
                    {
                        insn.import = Some(imp.name.clone());
                    }
                }
            }
        }
        // Noreturn flags over the replayed graphs: the persisted edges
        // already exclude cut fall-throughs and pruned blocks are absent,
        // so the same fixpoint over fresh lifts reproduces the flags of
        // a fresh analysis (see `plan_noreturn`).
        let mut flows: BTreeMap<(u64, u64), Flow> = BTreeMap::new();
        for (entry, f) in &analysis.functions {
            let func_arch = f.decode_arch.unwrap_or(arch);
            for (start, block) in &f.blocks {
                if let Some(last) = block.insns.last() {
                    flows.insert((*entry, *start), flow_of(func_arch, last));
                }
            }
        }
        let mut seeds = BTreeSet::new();
        for (&site, &i) in &stubs {
            if analysis.functions.contains_key(&site)
                && let Some(imp) = bin.imports.get(i)
                && is_noreturn_import(&imp.name)
            {
                seeds.insert(site);
            }
        }
        let plan = plan_noreturn(&analysis.functions, &flows, &seeds);
        for (entry, f) in analysis.functions.iter_mut() {
            f.noreturn = plan.noreturn.contains(entry);
        }
        analysis.import_stubs = stubs;
        analysis
    })
}

/// Re-decode one persisted block instruction by instruction.
///
/// Replays every recorded `(address, size)` boundary independently, so
/// overlapping decodes reproduce exactly. Anything but a clean replay that
/// ends at the stored `end` is corruption.
fn decode_block(arch: Arch, space: &AddrSpace, layout: &BlockLayout) -> Result<BasicBlock> {
    let mut insns = Vec::with_capacity(layout.insns.len());
    for boundary in &layout.insns {
        let bytes = space.code_bytes(boundary.addr).ok_or_else(|| {
            Error::Storage(format!(
                "snapshot block {:#x} leaves executable bytes",
                layout.start
            ))
        })?;
        let Some(insn) =
            crate::decode::disasm::disasm_first(arch, bytes, boundary.addr).map_err(|e| {
                Error::Storage(format!(
                    "snapshot block {:#x} does not decode: {e}",
                    layout.start
                ))
            })?
        else {
            return Err(Error::Storage(format!(
                "snapshot block {:#x} has no bytes at {:#x}",
                layout.start, boundary.addr
            )));
        };
        if insn.size != boundary.size {
            return Err(Error::Storage(format!(
                "snapshot block {:#x} decodes {:#x} as {} bytes, not {}",
                layout.start, boundary.addr, insn.size, boundary.size
            )));
        }
        insns.push(insn);
    }
    let block = BasicBlock {
        start: layout.start,
        insns,
    };
    if block.end() != layout.end {
        return Err(Error::Storage(format!(
            "snapshot block {:#x} ends at {:#x}, not {:#x}",
            layout.start,
            block.end(),
            layout.end
        )));
    }
    Ok(block)
}

/// Outcome counts for agent planning and golden tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisSummary {
    /// Discovered functions.
    pub functions: usize,
    /// Basic blocks across all functions.
    pub blocks: usize,
    /// Decoded instructions across all blocks.
    pub insns: usize,
    /// Recorded cross-references.
    pub xrefs: usize,
    /// Extracted strings.
    pub strings: usize,
}

/// One function row for list views.
///
/// JSON pairs `entry` with `entry_hex`; `calls` stays a plain integer array
/// (positional address lists have no per-element twins).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FunctionSummary {
    /// Stable ID (`func@0x...`).
    pub id: String,
    /// Function entry address.
    pub entry: u64,
    /// Rename, if one is set.
    pub name: Option<String>,
    /// Basic block count.
    pub blocks: usize,
    /// Instruction count across all blocks.
    pub insns: usize,
    /// Sorted direct call targets.
    pub calls: Vec<u64>,
    /// Whether this function never returns (see [`Function::noreturn`]).
    ///
    /// Defaults to `false` so rows written before noreturn tracking
    /// still decode.
    #[serde(default)]
    pub noreturn: bool,
}

impl Serialize for FunctionSummary {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("FunctionSummary", 8)?;
        st.serialize_field("id", &self.id)?;
        st.serialize_field("entry", &self.entry)?;
        st.serialize_field("entry_hex", &crate::protocol::addr_hex(self.entry))?;
        st.serialize_field("name", &self.name)?;
        st.serialize_field("blocks", &self.blocks)?;
        st.serialize_field("insns", &self.insns)?;
        st.serialize_field("calls", &self.calls)?;
        st.serialize_field("noreturn", &self.noreturn)?;
        st.end()
    }
}

/// One block row for list views (instructions come via [`Analysis::block_insns`]).
///
/// JSON pairs `start`/`end` with `start_hex`/`end_hex`; `succs` stays a
/// plain integer array.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BlockSummary {
    /// Stable ID (`block@func+start`, both hex).
    pub id: String,
    /// Address of the first instruction.
    pub start: u64,
    /// End address (one past the last instruction's last byte).
    pub end: u64,
    /// Instruction count.
    pub insns: usize,
    /// Successor block starts.
    pub succs: Vec<u64>,
}

impl Serialize for BlockSummary {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("BlockSummary", 7)?;
        st.serialize_field("id", &self.id)?;
        st.serialize_field("start", &self.start)?;
        st.serialize_field("start_hex", &crate::protocol::addr_hex(self.start))?;
        st.serialize_field("end", &self.end)?;
        st.serialize_field("end_hex", &crate::protocol::addr_hex(self.end))?;
        st.serialize_field("insns", &self.insns)?;
        st.serialize_field("succs", &self.succs)?;
        st.end()
    }
}

/// Filters for [`Analysis::strings_page_filtered`]: every present field must
/// match. Paging (`start`/`limit`) applies after filtering.
#[derive(Debug, Clone)]
pub struct StringsFilter {
    /// Case-sensitive substring, or `regex:`-prefixed expression; `None`
    /// disables. An explicit pattern also shows executable-memory hits.
    pub pattern: Option<String>,
    /// Keep strings with at least this many characters; `None` disables.
    /// Filters stored hits (extracted at length 4), so smaller values show
    /// everything stored.
    pub min_len: Option<usize>,
    /// Keep strings in exactly this section; `None` hides executable-memory
    /// hits instead of narrowing. Naming an executable section (e.g.
    /// `.text`) shows its strings.
    pub section: Option<String>,
    /// Show strings in executable memory (hidden by default).
    pub include_code: bool,
    /// Rows to skip after filtering (`start` replaces the old `offset`
    /// paging name, which collided with the per-row file offset).
    pub start: usize,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: usize,
}

impl Default for StringsFilter {
    fn default() -> Self {
        Self {
            pattern: None,
            min_len: None,
            section: None,
            include_code: false,
            start: 0,
            limit: 50,
        }
    }
}

impl From<crate::protocol::StringsRequest> for StringsFilter {
    fn from(req: crate::protocol::StringsRequest) -> Self {
        let defaults = Self::default();
        Self {
            pattern: req.pattern,
            min_len: req.min_len,
            section: req.section,
            include_code: req.include_code.unwrap_or(defaults.include_code),
            start: req.start.or(req.offset).unwrap_or(defaults.start),
            limit: req.limit.unwrap_or(defaults.limit),
        }
    }
}

fn page_slice<T: Clone>(items: &[T], offset: usize, limit: usize) -> Vec<T> {
    items
        .iter()
        .skip(offset)
        .take(clip_limit(limit))
        .cloned()
        .collect()
}

/// Count a match stream while collecting one page: one pass, no intermediate
/// vector. `offset` skips that many matches, `cap` is the already-clipped
/// page size, so `limit == 0` still reports the exact count.
fn count_and_page(
    matches: impl Iterator<Item = Xref>,
    offset: usize,
    cap: usize,
) -> (usize, Vec<Xref>) {
    let mut total = 0usize;
    let mut page = Vec::new();
    for x in matches {
        if total >= offset && page.len() < cap {
            page.push(x);
        }
        total += 1;
    }
    (total, page)
}

impl Analysis {
    /// Counters over the whole result.
    #[must_use]
    pub fn summary(&self) -> AnalysisSummary {
        AnalysisSummary {
            functions: self.functions.len(),
            blocks: self.functions.values().map(|f| f.blocks.len()).sum(),
            insns: self.functions.values().map(|f| f.insn_count()).sum(),
            xrefs: self.xrefs.len(),
            strings: self.strings.len(),
        }
    }

    /// Function rows ordered by entry, paged.
    #[must_use]
    pub fn functions_page(&self, offset: usize, limit: usize) -> Vec<FunctionSummary> {
        self.functions
            .values()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|f| FunctionSummary {
                id: f.id(),
                entry: f.entry,
                name: f.name.clone(),
                blocks: f.blocks.len(),
                insns: f.insn_count(),
                calls: self.calls_of(f.entry),
                noreturn: f.noreturn,
            })
            .collect()
    }

    /// Block rows for one function ordered by start, paged.
    #[must_use]
    pub fn blocks_page(
        &self,
        func_entry: u64,
        offset: usize,
        limit: usize,
    ) -> Option<Vec<BlockSummary>> {
        let f = self.functions.get(&func_entry)?;
        Some(
            f.blocks
                .values()
                .skip(offset)
                .take(clip_limit(limit))
                .map(|b| BlockSummary {
                    id: b.id(func_entry),
                    start: b.start,
                    end: b.end(),
                    insns: b.insns.len(),
                    succs: f.successors(b.start),
                })
                .collect(),
        )
    }

    /// Instructions of one block in address order, paged.
    #[must_use]
    pub fn block_insns(
        &self,
        func_entry: u64,
        block_start: u64,
        offset: usize,
        limit: usize,
    ) -> Option<Vec<Insn>> {
        let b = self.functions.get(&func_entry)?.blocks.get(&block_start)?;
        Some(page_slice(&b.insns, offset, limit))
    }

    /// Xrefs of one kind (or all when `kind` is `None`), paged.
    #[must_use]
    pub fn xrefs_page(&self, kind: Option<XrefKind>, offset: usize, limit: usize) -> Vec<Xref> {
        let cap = clip_limit(limit);
        match kind {
            Some(k) => self
                .xrefs
                .iter()
                .copied()
                .filter(|x| x.kind == k)
                .skip(offset)
                .take(cap)
                .collect(),
            None => self.xrefs.iter().copied().skip(offset).take(cap).collect(),
        }
    }

    /// Positions into [`xrefs`](Self::xrefs) sorted by (`to`, `from`,
    /// `kind`), built once on first use.
    ///
    /// Repeated `to` queries and slices share this one build plus a binary
    /// search each instead of paying a linear scan per request.
    fn to_index(&self) -> &[u32] {
        self.to_index.get_or_init(|| {
            let mut idx: Vec<u32> = (0..self.xrefs.len()).map(|i| i as u32).collect();
            idx.sort_by_key(|&i| {
                let x = &self.xrefs[i as usize];
                (x.to, x.from, x.kind)
            });
            idx
        })
    }

    /// Half-open span of [`xrefs`](Self::xrefs) with `from == addr`, via
    /// binary search (rows are sorted `(from, kind, to)`).
    fn span_from(&self, addr: u64) -> (usize, usize) {
        let lo = self.xrefs.partition_point(|x| x.from < addr);
        let hi = self.xrefs.partition_point(|x| x.from <= addr);
        (lo, hi)
    }

    /// Half-open span of `idx` (see [`to_index`](Self::to_index)) whose rows
    /// point at `addr`.
    fn span_to(&self, idx: &[u32], addr: u64) -> (usize, usize) {
        let lo = idx.partition_point(|&i| self.xrefs[i as usize].to < addr);
        let hi = idx.partition_point(|&i| self.xrefs[i as usize].to <= addr);
        (lo, hi)
    }

    /// Xrefs pointing at `addr`, in `(from, kind)` order.
    ///
    /// Binary-searches the `to_index` span instead of
    /// scanning: for a fixed `to` the index order is `(from, kind)`, the
    /// same rows the old linear filter returned.
    #[must_use]
    pub fn xrefs_to(&self, addr: u64) -> Vec<Xref> {
        let idx = self.to_index();
        let (lo, hi) = self.span_to(idx, addr);
        idx[lo..hi]
            .iter()
            .map(|&i| self.xrefs[i as usize])
            .collect()
    }

    /// Xrefs originating at `addr`, in `(kind, to)` order.
    ///
    /// Binary-searches the `(from, kind, to)`-sorted rows instead of
    /// scanning; the span keeps storage order, as before.
    #[must_use]
    pub fn xrefs_from(&self, addr: u64) -> Vec<Xref> {
        let (lo, hi) = self.span_from(addr);
        self.xrefs[lo..hi].to_vec()
    }

    /// Xrefs matching the endpoint/kind filters with the pre-page count, in
    /// one pass.
    ///
    /// Rows come in storage order, as the old filter-then-page path
    /// reported: a `from` filter narrows to one binary-searched span, the
    /// unfiltered case scans, and a `to`-only filter walks the `to_index`
    /// span when it is already built (same row
    /// order for a fixed `to`) but falls back to one linear scan while it
    /// is cold — a single request does one lookup, which a scan answers
    /// faster than building the index, while slices and repeated lookups
    /// amortize the build. `limit` clips to [`crate::protocol::MAX_ROWS`]; an `offset` past
    /// the end yields an empty page with the exact count.
    #[must_use]
    pub fn xrefs_matching_page(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<Xref>) {
        let cap = clip_limit(limit);
        if let Some(f) = from {
            let (lo, hi) = self.span_from(f);
            return count_and_page(
                self.xrefs[lo..hi]
                    .iter()
                    .copied()
                    .filter(move |x| to.is_none_or(|t| x.to == t))
                    .filter(move |x| kind.is_none_or(|k| x.kind == k)),
                offset,
                cap,
            );
        }
        if let Some(t) = to {
            if let Some(idx) = self.to_index.get() {
                let (lo, hi) = self.span_to(idx, t);
                return count_and_page(
                    idx[lo..hi]
                        .iter()
                        .map(|&i| self.xrefs[i as usize])
                        .filter(move |x| kind.is_none_or(|k| x.kind == k)),
                    offset,
                    cap,
                );
            }
            return count_and_page(
                self.xrefs
                    .iter()
                    .copied()
                    .filter(|x| x.to == t)
                    .filter(move |x| kind.is_none_or(|k| x.kind == k)),
                offset,
                cap,
            );
        }
        count_and_page(
            self.xrefs
                .iter()
                .copied()
                .filter(move |x| kind.is_none_or(|k| x.kind == k)),
            offset,
            cap,
        )
    }

    /// Diagnostics filtered by kind and containing function, ordered by
    /// (`kind`, `addr`).
    ///
    /// Filtering precedes paging: callers page this exact set, so the
    /// reported total is the filtered count. `func` is an already-snapped
    /// function entry; sites whose
    /// [`Analysis::containing_function`] differs are dropped. Storage
    /// keeps `(addr, kind)` order; this re-sorts by `(kind, addr)` per
    /// the protocol-1 contract.
    #[must_use]
    pub fn diagnostics_matching(
        &self,
        kind: Option<DiagnosticKind>,
        func: Option<u64>,
    ) -> Vec<Diagnostic> {
        let mut out: Vec<Diagnostic> = self
            .diagnostics
            .records
            .iter()
            .copied()
            .filter(|d| kind.is_none_or(|k| d.kind == k))
            .filter(|d| func.is_none_or(|e| self.containing_function(d.addr) == Some(e)))
            .collect();
        out.sort_by_key(|d| (d.kind, d.addr));
        out
    }

    /// Extracted strings ordered by address, paged.
    ///
    /// Shows every hit, including executable-memory noise;
    /// [`Analysis::strings_page_filtered`] is the default-view query behind
    /// the CLI/MCP `strings` command.
    #[must_use]
    pub fn strings_page(&self, offset: usize, limit: usize) -> Vec<StringHit> {
        page_slice(&self.strings, offset, limit)
    }

    /// Extracted strings ordered by address, filtered then paged.
    ///
    /// Strings in executable memory (code bytes decoded as text) are hidden
    /// unless the query opts back in with [`StringsFilter::include_code`]
    /// or narrows with `section`/`pattern` — an explicit search sees
    /// everything. `section` is an exact name match, `min_len` counts
    /// characters, and `pattern` is a case-sensitive substring unless
    /// `regex:`-prefixed (see [`strings::matches_pattern`]).
    /// Filtering happens before paging so `start`/`limit` apply to dense
    /// matching rows.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `pattern` is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings_page_filtered(&self, filter: &StringsFilter) -> Result<Vec<StringHit>> {
        filter_string_hits(&self.strings, filter)
    }

    /// Exact count of [`Analysis::strings_page_filtered`] matches, before
    /// paging. Lets agents learn the string count without paging to the
    /// end; the envelope reports this as `total`.
    ///
    /// # Errors
    /// Same as [`Analysis::strings_page_filtered`].
    pub fn strings_count_filtered(&self, filter: &StringsFilter) -> Result<usize> {
        count_string_hits(&self.strings, filter)
    }

    /// Decoded-view strings: re-extract over an in-memory decoded copy.
    ///
    /// Each segment's bytes are transformed with `decode` (see
    /// [`strings::DecodeSpec`]), then extracted and section-tagged exactly
    /// like [`analyze`], so single-byte XOR/add/rot- and rolling
    /// multi-byte XOR-obfuscated text shows up with its original offsets
    /// and virtual addresses. [`strings::DecodeSpec::Base64`] instead
    /// detects base64 blobs per segment (see [`strings::extract_base64`])
    /// and reports their plaintext. The same [`StringsFilter`] semantics
    /// apply to the decoded rows (a `pattern` matches decoded text).
    /// Strictly read-only: the binary and the sidecar are never written.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `pattern` is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings_decoded_view(
        &self,
        bin: &LoadedBinary,
        filter: &StringsFilter,
        decode: strings::DecodeSpec,
    ) -> Result<Vec<StringHit>> {
        let hits = decoded_string_hits(bin, decode);
        filter_string_hits(&hits, filter)
    }

    /// Exact count of [`Analysis::strings_decoded_view`] matches.
    ///
    /// # Errors
    /// Same as [`Analysis::strings_decoded_view`].
    pub fn strings_decoded_count(
        &self,
        bin: &LoadedBinary,
        filter: &StringsFilter,
        decode: strings::DecodeSpec,
    ) -> Result<usize> {
        let hits = decoded_string_hits(bin, decode);
        count_string_hits(&hits, filter)
    }
}

/// Decoded-view hits over a per-segment decoded copy, section-tagged
/// exactly like [`analyze`].
///
/// Free of `self` (only the binary matters), so the loader-only open
/// serves `strings --decode` without a decoded analysis; the count and
/// the page agree on the underlying rows via the shared filter helpers.
pub(crate) fn decoded_string_hits(
    bin: &LoadedBinary,
    decode: strings::DecodeSpec,
) -> Vec<StringHit> {
    let mut hits: Vec<StringHit> = Vec::new();
    for seg in &bin.segments {
        // Base64 is detection, not a byte transform: scan the raw
        // segment for blobs instead of decoding a transformed copy.
        if matches!(decode, strings::DecodeSpec::Base64) {
            for mut h in strings::extract_base64(
                &seg.data,
                strings::DEFAULT_MIN_LEN,
                strings::DEFAULT_MAX_HITS,
                Some(seg.vaddr),
            ) {
                let (section, executable) = locate_hit(&bin.sections, seg, h.vaddr);
                h.section = section;
                h.executable = executable;
                hits.push(h);
            }
            continue;
        }
        let decoded = decode.apply(&seg.data);
        for mut h in strings::extract(
            &decoded,
            strings::DEFAULT_MIN_LEN,
            strings::DEFAULT_MAX_HITS,
            Some(seg.vaddr),
        ) {
            // Same tagging as `analyze`: sections win, raw blobs and
            // unmapped hits inherit the segment's flags.
            let (section, executable) = locate_hit(&bin.sections, seg, h.vaddr);
            h.section = section;
            h.executable = executable;
            hits.push(h);
        }
    }
    hits.sort_by_key(|h| h.vaddr.unwrap_or(u64::MAX));
    hits
}

/// Filter stored or decoded-view string hits, then page.
///
/// Shared by [`Analysis::strings_page_filtered`] and
/// [`Analysis::strings_decoded_view`] (plus the loader-only open, which
/// filters stored snapshot rows without a decoded analysis) so the
/// `strings --decode` view keeps the default-view semantics
/// (executable-memory hiding, lazy pattern compile, filter-before-page).
///
/// # Errors
/// [`Error::Invalid`] when `filter.pattern` is overlong or a `regex:`
/// expression fails to compile.
pub(crate) fn filter_string_hits(
    hits: &[StringHit],
    filter: &StringsFilter,
) -> Result<Vec<StringHit>> {
    let show_code = filter.include_code || filter.section.is_some() || filter.pattern.is_some();
    // Compiled once, lazily at the first row reaching pattern evaluation:
    // a malformed/overlong pattern errors only when a row survives the
    // earlier filters, and costs zero compilations otherwise.
    let mut matcher: Option<strings::PatternMatcher<'_>> = None;
    let cap = clip_limit(filter.limit);
    let start = filter.start;
    let mut out: Vec<StringHit> = Vec::new();
    let mut matched: usize = 0;
    for h in hits {
        if h.executable && !show_code {
            continue;
        }
        if let Some(sec) = &filter.section
            && h.section.as_deref() != Some(sec.as_str())
        {
            continue;
        }
        if let Some(min) = filter.min_len
            && h.value.chars().count() < min
        {
            continue;
        }
        if let Some(pat) = &filter.pattern {
            if matcher.is_none() {
                matcher = Some(strings::PatternMatcher::compile(pat)?);
            }
            let Some(m) = matcher.as_ref() else {
                continue;
            };
            if !m.is_match(&h.value) {
                continue;
            }
        }
        // Storage-order match at dense index `matched`; clone only the
        // selected page. Comparisons stay split (`matched >= start` plus
        // `out.len() < cap`) so `start + cap` can never overflow.
        if matched >= start && out.len() < cap {
            out.push(h.clone());
        }
        matched += 1;
        // No future row can fail once the matcher outcome is settled, so
        // a filled page ends the scan. With an uncompiled pattern the
        // outcome is unset (no eligible row seen yet), and the scan must
        // continue: this keeps zero-limit/beyond-end error semantics
        // identical to the old collect-all pass.
        if out.len() >= cap && (filter.pattern.is_none() || matcher.is_some()) {
            break;
        }
    }
    Ok(out)
}

/// Exact count of [`filter_string_hits`] matches, before paging.
///
/// Mirrors the filter loop row-for-row (executable-memory hiding, section,
/// length, lazy pattern compile) without the page cap or the filled-page
/// early exit, so the count and the page agree on the match set and on
/// pattern error semantics.
///
/// # Errors
/// [`Error::Invalid`] when `filter.pattern` is overlong or a `regex:`
/// expression fails to compile.
pub(crate) fn count_string_hits(hits: &[StringHit], filter: &StringsFilter) -> Result<usize> {
    let show_code = filter.include_code || filter.section.is_some() || filter.pattern.is_some();
    // Compiled once, lazily at the first row reaching pattern evaluation:
    // a malformed/overlong pattern errors only when a row survives the
    // earlier filters, matching `filter_string_hits`.
    let mut matcher: Option<strings::PatternMatcher<'_>> = None;
    let mut matched: usize = 0;
    for h in hits {
        if h.executable && !show_code {
            continue;
        }
        if let Some(sec) = &filter.section
            && h.section.as_deref() != Some(sec.as_str())
        {
            continue;
        }
        if let Some(min) = filter.min_len
            && h.value.chars().count() < min
        {
            continue;
        }
        if let Some(pat) = &filter.pattern {
            if matcher.is_none() {
                matcher = Some(strings::PatternMatcher::compile(pat)?);
            }
            let Some(m) = matcher.as_ref() else {
                continue;
            };
            if !m.is_match(&h.value) {
                continue;
            }
        }
        matched += 1;
    }
    Ok(matched)
}

/// Control-flow effect of one instruction, from its M3 lift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Seq,
    Branch { target: Option<u64> },
    CBranch { target: Option<u64> },
    Call { target: Option<u64> },
    Ret,
}

impl Flow {
    fn ends_block(self) -> bool {
        !matches!(self, Self::Seq)
    }
}

/// Control-flow effect of one instruction, without lifting (see
/// [`crate::decode::disasm::control_flow`]). Matches the decode-layer classifier
/// restricted to the control ops;
/// hot paths call this instead of lifting per instruction to skip the
/// IR allocation and the full mnemonic-table walk.
fn flow_of(arch: Arch, insn: &Insn) -> Flow {
    match control_flow(arch, insn) {
        Some(ControlFlow::Branch(target)) => Flow::Branch { target },
        Some(ControlFlow::CBranch(target)) => Flow::CBranch { target },
        Some(ControlFlow::Call(target)) => Flow::Call { target },
        Some(ControlFlow::Return) => Flow::Ret,
        _ => Flow::Seq,
    }
}

/// Control instruction of `block`: the last row, except on MIPS32 where a
/// block ends with its branch's delay slot (see Pass B), so the branch —
/// second-to-last — carries the control flow. A trailing sequential row
/// that is not a delay slot has a sequential predecessor as well, so the
/// fallback reads the same flow there.
fn block_control(arch: Arch, block: &BasicBlock) -> Option<&Insn> {
    let last = block.insns.last()?;
    if arch == Arch::Mips32 && block.insns.len() >= 2 && control_flow(arch, last).is_none() {
        block.insns.get(block.insns.len() - 2)
    } else {
        Some(last)
    }
}

/// Whether `name` is a known-noreturn import: `exit`, `abort`, `_exit`,
/// `__assert_fail`, `__stack_chk_fail`, `ExitProcess`, and similar across
/// glibc, msvcrt, kernel32, and libSystem.
///
/// Exact names only, plus one stripped leading underscore for the Mach-O
/// `_`-prefix convention (`_exit` calls `exit`, `___stack_chk_fail` calls
/// `__stack_chk_fail`). Substrings never match: `myexit` is not `exit`.
fn is_noreturn_import(name: &str) -> bool {
    const NORETURN: &[&str] = &[
        "exit",
        "_exit",
        "_Exit",
        "abort",
        "quick_exit",
        "longjmp",
        "siglongjmp",
        "pthread_exit",
        "exit_group",
        "__assert_fail",
        "__assert_rtn",
        "__stack_chk_fail",
        "__fortify_fail",
        "_Unwind_Resume",
        "__cxa_throw",
        "__cxa_rethrow",
        "ExitProcess",
        "ExitThread",
        "TerminateProcess",
        "TerminateThread",
        "FatalExit",
        "os_fatal",
    ];
    if NORETURN.contains(&name) {
        return true;
    }
    name.strip_prefix('_')
        .is_some_and(|rest| NORETURN.contains(&rest))
}

/// Noreturn plan: which functions never return and which call
/// fall-throughs to cut (see [`plan_noreturn`]).
struct NoreturnPlan {
    /// Entries with no return-reachable exit.
    noreturn: BTreeSet<u64>,
    /// `(func, block)` call sites whose fall-through edge is cut.
    cuts: BTreeSet<(u64, u64)>,
}

/// Shared context for [`end_facts`]: the noreturn set under
/// consideration plus the maps that resolve exits.
struct EndCtx<'a> {
    noreturn: &'a BTreeSet<u64>,
    owner: &'a dyn Fn(u64) -> Option<u64>,
    code: &'a BTreeSet<u64>,
    apply_cuts: bool,
}

/// Successors of one block end under a noreturn set.
///
/// `blocks` is the containing function's block map; `last` is its last
/// instruction ending at `end` with `flow`. Returns `(succs, cut,
/// poison)`: `succs` holds the in-function block starts control may
/// reach next; `cut` marks a call whose fall-through is severed (its
/// target never returns); `poison` marks a possible return or an exit
/// through unknown code (a `Return`, an unresolved jump, a truncated
/// path, or a jump out to a function that may return).
///
/// Unknown exits poison rather than diverge: only positive evidence (a
/// noreturn call or a tail jump to a noreturn function) ends a path
/// silently. `apply_cuts` selects the cut graph (`true`) or the uncut
/// graph (`false`, for delta pruning); poison is reported either way.
fn end_facts(
    blocks: &BTreeMap<u64, BasicBlock>,
    last: &Insn,
    end: u64,
    flow: Flow,
    ctx: &EndCtx,
) -> (Vec<u64>, bool, bool) {
    match flow {
        Flow::Ret => (Vec::new(), false, true),
        Flow::Seq => {
            if blocks.contains_key(&end) {
                (vec![end], false, false)
            } else {
                (Vec::new(), false, true)
            }
        }
        Flow::Branch { target: None } => (Vec::new(), false, true),
        Flow::Branch { target: Some(t) } => {
            if blocks.contains_key(&t) {
                (vec![t], false, false)
            } else if ctx.code.contains(&t)
                && (ctx.owner)(t).is_some_and(|g| ctx.noreturn.contains(&g))
            {
                (Vec::new(), false, false)
            } else {
                (Vec::new(), false, true)
            }
        }
        Flow::CBranch { target } => {
            let mut succs = Vec::new();
            let mut poison = false;
            match target {
                Some(t) if blocks.contains_key(&t) => succs.push(t),
                Some(t)
                    if ctx.code.contains(&t)
                        && (ctx.owner)(t).is_some_and(|g| ctx.noreturn.contains(&g)) => {}
                _ => poison = true,
            }
            if blocks.contains_key(&end) {
                succs.push(end);
            } else {
                poison = true;
            }
            (succs, false, poison)
        }
        Flow::Call { target } => {
            let import_nr = last.import.as_deref().is_some_and(is_noreturn_import);
            let callee = target.filter(|t| ctx.code.contains(t)).and_then(ctx.owner);
            let cut = import_nr || callee.is_some_and(|g| ctx.noreturn.contains(&g));
            if cut && ctx.apply_cuts {
                (Vec::new(), true, false)
            } else if blocks.contains_key(&end) {
                (vec![end], cut, false)
            } else {
                (Vec::new(), cut, true)
            }
        }
    }
}

/// Blocks reachable from the entry over `func`'s blocks, following
/// [`end_facts`] successors plus `inferred` edges with or without
/// noreturn cuts, and whether any reached block end poisons (a possible
/// return or unknown exit; the prune pass ignores the flag).
fn walk_function(
    func: &Function,
    flows: &BTreeMap<(u64, u64), Flow>,
    inferred: &BTreeMap<u64, Vec<u64>>,
    noreturn: &BTreeSet<u64>,
    owner: &dyn Fn(u64) -> Option<u64>,
    code: &BTreeSet<u64>,
    apply_cuts: bool,
) -> (BTreeSet<u64>, bool) {
    let ctx = EndCtx {
        noreturn,
        owner,
        code,
        apply_cuts,
    };
    let mut seen = BTreeSet::new();
    let mut poison = false;
    let mut stack = vec![func.entry];
    while let Some(b) = stack.pop() {
        if !seen.insert(b) {
            continue;
        }
        let Some(block) = func.blocks.get(&b) else {
            continue;
        };
        let Some(last) = block.insns.last() else {
            continue;
        };
        let flow = flows[&(func.entry, b)];
        let (mut succs, _cut, poisoned) = end_facts(&func.blocks, last, block.end(), flow, &ctx);
        poison |= poisoned;
        if let Some(extra) = inferred.get(&b) {
            succs.extend(extra.iter().copied());
        }
        stack.extend(succs.into_iter().filter(|s| !seen.contains(s)));
    }
    (seen, poison)
}

/// Inferred block edges per function: entry to `from_block` to targets.
///
/// Shared by [`plan_noreturn`] and delta pruning so both follow the same
/// same-function resolutions.
fn inferred_map(functions: &BTreeMap<u64, Function>) -> BTreeMap<u64, BTreeMap<u64, Vec<u64>>> {
    let mut map: BTreeMap<u64, BTreeMap<u64, Vec<u64>>> = BTreeMap::new();
    for (e, f) in functions {
        for (a, b) in f.inferred_edges() {
            map.entry(*e).or_default().entry(a).or_default().push(b);
        }
    }
    map
}

/// Find functions that never return and the call fall-throughs to cut.
///
/// A function is noreturn when no path from its entry reaches a return
/// or an unknown exit; every terminating path instead ends in a call to
/// a noreturn target or a tail jump to one. `seeds` are import-stub
/// entries for known-noreturn imports (`exit@plt` and friends); direct
/// callers and tail jumps propagate to a fixpoint bounded by
/// [`MAX_NORETURN_ROUNDS`]. Anything unproven stays returning: a cut is
/// only ever added on positive evidence.
///
/// `flows` carries each block's end flow: stored walker flows in
/// [`analyze`], fresh lifts in [`rebuild`]. Both run this over the same
/// block ends, so fresh and cached analyses flag identically: pruning
/// only drops blocks no cut-graph path reaches, and verdicts only
/// consult cut-graph-reachable blocks.
fn plan_noreturn(
    functions: &BTreeMap<u64, Function>,
    flows: &BTreeMap<(u64, u64), Flow>,
    seeds: &BTreeSet<u64>,
) -> NoreturnPlan {
    let entries: Vec<u64> = functions.keys().copied().collect();
    let owner = |va: u64| function_owner(&entries, va);
    let code: BTreeSet<u64> = functions
        .values()
        .flat_map(|f| f.blocks.keys().copied())
        .collect();
    let inferred = inferred_map(functions);
    // Reverse callgraph for dirty propagation: callee to callers. Only
    // direct-target calls matter here; import-noreturn sites are static.
    let mut callers: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for (e, f) in functions {
        for (b, block) in &f.blocks {
            if !matches!(flows[&(*e, *b)], Flow::Call { .. }) {
                continue;
            }
            let target = block.insns.last().and_then(|i| i.branch_target);
            if let Some(t) = target.filter(|t| code.contains(t))
                && let Some(g) = owner(t)
            {
                callers.entry(g).or_default().insert(*e);
            }
        }
    }
    let mut noreturn: BTreeSet<u64> = seeds
        .iter()
        .copied()
        .filter(|e| functions.contains_key(e))
        .collect();
    let mut dirty: BTreeSet<u64> = functions.keys().copied().collect();
    for _ in 0..MAX_NORETURN_ROUNDS {
        let mut fresh = Vec::new();
        for &e in &dirty {
            if noreturn.contains(&e) {
                continue;
            }
            let f = &functions[&e];
            let empty: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            let inf = inferred.get(&e).unwrap_or(&empty);
            let (_, poison) = walk_function(f, flows, inf, &noreturn, &owner, &code, true);
            if !poison {
                fresh.push(e);
            }
        }
        if fresh.is_empty() {
            break;
        }
        dirty.clear();
        for e in fresh {
            noreturn.insert(e);
            if let Some(cs) = callers.get(&e) {
                dirty.extend(cs.iter().copied());
            }
        }
    }
    let ctx = EndCtx {
        noreturn: &noreturn,
        owner: &owner,
        code: &code,
        apply_cuts: true,
    };
    let mut cuts = BTreeSet::new();
    for (e, f) in functions {
        for (b, block) in &f.blocks {
            let Some(last) = block.insns.last() else {
                continue;
            };
            let (_, cut, _) = end_facts(&f.blocks, last, block.end(), flows[&(*e, *b)], &ctx);
            if cut {
                cuts.insert((*e, *b));
            }
        }
    }
    NoreturnPlan { noreturn, cuts }
}

/// Resolve a string hit's section name and executability.
///
/// The first section containing `vaddr` wins; hits outside every section
/// (raw blobs, which have no table) inherit their segment's flags, and
/// unmapped hits fail open as non-executable data.
fn locate_hit(sections: &[Section], seg: &Segment, vaddr: Option<u64>) -> (Option<String>, bool) {
    let Some(va) = vaddr else {
        return (None, false);
    };
    if let Some(sec) = sections
        .iter()
        .find(|s| va >= s.vaddr && va.wrapping_sub(s.vaddr) < s.size)
    {
        return (Some(sec.name.clone()), sec.executable);
    }
    (None, seg.executable)
}

/// Addressable view over loaded segments.
struct AddrSpace<'a> {
    exec: Vec<&'a Segment>,
    all: Vec<&'a Segment>,
    hints: &'a ArmHints,
}

impl<'a> AddrSpace<'a> {
    fn new(bin: &'a LoadedBinary) -> Self {
        let mut exec: Vec<&Segment> = bin.segments.iter().filter(|s| s.executable).collect();
        exec.sort_by_key(|s| s.vaddr);
        let mut all: Vec<&Segment> = bin.segments.iter().collect();
        all.sort_by_key(|s| s.vaddr);
        Self {
            exec,
            all,
            hints: &bin.arm_hints,
        }
    }

    fn seg_at(segs: &[&'a Segment], va: u64) -> Option<&'a Segment> {
        let idx = segs.partition_point(|s| s.vaddr <= va);
        segs.get(idx.checked_sub(1)?)
            .filter(|s| va.wrapping_sub(s.vaddr) < s.mem_size)
            .copied()
    }

    /// File-backed bytes at `va` within an executable segment, if any.
    fn code_bytes(&self, va: u64) -> Option<&'a [u8]> {
        let seg = Self::seg_at(&self.exec, va)?;
        let off = va.wrapping_sub(seg.vaddr) as usize;
        seg.data.get(off..)
    }

    /// Exactly `len` file-backed bytes at `va` within a single segment, if
    /// any.
    ///
    /// Data slots live outside executable segments, so unlike
    /// [`AddrSpace::code_bytes`] every segment is eligible; unlike
    /// `bytes_at` this never zero-pads. BSS/zero-fill tails, truncated
    /// tables, and cross-segment spans report `None` so the single-slot
    /// resolver rejects them instead of reading phantom bytes.
    fn file_bytes_at(&self, va: u64, len: usize) -> Option<&'a [u8]> {
        for seg in &self.all {
            let Some(off) = va.checked_sub(seg.vaddr) else {
                continue;
            };
            let Ok(off) = usize::try_from(off) else {
                continue;
            };
            let Some(end) = off.checked_add(len) else {
                continue;
            };
            if end <= seg.data.len() {
                return seg.data.get(off..end);
            }
        }
        None
    }

    /// Whether `va` lies in any loaded segment (backed or zero-fill).
    fn contains(&self, va: u64) -> bool {
        Self::seg_at(&self.all, va).is_some()
    }

    fn first_exec_base(&self) -> Option<u64> {
        self.exec.iter().map(|s| s.vaddr).min()
    }
}

/// Decode the single instruction at `va`.
///
/// Returns `None` when `va` has no executable bytes or they do not decode;
/// undecodable bytes end that path, they are not an error. Decodes only the
/// first instruction via [`crate::decode::disasm::disasm_first`]: trailing bytes
/// cannot change the first decode, so no shrink-and-retry window over the
/// whole executable tail is needed.
fn decode_one(arch: Arch, space: &AddrSpace, va: u64) -> Result<Option<Insn>> {
    let bytes = match space.code_bytes(va) {
        Some(b) if !b.is_empty() => b,
        _ => return Ok(None),
    };
    match crate::decode::disasm::disasm_first(arch, bytes, va) {
        Ok(v) => Ok(v),
        Err(Error::Invalid(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

struct Decoded {
    insn: Insn,
    flow: Flow,
    /// Disassembler target this address decoded with: the project arch,
    /// a Thumb-mode ARM seed, a mode-switch edge target, or a user seed's
    /// explicit [`SeedMode`] propagated along its walk.
    arch: Arch,
}

/// Normalize a seed address for `arch`, clearing the ARM Thumb
/// interworking bit.
///
/// On ARM ELF, `e_entry` and `STT_FUNC` values carry bit 0 set for Thumb
/// functions, but ARM containers decode as [`Arch::Arm32`]: an odd seed
/// would read misaligned garbage. Returns the (possibly masked) address
/// plus whether the bit was set; [`arm_seed`] turns a set bit into a
/// Thumb-mode seed.
fn normalize_arm_seed(arch: Arch, addr: u64) -> (u64, bool) {
    if arch == Arch::Arm32 && addr & 1 == 1 {
        (addr & !1, true)
    } else {
        (addr, false)
    }
}

/// Whether `va` lies in one of the sorted `(start, end)` mapping `ranges`.
fn range_contains(ranges: &[(u64, u64)], va: u64) -> bool {
    let idx = ranges.partition_point(|(start, _)| *start <= va);
    idx.checked_sub(1).is_some_and(|i| va < ranges[i].1)
}

/// Canonical address plus decode mode for one ARM seed.
///
/// The Thumb bit (bit 0), a loader Thumb-function mark, or a `$t`
/// mapping range selects [`Arch::Thumb`]; anything else keeps the project
/// arch. Non-ARM projects pass through unchanged.
fn arm_seed(bin: &LoadedBinary, addr: u64) -> (u64, Arch) {
    if bin.arch != Arch::Arm32 {
        return (addr, bin.arch);
    }
    let (canon, bit) = normalize_arm_seed(bin.arch, addr);
    let thumb = bit
        || bin.arm_hints.thumb_seeds.binary_search(&canon).is_ok()
        || range_contains(&bin.arm_hints.thumb_ranges, canon);
    (canon, if thumb { Arch::Thumb } else { bin.arch })
}

/// Mode of the mapping range starting exactly at `va`, if any.
///
/// Linear fallthrough never changes mode (see [`Walker::run`]): when the
/// next address opens a range of the other mode, that range has its own
/// seed and the path stops here instead of decoding Thumb bytes as ARM
/// (or vice versa).
fn range_start_mode(hints: &ArmHints, va: u64) -> Option<Arch> {
    if hints
        .thumb_ranges
        .binary_search_by_key(&va, |(start, _)| *start)
        .is_ok()
    {
        Some(Arch::Thumb)
    } else if hints
        .arm_ranges
        .binary_search_by_key(&va, |(start, _)| *start)
        .is_ok()
    {
        Some(Arch::Arm32)
    } else {
        None
    }
}

/// Aligned pointer-scan seeds: pointer-sized values in non-executable
/// data landing on decodable executable code.
///
/// Scans every non-executable segment at VA-aligned pointer strides (8
/// bytes on 64-bit targets, 4 otherwise), reading little-endian values.
/// A value seeds only when it lies in executable file-backed bytes that
/// decode via [`crate::decode::disasm::disasm_first`]. Zeroes, unmapped targets,
/// and undecodable targets are skipped, never guessed. Output is sorted,
/// deduplicated, and stops at [`MAX_POINTER_SEEDS`].
///
/// Lower confidence than table-derived seeds (vtables and callback tables
/// share the shape with stray pointers), so callers gate it behind
/// [`AnalyzeOptions::pointer_scan`].
fn pointer_seeds(space: &AddrSpace, bin: &LoadedBinary) -> Vec<(u64, Arch)> {
    let ptr: usize = match bin.arch {
        Arch::X86_64 | Arch::Aarch64 | Arch::Riscv64 | Arch::Ppc64 => 8,
        _ => 4,
    };
    let mut out: Vec<(u64, Arch)> = Vec::new();
    for seg in &space.all {
        if seg.executable || seg.data.is_empty() {
            continue;
        }
        let misalign = (seg.vaddr % ptr as u64) as usize;
        let mut off = if misalign == 0 { 0 } else { ptr - misalign };
        while off.saturating_add(ptr) <= seg.data.len() {
            if out.len() >= MAX_POINTER_SEEDS {
                break;
            }
            let raw = &seg.data[off..off + ptr];
            let target: u64 = if ptr == 8 {
                u64::from_le_bytes(raw.try_into().unwrap_or([0; 8]))
            } else {
                u64::from(u32::from_le_bytes(raw.try_into().unwrap_or([0; 4])))
            };
            off += ptr;
            if target == 0 {
                continue;
            }
            // A set Thumb bit selects Thumb decode first (ARM vtables hold
            // odd function pointers); anything else decodes as the project
            // arch. The first mode that decodes wins.
            let (canon, bit) = normalize_arm_seed(bin.arch, target);
            if canon == 0 {
                continue;
            }
            let modes: &[Arch] = if bit {
                &[Arch::Thumb, Arch::Arm32]
            } else {
                &[bin.arch]
            };
            let Some(bytes) = space.code_bytes(canon) else {
                continue;
            };
            for mode in modes {
                if matches!(
                    crate::decode::disasm::disasm_first(*mode, bytes, canon),
                    Ok(Some(_))
                ) {
                    out.push((canon, *mode));
                    break;
                }
            }
        }
        if out.len() >= MAX_POINTER_SEEDS {
            break;
        }
    }
    out.sort_by_key(|(a, _)| *a);
    out.dedup();
    out.truncate(MAX_POINTER_SEEDS);
    out
}

// Mach-O header symbols mark the mach_header, not code.
const MACHO_HEADER_SYMBOLS: &[&str] = &[
    "__mh_execute_header",
    "__mh_dylib_header",
    "__mh_bundle_header",
    "__mh_dylinker_header",
    "__mh_object_header",
    "__mh_preload_header",
];

/// Seed addresses from the entry point, exports, symbol-table entries,
/// ARM mapping ranges, Mach-O stub entries, `.pdata`/`TLS`/init/
/// `LC_FUNCTION_STARTS` tables, and optional pointer-scan hits resolving
/// to executable code, plus user seeds from `define-func`. When none
/// exists (raw blobs, stripped objects), the first executable byte seeds
/// analysis so some function is always found.
///
/// Every seed carries its decode mode: the project arch, or Thumb on
/// 32-bit ARM when the seed's Thumb bit is set, a loader Thumb-function
/// mark names it, or a `$t` mapping range covers it (see [`arm_seed`]).
/// Mapping range starts seed their own mode so interworking boundaries
/// decode correctly even when nothing calls them. Same-address seeds
/// under different arches both queue; the walk decodes first-wins from a
/// stably address-sorted stack, so an explicit user mode wins over the
/// project-arch seed.
///
/// User seeds carry an explicit [`SeedMode`] instead: `Thumb` decodes as
/// Thumb (bit cleared), `Arm` masks to ARM. Modes only apply on 32-bit
/// ARM; elsewhere the project arch decodes (the project boundary rejects
/// modes there, so this is a backstop for direct API use, never a silent
/// success).
///
/// Table seeds (`.pdata` starts, TLS callbacks, ELF init/fini,
/// `LC_FUNCTION_STARTS`) are authoritative and always on; pointer-scan
/// hits join only when `options.pointer_scan` holds.
fn authoritative_seeds(
    space: &AddrSpace,
    bin: &LoadedBinary,
    user: &[UserSeed],
    options: AnalyzeOptions,
) -> (Vec<(u64, Arch)>, Vec<Diagnostic>) {
    let mut seeds: Vec<(u64, Arch)> = Vec::new();
    let push = |seeds: &mut Vec<(u64, Arch)>, addr: u64, arch: Arch| {
        if seeds.len() < MAX_SEEDS && space.code_bytes(addr).is_some() {
            seeds.push((addr, arch));
        }
    };
    if let Some(entry) = bin.entry {
        let (addr, mode) = arm_seed(bin, entry);
        push(&mut seeds, addr, mode);
    }
    for exp in &bin.exports {
        if bin.format == BinaryFormat::MachO && MACHO_HEADER_SYMBOLS.contains(&exp.name.as_str()) {
            continue;
        }
        if let Some(addr) = exp.address {
            let (addr, mode) = arm_seed(bin, addr);
            push(&mut seeds, addr, mode);
        }
    }
    // Symbol-table code addresses (locals included): the only seed path
    // for static functions nothing calls. Loader-canonical already
    // (Thumb bit cleared); the mode still comes from the bit and the
    // loader's Thumb-function marks (see `arm_seed`).
    for sym in &bin.symbols {
        if bin.format == BinaryFormat::MachO && MACHO_HEADER_SYMBOLS.contains(&sym.name.as_str()) {
            continue;
        }
        let (addr, mode) = arm_seed(bin, sym.address);
        push(&mut seeds, addr, mode);
    }
    // Mapping ranges: each region start seeds its own mode.
    for (start, _) in &bin.arm_hints.thumb_ranges {
        push(&mut seeds, *start, Arch::Thumb);
    }
    for (start, _) in &bin.arm_hints.arm_ranges {
        push(&mut seeds, *start, bin.arch);
    }
    // PE `.pdata` starts: exact starts for every non-leaf function.
    for (start, _) in &bin.pdata_funcs {
        let (addr, mode) = arm_seed(bin, *start);
        push(&mut seeds, addr, mode);
    }
    // PE TLS callbacks: malware anti-debug entry points.
    for addr in &bin.tls_callbacks {
        let (addr, mode) = arm_seed(bin, *addr);
        push(&mut seeds, addr, mode);
    }
    // ELF init/fini addresses: constructors and destructors nothing calls.
    for addr in &bin.init_funcs {
        let (addr, mode) = arm_seed(bin, *addr);
        push(&mut seeds, addr, mode);
    }
    // Mach-O `LC_FUNCTION_STARTS`: exact starts off the `__TEXT` base.
    for addr in &bin.func_starts {
        let (addr, mode) = arm_seed(bin, *addr);
        push(&mut seeds, addr, mode);
    }
    // Debug info (DWARF subprograms, PDB publics/procedures): exact
    // compiler-emitted starts.
    for f in &bin.debug_funcs {
        let (addr, mode) = arm_seed(bin, f.address);
        push(&mut seeds, addr, mode);
    }
    // Pointer scan (opt-in): aligned data pointers to decodable code.
    if options.pointer_scan {
        for (addr, mode) in pointer_seeds(space, bin) {
            if seeds.len() >= MAX_SEEDS {
                break;
            }
            push(&mut seeds, addr, mode);
        }
    }
    // Mach-O stub entries carry their import's address (see
    // `LoadedBinary.imports`): seeding them makes each stub its own
    // function even when no call targets it. Unmapped imports
    // (`address: None`) contribute nothing. PE/ELF addresses are data
    // slots, never code, so they must not seed.
    if bin.format == BinaryFormat::MachO {
        for imp in &bin.imports {
            if let Some(addr) = imp.address {
                push(&mut seeds, addr, bin.arch);
            }
        }
    }
    if seeds.is_empty()
        && let Some(base) = space.first_exec_base()
    {
        seeds.push((base, bin.arch));
    }
    seeds.sort_by_key(|(a, _)| *a);
    seeds.dedup();
    // User seeds join the authoritative set with their explicit decode
    // mode: an agent assertion that there is code at an address the
    // loader never seeded (shellcode, firmware vectors, obfuscated code,
    // missed callbacks). Modes only apply on 32-bit ARM; elsewhere the
    // project arch decodes (the project boundary rejects modes there, so
    // this is a backstop for direct API use, never a silent success).
    let mixed = matches!(bin.arch, Arch::Arm32 | Arch::Thumb);
    for s in user {
        if seeds.len() >= MAX_SEEDS {
            break;
        }
        let seed_arch = match (mixed, s.mode) {
            (true, Some(m)) => m.arch(),
            _ => bin.arch,
        };
        let addr = match (bin.arch, s.mode) {
            (Arch::Arm32, Some(SeedMode::Thumb)) => s.addr & !1,
            (Arch::Arm32, _) => normalize_arm_seed(bin.arch, s.addr).0,
            _ => s.addr,
        };
        if space.code_bytes(addr).is_none() {
            continue;
        }
        seeds.push((addr, seed_arch));
    }
    seeds.sort_by_key(|(a, _)| *a);
    seeds.dedup();
    (seeds, Vec::new())
}

/// Prologue-scan hits outside `reached` that decode. These seed the second
/// round and become entries; hits inside already-reached code stay plain code
/// so mid-function frame setups never split their function.
///
/// Candidates stream in ascending address order through a bounded k-way
/// merge over the executable segments (see [`CandStream`]): only the heap
/// (one entry per segment), the last address, and the accepted seeds are
/// stored, so dense prologue runs cannot inflate collection memory.
/// Rejected candidates (reached or undecodable) consume no budget: the
/// emitted seeds equal the sorted, deduped, filtered prefix the old
/// collect-all pass produced. x86 inputs past the budget previously stopped
/// in collection order; they now stop in the same sorted order as
/// below-budget inputs.
fn prologue_seeds(
    arch: Arch,
    space: &AddrSpace,
    is_reached: impl Fn(u64) -> bool,
) -> Result<Vec<u64>> {
    let mut streams: Vec<CandStream<'_>> = space
        .exec
        .iter()
        .map(|seg| CandStream::new(seg, arch))
        .collect();
    let mut heap: BinaryHeap<(Reverse<u64>, usize)> = BinaryHeap::with_capacity(streams.len());
    for (idx, stream) in streams.iter_mut().enumerate() {
        if let Some(va) = stream.next_candidate() {
            heap.push((Reverse(va), idx));
        }
    }
    let mut seeds: Vec<u64> = Vec::new();
    let mut last: Option<u64> = None;
    while seeds.len() < MAX_SEEDS {
        let Some((Reverse(va), idx)) = heap.pop() else {
            break;
        };
        if let Some(nxt) = streams[idx].next_candidate() {
            heap.push((Reverse(nxt), idx));
        }
        if last == Some(va) {
            continue;
        }
        last = Some(va);
        if !is_reached(va) && decode_one(arch, space, va)?.is_some() {
            seeds.push(va);
        }
    }
    Ok(seeds)
}

/// Multi-byte prologue patterns per architecture. Bare single-byte pushes are
/// deliberately excluded: they fire mid-function and would split functions at
/// every frame setup. `0x55`-led frames are still found via the following
/// `mov rbp, rsp`, adjusted back one byte.
fn prologue_patterns(arch: Arch) -> &'static [&'static [u8]] {
    match arch {
        Arch::X86_64 => &[
            &[0x48, 0x89, 0xE5],
            &[0x48, 0x83, 0xEC],
            &[0x48, 0x81, 0xEC],
            &[0xF3, 0x0F, 0x1E, 0xFA],
        ],
        Arch::X86_32 => &[&[0x89, 0xE5], &[0x83, 0xEC], &[0x81, 0xEC]],
        Arch::Aarch64
        | Arch::Arm32
        | Arch::Thumb
        | Arch::Riscv32
        | Arch::Riscv64
        | Arch::Mips32
        | Arch::Ppc32
        | Arch::Ppc64 => &[],
    }
}

/// How one [`CandStream`] recognizes a prologue at a byte offset.
#[derive(Debug, Clone, Copy)]
enum CandMatch {
    /// AArch64 `stp x29, x30, [sp, #imm]!` word under a mask.
    Aarch64,
    /// ARM32 `stmdb sp!, {..., lr}` word under a mask (any condition,
    /// including never-executed ones the decoder rejects).
    ArmPush,
    /// Thumb 16-bit `push {..., lr}` halfword, else the 32-bit ARM-form
    /// word, at halfword steps.
    Thumb,
    /// RISC-V `addi sp, sp, <imm>` word under a mask, else the
    /// `c.addi16sp` halfword (nonzero immediate), at halfword steps.
    Riscv,
    /// MIPS32 `addiu sp, sp, <imm>` word under a mask, at word steps.
    Mips,
    /// PowerPC `stwu rS, <imm>(r1)` big-endian word under a mask, at word
    /// steps (any source register; the base is always the stack pointer).
    Ppc,
    /// x86 byte patterns with a one-byte `push rbp`/`push ebp` step-back.
    X86,
}

/// Next offset at or after `from` (below `limit`) holding a possible x86
/// prologue first byte: `0x48`/`0xF3` on x86-64, `0x89`/`0x83`/`0x81` on
/// x86-32 (see [`prologue_patterns`]). SIMD scan via `memchr`; every
/// [`CandStream::match_at`] hit starts with one of these bytes, so skipped
/// offsets cannot match and the yielded candidates are unchanged.
fn next_x86_first_byte(arch: Arch, data: &[u8], from: usize, limit: usize) -> Option<usize> {
    let hay = data.get(from..limit)?;
    let rel = match arch {
        Arch::X86_64 => memchr2(0x48, 0xF3, hay)?,
        Arch::X86_32 => memchr3(0x89, 0x83, 0x81, hay)?,
        Arch::Aarch64
        | Arch::Arm32
        | Arch::Thumb
        | Arch::Riscv32
        | Arch::Riscv64
        | Arch::Mips32
        | Arch::Ppc32
        | Arch::Ppc64 => {
            return None;
        }
    };
    Some(from + rel)
}

/// One executable segment's prologue candidates in ascending address order.
///
/// Streams pattern matches without materializing them: offsets are visited
/// in the order their wrapped addresses sort, so merging streams with a
/// min-heap reproduces the old collect-sort-dedup order. Each address maps
/// as `vaddr.wrapping_add(offset)` (x86 additionally `wrapping_sub(1)` over
/// a leading `0x55`); offsets at or past `2^64 - vaddr` wrap low and sort
/// first, so iteration runs in two phases split at that boundary. Holds
/// only a cursor plus at most one deferred x86 edge address.
struct CandStream<'a> {
    data: &'a [u8],
    vaddr: u64,
    arch: Arch,
    kind: CandMatch,
    stride: usize,
    min_width: usize,
    split: usize,
    cur: usize,
    phase: u8,
    stash: Option<u64>,
}

impl<'a> CandStream<'a> {
    /// Stream over `seg`'s matches for `arch`, starting at the lowest
    /// sorting address.
    fn new(seg: &'a Segment, arch: Arch) -> Self {
        let (kind, stride, min_width) = match arch {
            Arch::Aarch64 => (CandMatch::Aarch64, 4, 4),
            Arch::Arm32 => (CandMatch::ArmPush, 4, 4),
            Arch::Thumb => (CandMatch::Thumb, 2, 2),
            Arch::Riscv32 | Arch::Riscv64 => (CandMatch::Riscv, 2, 2),
            Arch::Mips32 => (CandMatch::Mips, 4, 4),
            Arch::Ppc32 | Arch::Ppc64 => (CandMatch::Ppc, 4, 4),
            Arch::X86_64 | Arch::X86_32 => (CandMatch::X86, 1, 2),
        };
        let len = seg.data.len();
        // First offset whose wrapped address sorts low (`0` when `vaddr`
        // is `0`: no wrap, everything sorts in offset order).
        let wrap_off = u64::MAX.wrapping_sub(seg.vaddr).wrapping_add(1);
        let split = (wrap_off.min(len as u64) as usize)
            .div_ceil(stride)
            .saturating_mul(stride)
            .min(len);
        Self {
            data: &seg.data,
            vaddr: seg.vaddr,
            arch,
            kind,
            stride,
            min_width,
            split,
            cur: split,
            phase: 0,
            stash: None,
        }
    }

    /// Next candidate address in ascending order, if any.
    fn next_candidate(&mut self) -> Option<u64> {
        loop {
            if self.phase == 0 {
                if self.cur >= self.data.len() {
                    self.phase = 1;
                    self.cur = 0;
                    continue;
                }
                let off = if matches!(self.kind, CandMatch::X86) {
                    let Some(hit) =
                        next_x86_first_byte(self.arch, self.data, self.cur, self.data.len())
                    else {
                        self.cur = self.data.len();
                        continue;
                    };
                    self.cur = hit + 1;
                    hit
                } else {
                    let off = self.cur;
                    self.cur += self.stride;
                    off
                };
                if off + self.min_width > self.data.len() {
                    self.cur = self.data.len();
                    continue;
                }
                if let Some(va) = self.match_at(off) {
                    // An x86 step-back exactly on the wrap point lands on
                    // `u64::MAX`, which sorts after the high run: defer it
                    // past phase 1. Only x86 adjusts, so other kinds never
                    // take this branch.
                    if matches!(self.kind, CandMatch::X86)
                        && va == u64::MAX
                        && self.vaddr.wrapping_add(off as u64) == 0
                    {
                        self.stash = Some(va);
                        continue;
                    }
                    return Some(va);
                }
            } else if self.phase == 1 {
                if self.cur >= self.split {
                    self.phase = 2;
                    continue;
                }
                let off = if matches!(self.kind, CandMatch::X86) {
                    let Some(hit) = next_x86_first_byte(self.arch, self.data, self.cur, self.split)
                    else {
                        self.cur = self.split;
                        continue;
                    };
                    self.cur = hit + 1;
                    hit
                } else {
                    let off = self.cur;
                    self.cur += self.stride;
                    off
                };
                if off + self.min_width > self.data.len() {
                    self.cur = self.split;
                    continue;
                }
                if let Some(va) = self.match_at(off) {
                    return Some(va);
                }
            } else {
                return self.stash.take();
            }
        }
    }

    /// Candidate address at `off`, if the bytes match. Bounds-checked per
    /// pattern; mirrors the old eager scan's match rules exactly.
    fn match_at(&self, off: usize) -> Option<u64> {
        let va = self.vaddr.wrapping_add(off as u64);
        match self.kind {
            CandMatch::Aarch64 => {
                let raw = self.data.get(off..off + 4)?;
                let w = u32::from_le_bytes(raw.try_into().ok()?);
                ((w & 0xFFC0_7FFF) == 0xA980_7BFD).then_some(va)
            }
            CandMatch::ArmPush => {
                let raw = self.data.get(off..off + 4)?;
                let w = u32::from_le_bytes(raw.try_into().ok()?);
                is_arm_push_lr(w).then_some(va)
            }
            CandMatch::Thumb => {
                let raw = self.data.get(off..off + 2)?;
                let hw = u16::from_le_bytes(raw.try_into().ok()?);
                if (hw & 0xFF00) == 0xB500 && (hw & 0x0100) != 0 {
                    Some(va)
                } else if off + 4 <= self.data.len() {
                    let raw = self.data.get(off..off + 4)?;
                    let w = u32::from_le_bytes(raw.try_into().ok()?);
                    is_arm_push_lr(w).then_some(va)
                } else {
                    None
                }
            }
            CandMatch::Riscv => {
                let raw = self.data.get(off..off + 2)?;
                let hw = u16::from_le_bytes(raw.try_into().ok()?);
                if is_riscv_c_addi16sp(hw) {
                    Some(va)
                } else if off + 4 <= self.data.len() {
                    let raw = self.data.get(off..off + 4)?;
                    let w = u32::from_le_bytes(raw.try_into().ok()?);
                    is_riscv_addi_sp(w).then_some(va)
                } else {
                    None
                }
            }
            CandMatch::Mips => {
                let raw = self.data.get(off..off + 4)?;
                let w = u32::from_le_bytes(raw.try_into().ok()?);
                is_mips_addiu_sp(w).then_some(va)
            }
            CandMatch::X86 => {
                for pat in prologue_patterns(self.arch) {
                    let Some(win) = self.data.get(off..off + pat.len()) else {
                        continue;
                    };
                    if win == *pat {
                        // `push rbp`/`push ebp` is 0x55 on both x86 targets.
                        if off > 0 && self.data[off - 1] == 0x55 {
                            return Some(va.wrapping_sub(1));
                        }
                        return Some(va);
                    }
                }
                None
            }
            CandMatch::Ppc => {
                let raw = self.data.get(off..off + 4)?;
                let w = u32::from_be_bytes(raw.try_into().ok()?);
                is_ppc_stwu_sp(w).then_some(va)
            }
        }
    }
}

/// Whether a word is `stmdb sp!, {..., lr}` (any condition): the ARM32
/// frame-setup push, also valid as the 32-bit Thumb `push` encoding.
fn is_arm_push_lr(word: u32) -> bool {
    (word & 0x0FFF_4000) == 0x092D_4000
}

/// Whether a word is RISC-V `addi sp, sp, <imm>` for any 12-bit immediate:
/// the standard frame-setup prologue. The low 20 bits are fixed (rs1 and
/// rd both `sp`, `funct3` zero, `OP-IMM` opcode); the immediate rides in
/// the high 12.
fn is_riscv_addi_sp(word: u32) -> bool {
    word & 0x000F_FFFF == 0x0001_0113
}

/// Whether a halfword is RISC-V `c.addi16sp <nzimm>` with a nonzero
/// 16-aligned immediate: the compressed frame-setup prologue. The
/// all-zero immediate is the reserved encoding, never a prologue.
fn is_riscv_c_addi16sp(hw: u16) -> bool {
    hw & 0xEF83 == 0x6101 && hw & 0x107C != 0
}

/// Whether a word is MIPS32 `addiu sp, sp, <imm>` for any 16-bit
/// immediate: the standard frame-setup prologue. The high 16 bits are
/// fixed (opcode `addiu`, rs and rt both `sp`); the immediate rides in
/// the low 16.
fn is_mips_addiu_sp(word: u32) -> bool {
    word & 0xFFFF_0000 == 0x27BD_0000
}

/// Whether a big-endian word is PowerPC `stwu rS, <imm>(r1)` for any
/// source register and any 16-bit immediate: the standard frame-setup
/// prologue (store with update off the stack pointer `r1`). The opcode
/// (`stwu`) and base register (`r1`) are fixed; the source register and
/// immediate ride in the remaining fields.
fn is_ppc_stwu_sp(word: u32) -> bool {
    word & 0xFC1F_0000 == 0x9401_0000
}

/// Recursive-descent worklist state shared across seed rounds.
///
/// The project arch rides on each queued seed (see [`Walker::run`]), so
/// the walker itself holds no arch: mixed-mode walks decode each address
/// with its own seed's arch.
struct Walker<'a> {
    space: &'a AddrSpace<'a>,
    decoded: BTreeMap<u64, Decoded>,
    jump_targets: BTreeSet<u64>,
    fallthroughs: BTreeSet<u64>,
    call_targets: BTreeSet<u64>,
    /// Mode-switch edge targets: direct `blx` immediates and resolved
    /// `bx`-register constants land in the other state, so they start
    /// their own function (see [`Walker::run`]). Without this, one
    /// function would span both modes and snapshot rebuild — which
    /// re-decodes each function under its entry arch — would mis-decode
    /// the switched rows.
    switch_targets: BTreeSet<u64>,
    diagnostics: BTreeSet<Diagnostic>,
    /// Remaining predicated slots in the open Thumb IT block, with the
    /// address expecting the next one. The single-instruction decoder is
    /// stateless, so the worklist carries the IT state instead; the address
    /// check keeps stale state from predicating unrelated decodes when the
    /// worklist visits out of linear order (a branch into an IT block then
    /// fails open to the old stateless decode).
    it_remaining: u8,
    it_next: Option<u64>,
    /// Last two decoded instructions, for the `bx`-register constant
    /// chain (see [`Walker::bx_const_target`]). Updated on every
    /// successful decode; adjacency guards keep interleaved worklist
    /// paths from fusing unrelated rows.
    prev: Option<Insn>,
    prev_prev: Option<Insn>,
}

impl<'a> Walker<'a> {
    fn new(space: &'a AddrSpace<'a>) -> Self {
        Self {
            space,
            decoded: BTreeMap::new(),
            jump_targets: BTreeSet::new(),
            fallthroughs: BTreeSet::new(),
            call_targets: BTreeSet::new(),
            switch_targets: BTreeSet::new(),
            diagnostics: BTreeSet::new(),
            it_remaining: 0,
            it_next: None,
            prev: None,
            prev_prev: None,
        }
    }

    /// Constant and mode of a `bx reg` interworking branch, if the two
    /// linearly-adjacent predecessors materialize the register via
    /// `movw`/`movt` (see [`resolve_movw_pair`]).
    ///
    /// Bit 0 of the constant selects the mode (set is Thumb), the way a
    /// hardware `bx` does; the masked address must hold executable bytes.
    /// Predicated rows never resolve here (callers gate on the IT state),
    /// and anything but an adjacent `movw`/`movt`-then-`bx` triple returns
    /// `None`: register sources, gaps, and mismatched destinations stay
    /// unresolved indirect jumps.
    fn bx_const_target(&self, insn: &Insn) -> Option<(u64, Arch)> {
        let reg = insn.ops.first()?;
        let (prev, prev_prev) = (self.prev.as_ref()?, self.prev_prev.as_ref()?);
        if prev.addr.wrapping_add(u64::from(prev.size)) != insn.addr {
            return None;
        }
        if prev_prev.addr.wrapping_add(u64::from(prev_prev.size)) != prev.addr {
            return None;
        }
        let value = resolve_movw_pair(prev_prev, prev)?;
        if prev.ops.first()? != reg {
            return None;
        }
        self.space.code_bytes(value & !1)?;
        let mode = if value & 1 == 1 {
            Arch::Thumb
        } else {
            Arch::Arm32
        };
        Some((value & !1, mode))
    }

    /// Queue a fallthrough edge, stopping at interworking boundaries.
    ///
    /// A linear path never changes mode: when `next` opens a mapping
    /// range of the other mode, that range has its own seed and the path
    /// stops here instead of decoding those bytes in the wrong mode.
    fn push_fallthrough(&self, stack: &mut Vec<(u64, Arch)>, next: u64, arch: Arch) {
        if range_start_mode(self.space.hints, next).is_some_and(|m| m != arch) {
            return;
        }
        stack.push((next, arch));
    }

    /// Decode from `seeds`, following direct branches, calls, and fallthrough.
    ///
    /// Each seed carries its decode arch: the project arch, a Thumb-mode
    /// ARM seed (bit 0, mapping symbol, or Thumb-function mark), a
    /// direct `blx` target in the other state, or a user seed's explicit
    /// [`SeedMode`]. Direct successors inherit the address's arch, so one
    /// Thumb seed walks Thumb code even inside an ARM32 project; an
    /// address decoded under one arch is never re-decoded under another
    /// (first wins). Linear fallthrough never changes mode: a path
    /// reaching a mapping range of the other mode stops (see
    /// [`Walker::push_fallthrough`]); that range has its own seed.
    ///
    /// Records bounded evidence while walking: executable bytes at a queued
    /// address that do not decode become [`DiagnosticKind::DecodeFailure`],
    /// and decoded branches/calls without a direct target become unresolved
    /// jump/call sites. Valid termination (`Return`) and fallthrough record
    /// nothing. Unmapped queued addresses record nothing: they end that
    /// path, they are not decode failures.
    ///
    /// Returns the newly recorded [`DiagnosticKind::UnresolvedIndirectJump`]
    /// sites (re-inserts of already-known sites are not repeated), so
    /// [`resolve_indirect_jumps`] can queue continuations without rescanning
    /// the whole diagnostic set.
    fn run(&mut self, seeds: Vec<(u64, Arch)>) -> Result<Vec<u64>> {
        let mut stack = seeds;
        let mut fresh_jumps: Vec<u64> = Vec::new();
        while let Some((va, item_arch)) = stack.pop() {
            if self.decoded.contains_key(&va) {
                continue;
            }
            if self.decoded.len() >= MAX_TOTAL_INSNS {
                return Err(Error::Limit(format!(
                    "more than {MAX_TOTAL_INSNS} instructions"
                )));
            }
            let Some(bytes) = self.space.code_bytes(va).filter(|b| !b.is_empty()) else {
                continue;
            };
            let insn = match crate::decode::disasm::disasm_first(item_arch, bytes, va) {
                Ok(Some(insn)) => insn,
                Ok(None) => continue,
                Err(Error::Invalid(_)) => {
                    self.diagnostics.insert(Diagnostic {
                        addr: va,
                        kind: DiagnosticKind::DecodeFailure,
                    });
                    continue;
                }
                Err(e) => return Err(e),
            };
            let flow = flow_of(item_arch, &insn);
            // Thumb IT predication: the decoder prints no condition suffix
            // inside an IT block, so a predicated `bx lr` (or `pop {.., pc}`)
            // lifts as an unconditional return. Downgrade predicated
            // terminators to conditional branches: the site keeps its
            // indirect-jump diagnostic and the fallthrough stays reachable.
            // The stored `Insn` keeps its faithful decode; only the flow is
            // predicated (edge building reuses it below).
            let opens_it = if item_arch == Arch::Thumb {
                crate::decode::disasm::it_block_len(&insn.mnem)
            } else {
                None
            };
            let predicated =
                opens_it.is_none() && self.it_remaining > 0 && self.it_next == Some(va);
            if predicated {
                self.it_remaining -= 1;
                self.it_next = Some(va.wrapping_add(u64::from(insn.size)));
            }
            if let Some(n) = opens_it {
                self.it_remaining = n;
                self.it_next = Some(va.wrapping_add(u64::from(insn.size)));
            }
            // Interworking mode switches (32-bit ARM only, unconditional
            // forms): a direct `blx` immediate always changes state, and a
            // `bx reg` whose register the adjacent `movw`/`movt` pair just
            // materialized branches to that constant in bit-0-selected
            // state. Anything else inherits the address's arch.
            let mut flow = flow;
            let mut follow_arch = item_arch;
            if matches!(item_arch, Arch::Arm32 | Arch::Thumb) && !predicated {
                let base = arm_base_mnem(&insn.mnem);
                if base == "blx" && matches!(flow, Flow::Call { target: Some(_) }) {
                    follow_arch = if item_arch == Arch::Arm32 {
                        Arch::Thumb
                    } else {
                        Arch::Arm32
                    };
                } else if base == "bx"
                    && insn.ops.len() == 1
                    && insn.ops[0] != "lr"
                    && insn.ops[0] != "pc"
                    && let Some((target, mode)) = self.bx_const_target(&insn)
                {
                    flow = Flow::Branch {
                        target: Some(target),
                    };
                    follow_arch = mode;
                }
            }
            let flow = if predicated {
                match flow {
                    Flow::Ret => Flow::CBranch { target: None },
                    Flow::Branch { target } => Flow::CBranch { target },
                    other => other,
                }
            } else {
                flow
            };
            match flow {
                Flow::Branch { target: None } | Flow::CBranch { target: None } => {
                    if self.diagnostics.insert(Diagnostic {
                        addr: va,
                        kind: DiagnosticKind::UnresolvedIndirectJump,
                    }) {
                        fresh_jumps.push(va);
                    }
                }
                Flow::Call { target: None } => {
                    self.diagnostics.insert(Diagnostic {
                        addr: va,
                        kind: DiagnosticKind::UnresolvedIndirectCall,
                    });
                }
                _ => {}
            }
            let mut next = va.wrapping_add(u64::from(insn.size));
            if item_arch == Arch::Mips32 && flow.ends_block() {
                // MIPS executes the word after a branch even when the
                // branch is taken (delay slot): decode it as part of this
                // step and continue from the word after it, so the delay
                // slot never starts its own block (see Pass B). A branch
                // in the delay slot is UNPREDICTABLE hardware behavior
                // (assemblers forbid it); its target still joins the walk
                // so coverage stays over- rather than under-approximate.
                let delay = va.wrapping_add(4);
                let mut delay_ok = self.decoded.contains_key(&delay);
                if !delay_ok
                    && let Some(bytes) = self.space.code_bytes(delay).filter(|b| !b.is_empty())
                {
                    match crate::decode::disasm::disasm_first(item_arch, bytes, delay) {
                        Ok(Some(dinsn)) => {
                            let dflow = flow_of(item_arch, &dinsn);
                            match dflow {
                                Flow::Branch { target: Some(t) }
                                | Flow::CBranch { target: Some(t) } => {
                                    self.jump_targets.insert(t);
                                    stack.push((t, item_arch));
                                }
                                Flow::Call { target: Some(t) } => {
                                    self.jump_targets.insert(t);
                                    self.call_targets.insert(t);
                                    stack.push((t, item_arch));
                                }
                                _ => {}
                            }
                            self.decoded.insert(
                                delay,
                                Decoded {
                                    insn: dinsn,
                                    flow: dflow,
                                    arch: item_arch,
                                },
                            );
                            delay_ok = true;
                        }
                        Ok(None) => {}
                        Err(Error::Invalid(_)) => {
                            self.diagnostics.insert(Diagnostic {
                                addr: delay,
                                kind: DiagnosticKind::DecodeFailure,
                            });
                        }
                        Err(e) => return Err(e),
                    }
                }
                if delay_ok {
                    next = delay.wrapping_add(4);
                }
            }
            match flow {
                Flow::Seq => self.push_fallthrough(&mut stack, next, item_arch),
                Flow::Branch { target } => {
                    if let Some(t) = target {
                        self.jump_targets.insert(t);
                        if follow_arch != item_arch {
                            self.switch_targets.insert(t);
                        }
                        stack.push((t, follow_arch));
                    }
                }
                Flow::CBranch { target } => {
                    if let Some(t) = target {
                        self.jump_targets.insert(t);
                        stack.push((t, item_arch));
                    }
                    self.fallthroughs.insert(next);
                    self.push_fallthrough(&mut stack, next, item_arch);
                }
                Flow::Call { target } => {
                    if let Some(t) = target {
                        self.jump_targets.insert(t);
                        self.call_targets.insert(t);
                        if follow_arch != item_arch {
                            self.switch_targets.insert(t);
                        }
                        stack.push((t, follow_arch));
                    }
                    self.fallthroughs.insert(next);
                    self.push_fallthrough(&mut stack, next, item_arch);
                }
                Flow::Ret => {}
            }
            if matches!(item_arch, Arch::Arm32 | Arch::Thumb) {
                self.prev_prev = self.prev.take();
                self.prev = Some(insn.clone());
            }
            self.decoded.insert(
                va,
                Decoded {
                    insn,
                    flow,
                    arch: item_arch,
                },
            );
        }
        Ok(fresh_jumps)
    }
}

/// Owner entry for an address: greatest entry at or below `va`.
///
/// `entries` must be sorted ascending (as built in [`analyze`]).
/// Addresses below the first entry — and every address when `entries`
/// is empty — have no owner (`None`), matching
/// [`Analysis::containing_function`], which reports `None` there so
/// block ownership and `func`/`blocks` lookups agree. Binary search,
/// so block/edge attribution is `O(log F)` per lookup instead of
/// `O(F)`.
#[must_use]
pub fn function_owner(entries: &[u64], va: u64) -> Option<u64> {
    let idx = entries.partition_point(|e| *e <= va);
    if idx == 0 {
        None
    } else {
        Some(entries[idx - 1])
    }
}

/// Recovered indirect-jump resolutions: `(site, target)` pairs in ascending
/// site order plus explicit cap accounting.
///
/// Single-slot sites contribute one pair; guarded table sites contribute one
/// pair per unique entry target (at most [`MAX_TABLE_ENTRIES_PER_SITE`]).
/// `slots` holds the scanned `(site, slot)` table addresses backing the
/// table pairs' `Data` evidence xrefs.
struct InferredJumps {
    /// Resolved `(site, target)` pairs, unique per tuple.
    pairs: Vec<(u64, u64)>,
    /// Scanned `(site, slot)` table addresses for resolved table sites.
    slots: Vec<(u64, u64)>,
    /// Whether the edge budget cut resolution short.
    truncated: bool,
    /// Sites skipped by the edge budget (each keeps its diagnostic).
    omitted: usize,
}

/// Slot width for the single-slot resolver, or `None` when it cannot apply.
///
/// Raw x86 mappings only: container slot values are not known final until
/// relocations apply, which never happens to segment bytes. x86-32 absolute
/// slots are 4 bytes, x86-64 RIP-relative slots 8; other arches report no
/// typed slot. Tables have their own gate (see [`absolute_table_width`]).
fn indirect_slot_width(arch: Arch, format: BinaryFormat) -> Option<usize> {
    if format != BinaryFormat::Raw {
        return None;
    }
    match arch {
        Arch::X86_32 => Some(4),
        Arch::X86_64 => Some(8),
        Arch::Aarch64
        | Arch::Arm32
        | Arch::Thumb
        | Arch::Riscv32
        | Arch::Riscv64
        | Arch::Mips32
        | Arch::Ppc32
        | Arch::Ppc64 => None,
    }
}

/// Slot width for absolute-index tables (x86, any format).
///
/// Unlike the single-slot path, absolute tables are enabled for containers:
/// a linked `ET_EXEC` image holds final absolute addresses, while a `PIE`
/// image holds relocation addends that fail the decodability and
/// same-function checks, so exact-or-reject stays safe. x86-32 slots are 4
/// bytes, x86-64 slots 8; other arches have no absolute-index shape.
fn absolute_table_width(arch: Arch) -> Option<usize> {
    match arch {
        Arch::X86_32 => Some(4),
        Arch::X86_64 => Some(8),
        Arch::Aarch64
        | Arch::Arm32
        | Arch::Thumb
        | Arch::Riscv32
        | Arch::Riscv64
        | Arch::Mips32
        | Arch::Ppc32
        | Arch::Ppc64 => None,
    }
}

/// Map an x86 register name to its index family (0-15), or `None`.
///
/// `rax`/`eax` share family 0 through `r15`/`r15d` sharing 15, so a 32-bit
/// guard register aliases its 64-bit indexed use. Lowercase only; the
/// decoder already lowercases mnemonics and registers.
fn x86_reg_num(name: &str) -> Option<u8> {
    match name {
        "rax" | "eax" => Some(0),
        "rcx" | "ecx" => Some(1),
        "rdx" | "edx" => Some(2),
        "rbx" | "ebx" => Some(3),
        "rsp" | "esp" => Some(4),
        "rbp" | "ebp" => Some(5),
        "rsi" | "esi" => Some(6),
        "rdi" | "edi" => Some(7),
        "r8" | "r8d" => Some(8),
        "r9" | "r9d" => Some(9),
        "r10" | "r10d" => Some(10),
        "r11" | "r11d" => Some(11),
        "r12" | "r12d" => Some(12),
        "r13" | "r13d" => Some(13),
        "r14" | "r14d" => Some(14),
        "r15" | "r15d" => Some(15),
        _ => None,
    }
}

/// Map an iced-x86 [`iced_x86::Register`] to its index family (0-15).
///
/// Covers the 32/64-bit general registers the switch shapes use; segment,
/// control, and vector registers report `None` and never alias.
fn x86_iced_num(reg: iced_x86::Register) -> Option<u8> {
    use iced_x86::Register as R;
    match reg {
        R::RAX | R::EAX => Some(0),
        R::RCX | R::ECX => Some(1),
        R::RDX | R::EDX => Some(2),
        R::RBX | R::EBX => Some(3),
        R::RSP | R::ESP => Some(4),
        R::RBP | R::EBP => Some(5),
        R::RSI | R::ESI => Some(6),
        R::RDI | R::EDI => Some(7),
        R::R8 | R::R8D => Some(8),
        R::R9 | R::R9D => Some(9),
        R::R10 | R::R10D => Some(10),
        R::R11 | R::R11D => Some(11),
        R::R12 | R::R12D => Some(12),
        R::R13 | R::R13D => Some(13),
        R::R14 | R::R14D => Some(14),
        R::R15 | R::R15D => Some(15),
        _ => None,
    }
}

/// Map an AArch64 register name to its number (0-30), or `None`.
///
/// `xN` and `wN` alias (same number); `xzr`/`wzr`/`sp` never alias a table
/// index and report `None`.
fn aarch64_reg_num(name: &str) -> Option<u8> {
    let digits = name.strip_prefix('x').or_else(|| name.strip_prefix('w'))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u8 = digits.parse().ok()?;
    (n <= 30).then_some(n)
}

/// Decode the single x86 instruction at `addr` with iced-x86.
///
/// Typed register/memory facts for the switch-sequence matchers, which the
/// [`Insn`] rows do not carry (base/index/scale/displacement). Returns
/// `None` for unmapped addresses and invalid encodings: the site stays
/// unresolved.
fn x86_insn_at(space: &AddrSpace, addr: u64, bitness: u32) -> Option<iced_x86::Instruction> {
    let bytes = space.code_bytes(addr)?;
    let win = &bytes[..bytes.len().min(15)];
    let mut decoder = iced_x86::Decoder::new(bitness, win, iced_x86::DecoderOptions::NONE);
    decoder.set_ip(addr);
    let insn = decoder.decode();
    if insn.is_invalid() {
        return None;
    }
    Some(insn)
}

/// Check one `UnresolvedIndirectJump` site against the single-slot absolute
/// indirect-jump pattern, returning its target when every check passes.
///
/// All evidence is typed decoder facts, never operand text. Rejections:
/// - R1: `insn.mnem == "jmp"` with a `Branch { None }` lift (excludes
///   immediate-reporting `mov`/`push`, calls, and predicated forms).
/// - R2: `branch_target` is `None` (direct jumps never reach this set).
/// - R3: `mem_target == Some(slot)` (excludes indexed/multi-entry and
///   register-indirect shapes, which report no typed slot; guarded
///   scaled-index tables go through [`resolve_table_site`] instead).
/// - R4: raw mappings only (container and LE slot values are not known
///   final: relocations are never applied to segment bytes).
/// - R5: the arch-width slot bytes are fully file-backed in one segment
///   (excludes truncated slots, BSS tails, and cross-segment spans; a
///   `Data` xref via `contains` is necessary but not sufficient here).
/// - R6: the little-endian slot value lies in executable file-backed bytes.
/// - R7: those bytes decode via `disasm_first`.
/// - R8: the target attributes to the site's function under the Pass-A
///   entry set (same-function only: no new entries, no callgraph edges).
///
/// Slot width is the arch pointer width (4 for x86-32, 8 for x86-64); other
/// arches have no approved shape and are rejected outright.
fn resolve_indirect_site(
    arch: Arch,
    format: BinaryFormat,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<u64> {
    let found = decoded.get(&site)?;
    if found.insn.mnem != "jmp" {
        return None;
    }
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    if found.insn.branch_target.is_some() {
        return None;
    }
    let slot = found.insn.mem_target?;
    let width = indirect_slot_width(arch, format)?;
    let raw = space.file_bytes_at(slot, width)?;
    let target = match width {
        4 => u64::from(u32::from_le_bytes(raw.try_into().ok()?)),
        _ => u64::from_le_bytes(raw.try_into().ok()?),
    };
    let target_bytes = space.code_bytes(target)?;
    if !matches!(
        crate::decode::disasm::disasm_first(arch, target_bytes, target),
        Ok(Some(_))
    ) {
        return None;
    }
    if entries.is_empty() {
        return None;
    }
    match (
        function_owner(entries, target),
        function_owner(entries, site),
    ) {
        (Some(t), Some(s)) if t == s => {}
        _ => return None,
    }
    Some(target)
}

/// Check one `UnresolvedIndirectJump` site against the guarded absolute
/// scaled-index table pattern, returning its unique entry targets.
///
/// Covers x86 absolute tables in any format: x86-32 `jmp [T+eax*4]` and
/// x86-64 `jmp [T+rax*8]`, where the decoder reports the displacement as
/// [`Insn::table_base`]. Rejections:
/// - T1: `insn.mnem == "jmp"` with a `Branch { None }` lift.
/// - T2: `branch_target` is `None`.
/// - T3: `table_base == Some(base)` (single-slot shapes report `mem_target`
///   instead, strided scales report `None`).
/// - T4: x86 only (other arches have no absolute-index shape).
/// - T5: a `cmp idx, max` plus a direct conditional branch (the index bound
///   check) within [`MAX_TABLE_GUARD_BACKTRACK`] predecessors, with the
///   compared register aliasing the indexed register. Unguarded indexes are
///   unbounded: unrecoverable (the site keeps its diagnostic).
/// - T6: the bound `max + 1` fits [`MAX_TABLE_ENTRIES_PER_SITE`] and reaches
///   [`MIN_TABLE_ENTRIES_PER_SITE`]; oversized bounds and singleton bounds
///   stay unresolved rather than partially recovered (exact-or-reject).
/// - T7: every one of the bound slots validates (same file-backed,
///   executable, decodable, same-function rules as the single-slot R5-R8).
///   One bad slot rejects the whole site.
fn resolve_table_site(
    arch: Arch,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<TableResolution> {
    let found = decoded.get(&site)?;
    if found.insn.mnem != "jmp" {
        return None;
    }
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    if found.insn.branch_target.is_some() {
        return None;
    }
    let base = found.insn.table_base?;
    let width = absolute_table_width(arch)?;
    if entries.is_empty() {
        return None;
    }
    let owner = function_owner(entries, site)?;
    let bitness = match arch {
        Arch::X86_32 => 32,
        Arch::X86_64 => 64,
        Arch::Aarch64
        | Arch::Arm32
        | Arch::Thumb
        | Arch::Riscv32
        | Arch::Riscv64
        | Arch::Mips32
        | Arch::Ppc32
        | Arch::Ppc64 => return None,
    };
    let iced = x86_insn_at(space, site, bitness)?;
    if iced.mnemonic() != iced_x86::Mnemonic::Jmp {
        return None;
    }
    let index_num = x86_iced_num(iced.memory_index())?;
    let (bound, cmp_reg) = guard_bound(decoded, entries, site, owner)?;
    if x86_reg_num(&cmp_reg) != Some(index_num) {
        return None;
    }
    if !bound_in_range(bound) {
        return None;
    }
    let mut targets = BTreeSet::new();
    let mut slots = Vec::with_capacity(bound);
    for i in 0..bound {
        let slot = base.wrapping_add((i as u64).wrapping_mul(width as u64));
        let target = table_slot_target(arch, space, entries, owner, slot, width)?;
        slots.push(slot);
        targets.insert(target);
    }
    Some(TableResolution {
        targets: targets.into_iter().collect(),
        slots,
    })
}

/// Unique entry targets plus scanned slot addresses of one table site.
struct TableResolution {
    /// Unique entry targets in ascending order.
    targets: Vec<u64>,
    /// Scanned slot addresses in table order (evidence for `Data` xrefs).
    slots: Vec<u64>,
}

/// Parse a `cmp reg, imm` bound immediate from operand text.
///
/// x86 `cmp eax, 3` reports `["eax", "3"]` (imm8, decimal) while imm32
/// reports `["ecx", "0x100"]`; Thumb `cmp r0, 0x8`; AArch64 `cmp w0, #0x13`.
/// Strips one `#` prefix, then hex (`0x`) or decimal. Anything else
/// (negative, symbolic, malformed) is `None`: the site stays unresolved.
fn parse_cmp_imm(ops: &[String]) -> Option<u64> {
    if ops.len() != 2 {
        return None;
    }
    let raw = ops[1].strip_prefix('#').unwrap_or(&ops[1]);
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else {
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        raw.parse::<u64>().ok()
    }
}

/// Bound and compared register of the guard dominating `site`, if any.
///
/// Scans [`MAX_TABLE_GUARD_BACKTRACK`] same-function predecessors for a
/// direct conditional branch (the bound check) immediately preceded by a
/// `cmp reg, max` with a parseable immediate. Returns `max + 1` (valid
/// indexes `0..=max`) plus the compared register name for the caller's
/// alias check against the indexed register. `None` covers every
/// unbounded shape: no branch, no adjacent `cmp`, or an unparseable
/// immediate. Detected-but-unbounded sites keep their
/// [`DiagnosticKind::UnresolvedIndirectJump`].
fn guard_bound(
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
    owner: u64,
) -> Option<(usize, String)> {
    let preds: Vec<(u64, &Decoded)> = decoded
        .range(..site)
        .rev()
        .take(MAX_TABLE_GUARD_BACKTRACK)
        .take_while(|(va, _)| function_owner(entries, **va) == Some(owner))
        .map(|(va, d)| (*va, d))
        .collect();
    for (i, (_, d)) in preds.iter().enumerate() {
        if !matches!(d.flow, Flow::CBranch { target: Some(_) }) {
            continue;
        }
        for prior in preds.iter().skip(i + 1).take(2) {
            if prior.1.insn.mnem != "cmp" {
                continue;
            }
            if let Some(max) = parse_cmp_imm(&prior.1.insn.ops) {
                let bound = usize::try_from(max).ok()?.checked_add(1)?;
                return Some((bound, prior.1.insn.ops[0].clone()));
            }
        }
    }
    None
}

/// Whether a guard bound is a recoverable table size: at least a pair
/// (singleton runs are stray pointers) and at most
/// [`MAX_TABLE_ENTRIES_PER_SITE`] (oversized bounds stay unresolved rather
/// than partially recovered).
fn bound_in_range(bound: usize) -> bool {
    (MIN_TABLE_ENTRIES_PER_SITE..=MAX_TABLE_ENTRIES_PER_SITE).contains(&bound)
}

/// Validate one table slot: file-backed width bytes in a single segment,
/// a little-endian value in executable file-backed bytes that decodes and
/// attributes to the site's function. Mirrors the single-slot R5-R8 rules.
fn table_slot_target(
    arch: Arch,
    space: &AddrSpace,
    entries: &[u64],
    owner: u64,
    slot: u64,
    width: usize,
) -> Option<u64> {
    let raw = space.file_bytes_at(slot, width)?;
    let target = match width {
        4 => u64::from(u32::from_le_bytes(raw.try_into().ok()?)),
        _ => u64::from_le_bytes(raw.try_into().ok()?),
    };
    let target_bytes = space.code_bytes(target)?;
    if !matches!(
        crate::decode::disasm::disasm_first(arch, target_bytes, target),
        Ok(Some(_))
    ) {
        return None;
    }
    if function_owner(entries, target) != Some(owner) {
        return None;
    }
    Some(target)
}

/// Validate one relative-table target: executable file-backed bytes that
/// decode and attribute to the site's function. Shared by the PIE, MSVC,
/// Thumb, and AArch64 relative shapes, whose slots hold offsets rather than
/// absolute addresses.
fn relative_slot_target(
    arch: Arch,
    space: &AddrSpace,
    entries: &[u64],
    owner: u64,
    target: u64,
) -> Option<u64> {
    let target_bytes = space.code_bytes(target)?;
    if !matches!(
        crate::decode::disasm::disasm_first(arch, target_bytes, target),
        Ok(Some(_))
    ) {
        return None;
    }
    if function_owner(entries, target) != Some(owner) {
        return None;
    }
    Some(target)
}

/// Same-function predecessors of `site`, nearest first, up to `n`.
fn site_preds<'a>(
    decoded: &'a BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
    owner: u64,
    n: usize,
) -> Vec<(u64, &'a Decoded)> {
    decoded
        .range(..site)
        .rev()
        .take(n)
        .take_while(|(va, _)| function_owner(entries, **va) == Some(owner))
        .map(|(va, d)| (*va, d))
        .collect()
}

/// Whether a `mov` copying the guard index into the table index sits in
/// `preds`: destination aliases `index_num`, source aliases `cmp_num.
/// Accepts the compiler's index copy (`mov eax, edi` before the sequence)
/// as well as the copy-free shape (both registers already alias).
fn index_copy_present(preds: &[(u64, &Decoded)], index_num: u8, cmp_num: u8) -> bool {
    if index_num == cmp_num {
        return true;
    }
    preds.iter().any(|(_, d)| {
        d.insn.mnem == "mov"
            && d.insn.ops.len() == 2
            && x86_reg_num(&d.insn.ops[0]) == Some(index_num)
            && x86_reg_num(&d.insn.ops[1]) == Some(cmp_num)
    })
}

/// Check one site against the GCC/Clang PIE x86-64 switch shape, returning
/// its entry targets.
///
/// ```text
/// cmp edi, max; ja default
/// [mov eax, edi]
/// lea rcx, [rip+T]; movsxd rax, [rcx+rax*4]; add rax, rcx; jmp rax
/// ```
///
/// The table holds 32-bit signed offsets from its own base (`add` adds the
/// `lea` base back), so `target[i] = T + sext32(slot[i])`. Register linkage
/// is exact: the `jmp` register is the `add`/`movsxd` destination, the `add`
/// source is the `lea` destination, and the `movsxd` memory is
/// `[base + index*4]` with zero displacement (typed iced-x86 facts). The
/// compared register must alias the `movsxd` index, directly or through one
/// `mov` copy. The guard bound fixes the entry count; every slot must
/// validate or the site stays unresolved.
fn resolve_pie_table_site(
    arch: Arch,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<TableResolution> {
    if arch != Arch::X86_64 {
        return None;
    }
    let found = decoded.get(&site)?;
    if found.insn.mnem != "jmp" {
        return None;
    }
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    if found.insn.branch_target.is_some() || found.insn.ops.len() != 1 {
        return None;
    }
    let jmp_reg = found.insn.ops[0].clone();
    if entries.is_empty() {
        return None;
    }
    let owner = function_owner(entries, site)?;
    let preds = site_preds(decoded, entries, site, owner, MAX_TABLE_GUARD_BACKTRACK);
    if preds.len() < 3 {
        return None;
    }
    if preds[0].1.insn.mnem != "add"
        || preds[1].1.insn.mnem != "movsxd"
        || preds[2].1.insn.mnem != "lea"
    {
        return None;
    }
    let table = preds[2].1.insn.mem_target?;
    if preds[2].1.insn.ops.len() != 2 {
        return None;
    }
    let base_reg = preds[2].1.insn.ops[0].clone();
    if preds[1].1.insn.ops.len() != 2 || preds[1].1.insn.ops[0] != jmp_reg {
        return None;
    }
    if preds[0].1.insn.ops.len() != 2
        || preds[0].1.insn.ops[0] != jmp_reg
        || preds[0].1.insn.ops[1] != base_reg
    {
        return None;
    }
    let site_iced = x86_insn_at(space, site, 64)?;
    if site_iced.mnemonic() != iced_x86::Mnemonic::Jmp
        || x86_iced_num(site_iced.op_register(0)).is_none_or(|n| x86_reg_num(&jmp_reg) != Some(n))
    {
        return None;
    }
    let movsxd_iced = x86_insn_at(space, preds[1].0, 64)?;
    if movsxd_iced.mnemonic() != iced_x86::Mnemonic::Movsxd
        || movsxd_iced.memory_index_scale() != 4
        || movsxd_iced.memory_displacement32() != 0
    {
        return None;
    }
    let mem_base = x86_iced_num(movsxd_iced.memory_base())?;
    let mem_index = x86_iced_num(movsxd_iced.memory_index())?;
    if x86_reg_num(&base_reg) != Some(mem_base) {
        return None;
    }
    let (bound, cmp_reg) = guard_bound(decoded, entries, site, owner)?;
    if !bound_in_range(bound) {
        return None;
    }
    let cmp_num = x86_reg_num(&cmp_reg)?;
    if !index_copy_present(&preds, mem_index, cmp_num) {
        return None;
    }
    let mut targets = BTreeSet::new();
    let mut slots = Vec::with_capacity(bound);
    for i in 0..bound {
        let slot = table.wrapping_add((i as u64).wrapping_mul(4));
        let raw = space.file_bytes_at(slot, 4)?;
        let off = i32::from_le_bytes(raw.try_into().ok()?);
        let target = table.wrapping_add_signed(i64::from(off));
        relative_slot_target(arch, space, entries, owner, target)?;
        slots.push(slot);
        targets.insert(target);
    }
    Some(TableResolution {
        targets: targets.into_iter().collect(),
        slots,
    })
}

/// Check one site against the MSVC x64 switch shape, returning its targets.
///
/// ```text
/// cmp eax, max; ja default
/// mov ecx, [r8+rax*4+T_rva]; add rcx, r8; jmp rcx
/// ```
///
/// The table holds 32-bit RVAs from the image base (`r8`); the displacement
/// is the table RVA, so `table_va = image_base + disp` with `image_base`
/// approximated as the lowest mapped address (exact for single-segment
/// images and header-mapped PEs; anything else fails validation rather than
/// guessing). Register linkage mirrors the PIE path: the `jmp` register is
/// the `add` destination (32-bit `mov` alias accepted), the `add` source is
/// the `mov` base, and the `mov` memory is `[base + index*4]` with a typed
/// iced-x86 scale of 4. Guard-bound and exact-or-reject as above.
fn resolve_msvc_table_site(
    arch: Arch,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<TableResolution> {
    if arch != Arch::X86_64 {
        return None;
    }
    let found = decoded.get(&site)?;
    if found.insn.mnem != "jmp" {
        return None;
    }
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    if found.insn.branch_target.is_some() || found.insn.ops.len() != 1 {
        return None;
    }
    let jmp_reg = found.insn.ops[0].clone();
    let jmp_num = x86_reg_num(&jmp_reg)?;
    if entries.is_empty() {
        return None;
    }
    let owner = function_owner(entries, site)?;
    let preds = site_preds(decoded, entries, site, owner, MAX_TABLE_GUARD_BACKTRACK);
    if preds.len() < 2 {
        return None;
    }
    if preds[0].1.insn.mnem != "add" || preds[1].1.insn.mnem != "mov" {
        return None;
    }
    if preds[0].1.insn.ops.len() != 2 || preds[1].1.insn.ops.len() != 2 {
        return None;
    }
    if x86_reg_num(&preds[0].1.insn.ops[0]) != Some(jmp_num) {
        return None;
    }
    let base_reg = preds[0].1.insn.ops[1].clone();
    let base_num = x86_reg_num(&base_reg)?;
    if x86_reg_num(&preds[1].1.insn.ops[0]) != Some(jmp_num) {
        return None;
    }
    let mov_iced = x86_insn_at(space, preds[1].0, 64)?;
    if mov_iced.mnemonic() != iced_x86::Mnemonic::Mov || mov_iced.memory_index_scale() != 4 {
        return None;
    }
    if x86_iced_num(mov_iced.memory_base()) != Some(base_num) {
        return None;
    }
    let mem_index = x86_iced_num(mov_iced.memory_index())?;
    let disp = mov_iced.memory_displacement32();
    let image_base = space.all.iter().map(|s| s.vaddr).min()?;
    let table = image_base.wrapping_add(u64::from(disp));
    let (bound, cmp_reg) = guard_bound(decoded, entries, site, owner)?;
    if !bound_in_range(bound) {
        return None;
    }
    let cmp_num = x86_reg_num(&cmp_reg)?;
    if !index_copy_present(&preds, mem_index, cmp_num) {
        return None;
    }
    let mut targets = BTreeSet::new();
    let mut slots = Vec::with_capacity(bound);
    for i in 0..bound {
        let slot = table.wrapping_add((i as u64).wrapping_mul(4));
        let raw = space.file_bytes_at(slot, 4)?;
        let rva = u32::from_le_bytes(raw.try_into().ok()?);
        let target = image_base.wrapping_add(u64::from(rva));
        relative_slot_target(arch, space, entries, owner, target)?;
        slots.push(slot);
        targets.insert(target);
    }
    Some(TableResolution {
        targets: targets.into_iter().collect(),
        slots,
    })
}

/// Check one site against the ARM Thumb switch shape.
///
/// `tbb [pc, rN]` holds byte offsets, `tbh [pc, rN, lsl #1]` halfword
/// offsets, both `target = base + 2 * value` with
/// `base = (site + 4) & !3` (the table follows the 4-byte instruction).
/// The compared register must equal the indexed register; the guard bound
/// fixes the count. Every slot validates or the site stays unresolved.
fn resolve_thumb_table_site(
    arch: Arch,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<TableResolution> {
    if arch != Arch::Thumb {
        return None;
    }
    let found = decoded.get(&site)?;
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    let width = match found.insn.mnem.as_str() {
        "tbb" => 1,
        "tbh" => 2,
        _ => return None,
    };
    if found.insn.ops.len() != 1 {
        return None;
    }
    let inner = found.insn.ops[0].strip_prefix('[')?.strip_suffix(']')?;
    let mut parts = inner.split(',').map(str::trim);
    if parts.next() != Some("pc") {
        return None;
    }
    let index_reg = parts.next()?.to_string();
    match width {
        1 => {
            if parts.next().is_some() {
                return None;
            }
        }
        _ => {
            if parts.next() != Some("lsl 1") || parts.next().is_some() {
                return None;
            }
        }
    }
    if entries.is_empty() {
        return None;
    }
    let owner = function_owner(entries, site)?;
    let (bound, cmp_reg) = guard_bound(decoded, entries, site, owner)?;
    if cmp_reg != index_reg {
        return None;
    }
    if !bound_in_range(bound) {
        return None;
    }
    let table = site.wrapping_add(4) & !3;
    let mut targets = BTreeSet::new();
    let mut slots = Vec::with_capacity(bound);
    for i in 0..bound {
        let slot = table.wrapping_add((i as u64).wrapping_mul(width as u64));
        let raw = space.file_bytes_at(slot, width)?;
        let value: u64 = match width {
            1 => u64::from(raw[0]),
            _ => u64::from(u16::from_le_bytes(raw.try_into().ok()?)),
        };
        let target = table.wrapping_add(value.wrapping_mul(2));
        relative_slot_target(arch, space, entries, owner, target)?;
        slots.push(slot);
        targets.insert(target);
    }
    Some(TableResolution {
        targets: targets.into_iter().collect(),
        slots,
    })
}

/// Check one site against the AArch64 switch shape, returning its targets.
///
/// ```text
/// cmp w0, max; b.hi default
/// [mov w8, w0]
/// adrp x9, JT; add x9, x9, #lo12; adr x10, base
/// ldrb w11, [x9, x8]; add x10, x10, x11, lsl #2; br x10
/// ```
///
/// (`ldrh` with 2-byte slots decodes the same way.) The table holds byte or
/// halfword offsets scaled by 4: `target[i] = base + (slot[i] << 2`, where
/// `base` is the `adr` target and the table base reuses
/// [`crate::decode::disasm::resolve_adrp_pair`]. Register linkage is by number
/// (`xN`/`wN` alias); the `lsl #2` shift is the only accepted scale.
/// Optional `mov` index copy and guard-bound exact-or-reject as above.
fn resolve_aarch64_table_site(
    arch: Arch,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<TableResolution> {
    if arch != Arch::Aarch64 {
        return None;
    }
    let found = decoded.get(&site)?;
    if found.insn.mnem != "br" {
        return None;
    }
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    if found.insn.ops.len() != 1 {
        return None;
    }
    let jmp_num = aarch64_reg_num(&found.insn.ops[0])?;
    if entries.is_empty() {
        return None;
    }
    let owner = function_owner(entries, site)?;
    let preds = site_preds(decoded, entries, site, owner, MAX_TABLE_GUARD_BACKTRACK);
    if preds.len() < 5 {
        return None;
    }
    if preds[0].1.insn.mnem != "add" || preds[0].1.insn.ops.len() != 4 {
        return None;
    }
    if aarch64_reg_num(&preds[0].1.insn.ops[0]) != Some(jmp_num)
        || preds[0].1.insn.ops[3] != "lsl #2"
    {
        return None;
    }
    let base_num = aarch64_reg_num(&preds[0].1.insn.ops[1])?;
    let slot_num = aarch64_reg_num(&preds[0].1.insn.ops[2])?;
    let load = &preds[1].1.insn;
    let width = match load.mnem.as_str() {
        "ldrb" => 1,
        "ldrh" => 2,
        _ => return None,
    };
    if load.ops.len() != 2 || aarch64_reg_num(&load.ops[0]) != Some(slot_num) {
        return None;
    }
    let inner = load.ops[1].strip_prefix('[')?.strip_suffix(']')?;
    let mut parts = inner.split(',').map(str::trim);
    let table_reg = parts.next()?.to_string();
    let table_num = aarch64_reg_num(&table_reg)?;
    let index_name = parts.next()?.to_string();
    let index_num = aarch64_reg_num(&index_name)?;
    if parts.next().is_some() {
        return None;
    }
    let adr = &preds[2].1.insn;
    if adr.mnem != "adr" || adr.ops.len() != 2 || aarch64_reg_num(&adr.ops[0]) != Some(base_num) {
        return None;
    }
    let base = adr.mem_target?;
    let add = &preds[3].1.insn;
    let adrp = &preds[4].1.insn;
    if add.mnem != "add"
        || add.ops.len() != 3
        || aarch64_reg_num(&add.ops[0]) != Some(table_num)
        || aarch64_reg_num(&add.ops[1]) != Some(table_num)
    {
        return None;
    }
    if adrp.mnem != "adrp"
        || adrp.ops.len() != 2
        || aarch64_reg_num(&adrp.ops[0]) != Some(table_num)
    {
        return None;
    }
    let table = crate::decode::disasm::resolve_adrp_pair(adrp, add)?;
    let (bound, cmp_reg) = guard_bound(decoded, entries, site, owner)?;
    if !bound_in_range(bound) {
        return None;
    }
    let cmp_num = aarch64_reg_num(&cmp_reg)?;
    if index_num != cmp_num
        && !preds.iter().any(|(_, d)| {
            d.insn.mnem == "mov"
                && d.insn.ops.len() == 2
                && aarch64_reg_num(&d.insn.ops[0]) == Some(index_num)
                && aarch64_reg_num(&d.insn.ops[1]) == Some(cmp_num)
        })
    {
        return None;
    }
    let space_table = table;
    let mut targets = BTreeSet::new();
    let mut slots = Vec::with_capacity(bound);
    for i in 0..bound {
        let slot = space_table.wrapping_add((i as u64).wrapping_mul(width as u64));
        let raw = space.file_bytes_at(slot, width)?;
        let value: u64 = match width {
            1 => u64::from(raw[0]),
            _ => u64::from(u16::from_le_bytes(raw.try_into().ok()?)),
        };
        let target = base.wrapping_add(value.wrapping_mul(4));
        relative_slot_target(arch, space, entries, owner, target)?;
        slots.push(slot);
        targets.insert(target);
    }
    Some(TableResolution {
        targets: targets.into_iter().collect(),
        slots,
    })
}

/// Resolve indirect jumps over the walker's `UnresolvedIndirectJump` sites.
///
/// Each site is checked once, in order, via [`resolve_indirect_site`]
/// (single-slot, raw x86 only), [`resolve_table_site`] (absolute x86
/// tables, any format), [`resolve_pie_table_site`] (GCC/Clang PIE x86-64),
/// [`resolve_msvc_table_site`] (MSVC x64), [`resolve_thumb_table_site`]
/// (`tbb`/`tbh`), and [`resolve_aarch64_table_site`] (`adrp`/`adr` relative
/// tables); a pass decodes each target's continuation with the existing
/// [`Walker::run`] (so case bodies decode normally) and registers the
/// targets for block splitting. Continuation decoding can surface further
/// indirect sites, which join the same ascending worklist. Single-slot
/// sites contribute at most one edge ([`MAX_INFERRED_PER_SITE`], singleton
/// by construction); table sites contribute up to
/// [`MAX_TABLE_ENTRIES_PER_SITE`] unique edges. Past `max_edges` (normally
/// [`MAX_INFERRED_EDGES`]) sites stay unresolved with `truncated` set and
/// each omission counted, never silently clipped.
///
/// # Errors
/// [`Error::Limit`] when continuation decoding exceeds the analysis
/// instruction budget (hard budgets stay errors, as in [`Walker::run`]).
fn resolve_indirect_jumps(
    walk: &mut Walker,
    arch: Arch,
    format: BinaryFormat,
    space: &AddrSpace,
    entries: &[u64],
    max_edges: usize,
) -> Result<InferredJumps> {
    let mut pairs: Vec<(u64, u64)> = Vec::new();
    let mut slots: Vec<(u64, u64)> = Vec::new();
    let mut processed: BTreeSet<u64> = BTreeSet::new();
    // Ascending worklist (the old scan's `next()` pick was the smallest
    // unprocessed address): one initial pass over diagnostics, then only
    // the newly surfaced sites each continuation `run` reports.
    let mut pending: BTreeSet<u64> = walk
        .diagnostics
        .iter()
        .filter(|d| d.kind == DiagnosticKind::UnresolvedIndirectJump)
        .map(|d| d.addr)
        .collect();
    let mut truncated = false;
    let mut omitted: usize = 0;
    while let Some(site) = pending.pop_first() {
        // Each site contributes at most one single-slot edge, or one table
        // row set; the check returns at most one resolution per visit and
        // the processed set keeps sites single-visit.
        let inserted = processed.insert(site);
        debug_assert!(inserted);
        if let Some(target) =
            resolve_indirect_site(arch, format, space, &walk.decoded, entries, site)
        {
            if pairs.len() >= max_edges {
                truncated = true;
                omitted += 1;
                continue;
            }
            pairs.push((site, target));
            for fresh in walk.run(vec![(target, arch)])? {
                if !processed.contains(&fresh) {
                    pending.insert(fresh);
                }
            }
            walk.jump_targets.insert(target);
        } else if let Some(table) = resolve_table_site(arch, space, &walk.decoded, entries, site)
            .or_else(|| resolve_pie_table_site(arch, space, &walk.decoded, entries, site))
            .or_else(|| resolve_msvc_table_site(arch, space, &walk.decoded, entries, site))
            .or_else(|| resolve_thumb_table_site(arch, space, &walk.decoded, entries, site))
            .or_else(|| resolve_aarch64_table_site(arch, space, &walk.decoded, entries, site))
        {
            let cost = table.targets.len();
            if pairs.len().saturating_add(cost) > max_edges {
                truncated = true;
                omitted += cost;
                continue;
            }
            for target in &table.targets {
                pairs.push((site, *target));
                walk.jump_targets.insert(*target);
            }
            for slot in &table.slots {
                slots.push((site, *slot));
            }
            for fresh in walk.run(table.targets.iter().map(|&t| (t, arch)).collect())? {
                if !processed.contains(&fresh) {
                    pending.insert(fresh);
                }
            }
        }
    }
    // Unique by construction: single-slot sites resolve once, table
    // targets are a per-site set, and each site takes the first matching
    // shape.
    debug_assert_eq!(pairs.iter().collect::<BTreeSet<_>>().len(), pairs.len());
    Ok(InferredJumps {
        pairs,
        slots,
        truncated,
        omitted,
    })
}

/// Index over string spans preserving the linear scan's first-match rule.
///
/// Holds `(start, exclusive end)` spans sorted ascending by start, with ends
/// computed by the caller via `wrapping_add` (as in [`analyze`]).
/// [`StringSpanIndex::lookup`] returns the start of the earliest span with
/// `start <= target < end`, using plain `u64` comparisons exactly like the
/// old linear scan. A naive last-start predecessor lookup misses nested spans
/// (an early wide span can contain a target past a later narrow span's end);
/// the prefix-maximum ends array recovers the earliest span with `end >
/// target`, and the starts upper bound enforces `start <= target`. Build is
/// `O(S)`, each query `O(log S)`.
#[derive(Debug, Clone, Default)]
pub struct StringSpanIndex {
    spans: Vec<(u64, u64)>,
    prefix_max: Vec<u64>,
}

impl StringSpanIndex {
    /// Build the index over `spans` sorted ascending by start.
    #[must_use]
    pub fn new(spans: Vec<(u64, u64)>) -> Self {
        let mut prefix_max = Vec::with_capacity(spans.len());
        let mut running: u64 = 0;
        for (_, e) in &spans {
            running = running.max(*e);
            prefix_max.push(running);
        }
        Self { spans, prefix_max }
    }

    /// Start of the earliest span containing `target`, if any.
    ///
    /// `None` when no span satisfies `start <= target < end`; empty and
    /// wrapped-empty (`end <= start` in plain `u64` order) spans never match,
    /// matching the old linear scan.
    #[must_use]
    pub fn lookup(&self, target: u64) -> Option<u64> {
        let cand = self.prefix_max.partition_point(|&m| m <= target);
        if cand >= self.spans.len() {
            return None;
        }
        let upto = self.spans.partition_point(|&(s, _)| s <= target);
        if cand < upto {
            let (s, e) = self.spans[cand];
            if target >= s && target < e {
                return Some(s);
            }
        }
        None
    }

    /// Number of indexed spans.
    #[must_use]
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    /// Whether the index holds no spans.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }
}

/// Import slot map: slot VA to `imports` index for PE/ELF binaries.
///
/// Slots are the loader-resolved call pointers (PE IAT, ELF GOT; see
/// [`ImportRef::address`](crate::format::loader::ImportRef::address)). Mach-O
/// addresses are code stubs rather than slots, so they stay out: a data
/// reference can never legitimately target them.
#[must_use]
pub fn import_slots(bin: &LoadedBinary) -> BTreeMap<u64, usize> {
    if !matches!(bin.format, BinaryFormat::Pe | BinaryFormat::Elf) {
        return BTreeMap::new();
    }
    let mut map = BTreeMap::new();
    for (i, imp) in bin.imports.iter().enumerate() {
        if let Some(slot) = imp.address {
            map.entry(slot).or_insert(i);
        }
    }
    map
}

/// Import index serving one call site, if any.
///
/// Indirect sites match by slot (`mem_target`); direct sites match by
/// PLT-stub/thunk target (`branch_target` against `stubs`). The slot rule
/// runs first so a site carrying both resolves to the slot.
#[must_use]
pub fn import_index(
    slots: &BTreeMap<u64, usize>,
    stubs: &BTreeMap<u64, usize>,
    branch_target: Option<u64>,
    mem_target: Option<u64>,
) -> Option<usize> {
    if let Some(m) = mem_target
        && let Some(&i) = slots.get(&m)
    {
        return Some(i);
    }
    if let Some(t) = branch_target
        && let Some(&i) = stubs.get(&t)
    {
        return Some(i);
    }
    None
}

/// Mach-O stub map: stub-entry VA to `imports` index, for direct calls.
///
/// Mach-O loader addresses are code stubs (unlike PE/ELF data slots), so
/// [`import_slots`] stays empty for Mach-O; direct `bl`/`call` targets
/// resolve through this map instead (see [`import_index`]). First import
/// wins on duplicate addresses; the loader never double-maps, so this is
/// a backstop for direct API use.
fn macho_import_stubs(bin: &LoadedBinary) -> BTreeMap<u64, usize> {
    let mut stubs = BTreeMap::new();
    if bin.format != BinaryFormat::MachO {
        return stubs;
    }
    for (i, imp) in bin.imports.iter().enumerate() {
        if let Some(addr) = imp.address {
            stubs.entry(addr).or_insert(i);
        }
    }
    stubs
}

/// PLT-stub/import-thunk sites from decoded rows: `jmp [slot]` address
/// to `imports` index (x86 only; snapshot rebuilds run the same
/// predicate over re-decoded rows).
///
/// A bare `jmp` with no direct target whose slot resolves is a stub;
/// calls through slots are callers, not stubs. A CET `endbr32`/`endbr64`
/// immediately before the jump (`.plt.sec` entries) maps too, so direct
/// calls landing on the `endbr` resolve to the same import.
fn collect_stubs<'a>(
    rows: impl Iterator<Item = (u64, Flow, Option<u64>, &'a str, u8)>,
    slots: &BTreeMap<u64, usize>,
) -> BTreeMap<u64, usize> {
    // No import slots, no stubs: every match below needs `slots.get(&m)`,
    // so skipping the walk (and the caller's per-row flow computation)
    // is exact, not a heuristic.
    if slots.is_empty() {
        return BTreeMap::new();
    }
    let mut stubs = BTreeMap::new();
    let mut prev: Option<(u64, &'a str, u8)> = None;
    for (addr, flow, mem, mnem, size) in rows {
        if matches!(flow, Flow::Branch { target: None })
            && let Some(m) = mem
            && let Some(&i) = slots.get(&m)
        {
            stubs.insert(addr, i);
            if let Some((pa, pm, ps)) = prev
                && (pm == "endbr64" || pm == "endbr32")
                && pa.wrapping_add(ps as u64) == addr
            {
                stubs.insert(pa, i);
            }
        }
        prev = Some((addr, mnem, size));
    }
    stubs
}

/// Run recursive descent and build functions, CFGs, callgraph, and xrefs.
///
/// # Errors
/// [`Error::Limit`] when instruction, function, or seed caps are exceeded.
pub fn analyze(bin: &LoadedBinary) -> Result<Analysis> {
    analyze_with_seeds(bin, &[])
}

/// Run recursive descent with user-defined function seeds, and build
/// functions, CFGs, callgraph, and xrefs.
///
/// `user` holds the active (non-excluded) `define-func` rows: each joins
/// the authoritative seed set with its [`SeedMode`] decode arch, and
/// entries it reaches gain [`DiscoveryReason::User`]. Undecodable seeds
/// are inert (no function, no error), exactly like any other seed that
/// fails to decode.
///
/// Pointer-scan seeds stay off: use [`analyze_with_options`] with
/// [`AnalyzeOptions::pointer_scan`] to opt in.
///
/// Two phases share this entry: [`analyze`] is phase 1 (loader-derived
/// seeds alone, `user` empty); phase 2 is the [`crate::snapshot`] open
/// path merging stored sidecar seeds into `user` here, persisting the
/// result under its [`crate::db::seeds_hash`].
///
/// # Errors
/// [`Error::Limit`] when instruction, function, or seed caps are exceeded.
pub fn analyze_with_seeds(bin: &LoadedBinary, user: &[UserSeed]) -> Result<Analysis> {
    analyze_with_options(bin, user, AnalyzeOptions::default())
}

/// Run recursive descent with user-defined function seeds and analysis
/// options, and build functions, CFGs, callgraph, and xrefs.
///
/// `options.pointer_scan` enables the lower-confidence aligned-pointer
/// scan ([`DiscoveryReason::Pointer`]); table-derived seeds (`.pdata`,
/// TLS callbacks, ELF init/fini, `LC_FUNCTION_STARTS`) are always on.
/// Entries reached through an enabled source gain its reason.
///
/// # Errors
/// [`Error::Limit`] when instruction, function, or seed caps are exceeded.
pub fn analyze_with_options(
    bin: &LoadedBinary,
    user: &[UserSeed],
    options: AnalyzeOptions,
) -> Result<Analysis> {
    let arch = bin.arch;
    let space = AddrSpace::new(bin);

    // Pass A: recursive descent over a plain VA worklist. Round one starts
    // from entry/exports/user seeds (or the segment base); round two picks
    // up prologue hits in code round one never reached. Both rounds' seeds
    // become entries; incidental pattern matches inside reached code do not.
    let mut walk = Walker::new(&space);
    let (seeds1, seed_diags) = authoritative_seeds(&space, bin, user, options);
    walk.diagnostics.extend(seed_diags);
    walk.run(seeds1.clone())?;
    let seeds2 = prologue_seeds(arch, &space, |va| walk.decoded.contains_key(&va))?;
    // Round-two hits decode in their own mode, like round-one seeds.
    walk.run(seeds2.iter().map(|&a| (a, arm_seed(bin, a).1)).collect())?;

    if walk.decoded.is_empty() {
        let diagnostics = Diagnostics::collect(walk.diagnostics.into_iter().collect(), false, 0);
        return Ok(Analysis {
            arch,
            functions: BTreeMap::new(),
            callgraph: DiGraphMap::new(),
            xrefs: Vec::new(),
            to_index: OnceLock::new(),
            import_stubs: BTreeMap::new(),
            strings: Vec::new(),
            diagnostics,
        });
    }

    // Function entries: both rounds' seeds that decoded, plus direct call
    // targets and interworking switch targets (which start their own
    // function so no function spans both modes). Round-one hits are
    // excluded by construction: `seeds2` only holds prologue matches
    // outside round-one code.
    let mut entries: BTreeSet<u64> = BTreeSet::new();
    for s in seeds1.iter().map(|(a, _)| a).chain(seeds2.iter()) {
        if walk.decoded.contains_key(s) {
            entries.insert(*s);
        }
    }
    for t in &walk.call_targets {
        if walk.decoded.contains_key(t) {
            entries.insert(*t);
        }
    }
    // Mode-switch targets start their own function so no function spans
    // both modes (see `Walker::switch_targets`).
    for t in &walk.switch_targets {
        if walk.decoded.contains_key(t) {
            entries.insert(*t);
        }
    }
    if entries.is_empty()
        && let Some((&first, _)) = walk.decoded.iter().next()
    {
        entries.insert(first);
    }
    if entries.len() > MAX_FUNCTIONS {
        return Err(Error::Limit(format!("more than {MAX_FUNCTIONS} functions")));
    }
    // Discovery provenance: every seed path that reached an entry.
    // `seeds1` holds the entry point, exports, symbol-table addresses,
    // table-derived seeds (`.pdata`, TLS, init, function-starts, pointer),
    // user seeds, or the fallback base; `seeds2` holds prologue hits;
    // `call_targets` holds direct calls. A fallback base that is neither
    // entry nor export still counts as `Entry`: it seeded analysis as the
    // entry point.
    let seeds1_set: BTreeSet<u64> = seeds1.iter().map(|(a, _)| *a).collect();
    let seeds2_set: BTreeSet<u64> = seeds2.iter().copied().collect();
    // Normalized like the seeds: an odd ARM export address and its masked
    // seed are the same function.
    let export_addrs: BTreeSet<u64> = bin
        .exports
        .iter()
        .filter_map(|e| e.address.map(|a| normalize_arm_seed(arch, a).0))
        .collect();
    let entry_norm = bin.entry.map(|e| normalize_arm_seed(arch, e).0);
    let symbol_addrs: BTreeSet<u64> = bin.symbols.iter().map(|s| s.address).collect();
    let pdata_addrs: BTreeSet<u64> = bin
        .pdata_funcs
        .iter()
        .map(|(s, _)| normalize_arm_seed(arch, *s).0)
        .collect();
    let tls_addrs: BTreeSet<u64> = bin
        .tls_callbacks
        .iter()
        .map(|a| normalize_arm_seed(arch, *a).0)
        .collect();
    let init_addrs: BTreeSet<u64> = bin
        .init_funcs
        .iter()
        .map(|a| normalize_arm_seed(arch, *a).0)
        .collect();
    let starts_addrs: BTreeSet<u64> = bin
        .func_starts
        .iter()
        .map(|a| normalize_arm_seed(arch, *a).0)
        .collect();
    let debug_addrs: BTreeSet<u64> = bin
        .debug_funcs
        .iter()
        .map(|f| normalize_arm_seed(arch, f.address).0)
        .collect();
    let pointer_addrs: BTreeSet<u64> = if options.pointer_scan {
        pointer_seeds(&space, bin)
            .into_iter()
            .map(|(a, _)| a)
            .collect()
    } else {
        BTreeSet::new()
    };
    let user_set: BTreeSet<u64> = user
        .iter()
        .map(|s| match (arch, s.mode) {
            (Arch::Arm32, _) => normalize_arm_seed(arch, s.addr).0,
            _ => s.addr,
        })
        .collect();
    let mut reasons: BTreeMap<u64, BTreeSet<DiscoveryReason>> = BTreeMap::new();
    for e in &entries {
        let mut r = BTreeSet::new();
        if Some(*e) == entry_norm {
            r.insert(DiscoveryReason::Entry);
        }
        if export_addrs.contains(e) {
            r.insert(DiscoveryReason::Export);
        }
        if symbol_addrs.contains(e) {
            r.insert(DiscoveryReason::Symbol);
        }
        if walk.call_targets.contains(e) {
            r.insert(DiscoveryReason::DirectCall);
        }
        if seeds2_set.contains(e) {
            r.insert(DiscoveryReason::Prologue);
        }
        if user_set.contains(e) {
            r.insert(DiscoveryReason::User);
        }
        if pdata_addrs.contains(e) {
            r.insert(DiscoveryReason::Pdata);
        }
        if tls_addrs.contains(e) {
            r.insert(DiscoveryReason::TlsCallback);
        }
        if init_addrs.contains(e) {
            r.insert(DiscoveryReason::InitArray);
        }
        if starts_addrs.contains(e) {
            r.insert(DiscoveryReason::FunctionStarts);
        }
        if debug_addrs.contains(e) {
            r.insert(DiscoveryReason::Debug);
        }
        if pointer_addrs.contains(e) {
            r.insert(DiscoveryReason::Pointer);
        }
        if r.is_empty() && seeds1_set.contains(e) {
            r.insert(DiscoveryReason::Entry);
        }
        if r.is_empty() {
            r.insert(DiscoveryReason::Entry);
        }
        reasons.insert(*e, r);
    }
    let entry_list: Vec<u64> = entries.iter().copied().collect();
    let owner = |va: u64| -> Option<u64> { function_owner(&entry_list, va) };

    // Pass A2: resolve single-slot absolute indirect jumps and guarded
    // scaled-index tables (raw x86 only). Entries are fixed above so the
    // resolvers can check same-function attribution without creating
    // entries; resolved targets decode next via the walker's continuation
    // and join block splitting below.
    let jumps = resolve_indirect_jumps(
        &mut walk,
        arch,
        bin.format,
        &space,
        &entry_list,
        MAX_INFERRED_EDGES,
    )?;
    let Walker {
        mut decoded,
        jump_targets,
        fallthroughs,
        diagnostics: mut diagnostic_set,
        ..
    } = walk;

    // Import call sites: the slot map comes from loader-resolved
    // addresses (PE IAT / ELF GOT); stub sites come from decoded
    // `jmp [slot]` shapes, CET `endbr` preludes included (see
    // `collect_stubs`), on Mach-O straight from the loader's stub-entry
    // addresses (see `macho_import_stubs`), or on relocatable objects
    // from the loader's synthetic stub addresses for undefined symbols.
    // Calls through slots are callers, not stubs.
    let slots = import_slots(bin);
    let stubs: BTreeMap<u64, usize> = if bin.relocatable {
        let mut map: BTreeMap<u64, usize> = BTreeMap::new();
        for (i, imp) in bin.imports.iter().enumerate() {
            if let Some(addr) = imp.address {
                map.entry(addr).or_insert(i);
            }
        }
        map
    } else if bin.format == BinaryFormat::MachO {
        macho_import_stubs(bin)
    } else if matches!(arch, Arch::X86_64 | Arch::X86_32) {
        collect_stubs(
            decoded.iter().map(|(&va, d)| {
                (
                    va,
                    d.flow,
                    d.insn.mem_target,
                    d.insn.mnem.as_str(),
                    d.insn.size,
                )
            }),
            &slots,
        )
    } else {
        BTreeMap::new()
    };
    if bin.format == BinaryFormat::MachO && !bin.relocatable {
        let in_stub: Vec<Diagnostic> = diagnostic_set
            .iter()
            .filter(|d| d.kind == DiagnosticKind::UnresolvedIndirectJump)
            .filter(|d| {
                stubs
                    .range(..=d.addr)
                    .next_back()
                    .is_some_and(|(&s, _)| d.addr - s < MACHO_STUB_MAX)
            })
            .copied()
            .collect();
        for d in in_stub {
            diagnostic_set.remove(&d);
        }
    }
    // Tag decoded rows with the import each site calls through.
    for d in decoded.values_mut() {
        if let Some(i) = import_index(&slots, &stubs, d.insn.branch_target, d.insn.mem_target)
            && let Some(imp) = bin.imports.get(i)
        {
            d.insn.import = Some(imp.name.clone());
        }
    }

    // Pass B: split decoded runs into blocks at seeds, targets, fallthroughs.
    let mut starts: BTreeSet<u64> = BTreeSet::new();
    starts.extend(entries.iter().copied());
    starts.extend(jump_targets.iter().copied());
    starts.extend(fallthroughs.iter().copied());
    // MIPS delay slots never start a block: the word after a control
    // instruction executes as part of its branch (see `Walker::run`), so
    // it joins the branch's block instead of splitting it. Function
    // entries keep their start (a call into a delay slot is pathological
    // input, and entries must stay addressable).
    let delay_slots: BTreeSet<u64> = if arch == Arch::Mips32 {
        decoded
            .iter()
            .filter(|(_, d)| d.flow.ends_block())
            .map(|(&va, d)| va.wrapping_add(u64::from(d.insn.size)))
            .filter(|next| decoded.contains_key(next) && !entries.contains(next))
            .collect()
    } else {
        BTreeSet::new()
    };
    for slot in &delay_slots {
        starts.remove(slot);
    }
    let mut blocks: BTreeMap<u64, BasicBlock> = BTreeMap::new();
    let mut cur_start: Option<u64> = None;
    let mut cur: Vec<Insn> = Vec::new();
    let flush =
        |start: &mut Option<u64>, cur: &mut Vec<Insn>, blocks: &mut BTreeMap<u64, BasicBlock>| {
            if let Some(s) = start.take()
                && !cur.is_empty()
            {
                blocks.insert(
                    s,
                    BasicBlock {
                        start: s,
                        insns: std::mem::take(cur),
                    },
                );
            }
        };
    for (&va, d) in &decoded {
        if starts.contains(&va) {
            flush(&mut cur_start, &mut cur, &mut blocks);
            cur_start = Some(va);
        } else if cur_start.is_none() {
            cur_start = Some(va);
        }
        cur.push(d.insn.clone());
        // A MIPS control instruction holds its block open for the delay
        // slot; the flush lands after the slot instead.
        let continues = delay_slots.contains(&va.wrapping_add(u64::from(d.insn.size)));
        if d.flow.ends_block() && !continues {
            flush(&mut cur_start, &mut cur, &mut blocks);
        }
    }
    flush(&mut cur_start, &mut cur, &mut blocks);

    // Export names for entries, then debug-info names, then symbol-table
    // names, then import addresses (Mach-O stubs; PE slots are data and
    // never collide). ELF stubs take `sym@plt` from the stub map below.
    // Precedence per address: export > debug > symbol > import; annotation
    // renames win over all four at display time (see
    // `Project::function_name`). Export addresses normalize like seeds so
    // an odd ARM export still names its function.
    let mut names: BTreeMap<u64, String> = BTreeMap::new();
    for exp in &bin.exports {
        if let Some(addr) = exp.address {
            names
                .entry(normalize_arm_seed(arch, addr).0)
                .or_insert_with(|| exp.name.clone());
        }
    }
    for f in &bin.debug_funcs {
        if let Some(name) = &f.name {
            names.entry(f.address).or_insert_with(|| name.clone());
        }
    }
    for sym in &bin.symbols {
        names.entry(sym.address).or_insert_with(|| sym.name.clone());
    }
    for imp in &bin.imports {
        // ELF slots are data addresses that never collide with entries;
        // ELF stubs take `sym@plt` from the stub map below instead.
        if bin.format == BinaryFormat::Elf {
            continue;
        }
        if let Some(addr) = imp.address {
            names.entry(addr).or_insert_with(|| imp.name.clone());
        }
    }
    // PLT/import-thunk stubs: a `jmp [slot]` site that starts a function
    // serves that import. ELF stubs read `sym@plt`; PE thunks carry the
    // bare import name. `or_insert` keeps the export > symbol > import
    // precedence of the loops above.
    for (&site, &i) in &stubs {
        if !entries.contains(&site) {
            continue;
        }
        let Some(imp) = bin.imports.get(i) else {
            continue;
        };
        let name = match bin.format {
            BinaryFormat::Elf => format!("{}@plt", imp.name),
            _ => imp.name.clone(),
        };
        names.entry(site).or_insert(name);
    }

    // Pass C: assign blocks to functions, build CFGs and the callgraph.
    let mut functions: BTreeMap<u64, Function> = BTreeMap::new();
    for e in &entries {
        functions.insert(
            *e,
            Function {
                entry: *e,
                name: names.get(e).cloned(),
                blocks: BTreeMap::new(),
                cfg: DiGraphMap::new(),
                inferred: BTreeSet::new(),
                reasons: reasons.remove(e).unwrap_or_default(),
                decode_arch: None,
                noreturn: false,
            },
        );
    }
    for (start, block) in blocks {
        let Some(o) = owner(start) else {
            continue;
        };
        if let Some(f) = functions.get_mut(&o) {
            f.cfg.add_node(start);
            f.blocks.insert(start, block);
        }
    }
    functions.retain(|_, f| !f.blocks.is_empty());

    // Per-function decode arch: the arch the entry decoded with, when it
    // differs from the project arch (a user seed mode). Persisted per
    // function so snapshot reload re-decodes identical bytes.
    for (entry, f) in functions.iter_mut() {
        let entry_arch = decoded.get(entry).map(|d| d.arch).unwrap_or(arch);
        f.decode_arch = (entry_arch != arch).then_some(entry_arch);
    }

    // Inferred edges: attribute each resolved `(site, target)` to its
    // site/target blocks, recording the edge only when attribution confirms
    // the same function. Anything else (including a target whose block
    // landed elsewhere) rolls back to unresolved: no edge, no xref, and the
    // site keeps its diagnostic.
    let mut block_func: BTreeMap<u64, u64> = BTreeMap::new();
    for (entry, f) in &functions {
        for start in f.blocks.keys() {
            block_func.insert(*start, *entry);
        }
    }
    let mut resolved_sites: BTreeSet<u64> = BTreeSet::new();
    for (site, target) in &jumps.pairs {
        // Blocks partition decoded addresses across functions, so the site
        // sits in exactly one block; the target is a block start by
        // construction (it joined `jump_targets` before Pass B). Two ordered
        // lookups (function entry, then block start) replace the old scan
        // over every function.
        let hit: Option<(u64, u64)> =
            functions
                .range(..=*site)
                .next_back()
                .and_then(|(&entry, f)| {
                    f.blocks
                        .range(..=*site)
                        .next_back()
                        .filter(|(_, b)| *site < b.end())
                        .map(|(&start, _)| (entry, start))
                });
        match (hit, block_func.get(target)) {
            (Some((func, site_block)), Some(target_func)) if func == *target_func => {
                if let Some(f) = functions.get_mut(&func) {
                    f.inferred.insert((site_block, *target));
                    resolved_sites.insert(*site);
                }
            }
            _ => {}
        }
    }

    let mut callgraph = DiGraphMap::<u64, ()>::new();
    for e in functions.keys() {
        callgraph.add_node(*e);
    }
    // Noreturn calls: stub entries serving known-noreturn imports seed
    // the fixpoint; direct callers and tail jumps propagate (see
    // `plan_noreturn`). Flows are the stored walker flows, exactly as
    // edge building reads them below.
    let mut flows: BTreeMap<(u64, u64), Flow> = BTreeMap::new();
    for (entry, f) in &functions {
        for (start, block) in &f.blocks {
            if let Some(ctrl) = block_control(arch, block) {
                flows.insert(
                    (*entry, *start),
                    decoded
                        .get(&ctrl.addr)
                        .map(|d| d.flow)
                        .unwrap_or_else(|| flow_of(arch, ctrl)),
                );
            }
        }
    }
    let mut seeds = BTreeSet::new();
    for (&site, &i) in &stubs {
        if entries.contains(&site)
            && let Some(imp) = bin.imports.get(i)
            && is_noreturn_import(&imp.name)
        {
            seeds.insert(site);
        }
    }
    let plan = plan_noreturn(&functions, &flows, &seeds);
    // Block-end lookup for edge targets.
    let keys: Vec<u64> = functions.keys().copied().collect();
    let mut cfg_edges: Vec<(u64, u64, u64)> = Vec::new();
    // Callgraph edges carry the caller block: pruned blocks (past cuts)
    // must not contribute edges.
    let mut cg_edges: Vec<(u64, u64, u64)> = Vec::new();
    for entry in keys {
        let Some(f) = functions.get(&entry) else {
            continue;
        };
        for (start, block) in &f.blocks {
            let Some(ctrl) = block_control(arch, block) else {
                continue;
            };
            // Stored walker flow, never a fresh flow_of: Thumb instructions
            // inside an IT block decode without a condition suffix, so only
            // the walker's predicated flow keeps the fallthrough edge. On
            // MIPS32 `ctrl` is the branch (see `block_control`), whose
            // stored flow is the branch's own.
            let flow = decoded
                .get(&ctrl.addr)
                .map(|d| d.flow)
                .unwrap_or_else(|| flow_of(arch, ctrl));
            let end = block.end();
            match flow {
                Flow::Branch { target: Some(t) } => {
                    if f.blocks.contains_key(&t) {
                        cfg_edges.push((entry, *start, t));
                    } else if decoded.contains_key(&t)
                        && let Some(o) = owner(t)
                    {
                        cg_edges.push((entry, *start, o));
                    }
                }
                Flow::Branch { target: None } => {}
                Flow::CBranch { target } => {
                    if let Some(t) = target
                        && f.blocks.contains_key(&t)
                    {
                        cfg_edges.push((entry, *start, t));
                    }
                    if f.blocks.contains_key(&end) {
                        cfg_edges.push((entry, *start, end));
                    }
                }
                Flow::Call { target } => {
                    if let Some(t) = target
                        && decoded.contains_key(&t)
                        && let Some(o) = owner(t)
                    {
                        cg_edges.push((entry, *start, o));
                    }
                    // Noreturn calls never reach the next instruction:
                    // the fall-through edge is cut (see `plan_noreturn`).
                    if plan.cuts.contains(&(entry, *start)) {
                        continue;
                    }
                    if f.blocks.contains_key(&end) {
                        cfg_edges.push((entry, *start, end));
                    }
                }
                Flow::Ret => {}
                Flow::Seq => {
                    if f.blocks.contains_key(&end) {
                        cfg_edges.push((entry, *start, end));
                    }
                }
            }
        }
    }
    // Prune blocks reachable only through cut fall-throughs: they hold
    // bytes the walker decoded past noreturn calls (padding or data),
    // never real continuations. Blocks reachable without cuts (inferred
    // targets included) stay.
    let code: BTreeSet<u64> = functions
        .values()
        .flat_map(|f| f.blocks.keys().copied())
        .collect();
    let inf = inferred_map(&functions);
    let no_inf: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut pruned: Vec<(u64, u64)> = Vec::new();
    for (entry, f) in &functions {
        let fi = inf.get(entry).unwrap_or(&no_inf);
        let (uncut, _) = walk_function(f, &flows, fi, &plan.noreturn, &owner, &code, false);
        let (cut, _) = walk_function(f, &flows, fi, &plan.noreturn, &owner, &code, true);
        pruned.extend(uncut.difference(&cut).map(|b| (*entry, *b)));
    }
    for (entry, start) in &pruned {
        if let Some(f) = functions.get_mut(entry) {
            f.blocks.remove(start);
            f.cfg.remove_node(*start);
        }
    }
    for f in functions.values_mut() {
        f.inferred
            .retain(|(a, b)| f.blocks.contains_key(a) && f.blocks.contains_key(b));
    }
    for (func, a, b) in cfg_edges {
        if let Some(f) = functions.get_mut(&func)
            && f.blocks.contains_key(&a)
            && f.blocks.contains_key(&b)
        {
            f.cfg.add_edge(a, b, ());
        }
    }
    for (a, blk, b) in cg_edges {
        if functions
            .get(&a)
            .is_some_and(|f| f.blocks.contains_key(&blk))
            && functions.contains_key(&b)
        {
            callgraph.add_edge(a, b, ());
        }
    }
    // One record per cut call site that survived pruning (pruned sites
    // are unreachable padding; the surviving cut marks the real edge).
    for (func, block) in &plan.cuts {
        if let Some(site) = functions
            .get(func)
            .and_then(|f| f.blocks.get(block))
            .and_then(|b| b.insns.last())
            .map(|i| i.addr)
        {
            diagnostic_set.insert(Diagnostic {
                addr: site,
                kind: DiagnosticKind::NoreturnCut,
            });
        }
    }
    for (entry, f) in functions.iter_mut() {
        f.noreturn = plan.noreturn.contains(entry);
    }

    // Pass D: xrefs. Code from direct branch/call targets, data from
    // PC-relative accesses and x86-32 absolute immediates/displacements
    // into a segment, string refs where data lands in a recovered string.
    // Inferred edges add one provenance-marked `InferredCode` xref per
    // resolved site (single-slot) or per unique entry target (tables);
    // the single-slot `Data` slot xref above is retained, and table sites
    // add one `Data` xref per scanned slot.
    let mut xrefs: BTreeSet<(u64, XrefKind, u64)> = BTreeSet::new();
    for (&va, d) in &decoded {
        let target = match d.flow {
            Flow::Branch { target } | Flow::CBranch { target } | Flow::Call { target } => target,
            _ => None,
        };
        if let Some(t) = target {
            xrefs.insert((va, XrefKind::Code, t));
        }
        if let Some(m) = d.insn.mem_target
            && space.contains(m)
        {
            xrefs.insert((va, XrefKind::Data, m));
        }
        // ARM literal-pool loads (`ldr rX, [pc, #imm]`) resolve the pool
        // word above; the word's value is the real pointer, so reference
        // it too. Only the word form carries a pointer: the byte/halfword
        // literal loads read narrower values from the same pool shape.
        if matches!(d.arch, Arch::Arm32 | Arch::Thumb)
            && arm_base_mnem(&d.insn.mnem) == "ldr"
            && let Some(slot) = d.insn.mem_target
            && let Some(raw) = space.file_bytes_at(slot, 4)
        {
            let value = u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]));
            if space.contains(value) {
                xrefs.insert((va, XrefKind::Data, value));
            }
        }
        // Import rows: indirect slot references and direct stub/thunk
        // targets both resolve to the import's slot address.
        if let Some(i) = import_index(&slots, &stubs, target, d.insn.mem_target)
            && let Some(slot) = bin.imports.get(i).and_then(|imp| imp.address)
        {
            xrefs.insert((va, XrefKind::Import, slot));
        }
    }
    // ARM64 `adrp` decodes to its 4K page base; the page offset rides in
    // the next instruction (`add`/`ldr`). Where an adjacent same-block
    // pair resolves, the second instruction references the final address
    // too; the page-base row above is retained as the strict fallback.
    // ARM32 `movw`/`movt` pairs behave the same way (see
    // `resolve_movw_pair`): the low half rides in the first row, the high
    // half in the second. MIPS32 `lui` pairs behave the same way too (see
    // `resolve_mips_pair`): the high half rides in the first row, the low
    // half in the second (`addiu`/`addu`/load/store). RISC-V `auipc`
    // pairs behave the same way too (see `resolve_auipc_pair`): the page
    // rides in `auipc`, the low 12 bits in the next
    // `addi`/`addiw`/`lw`/`ld`/`sw`.
    for f in functions.values() {
        for block in f.blocks.values() {
            for pair in block.insns.windows(2) {
                if let Some(final_addr) = resolve_const_pair(&pair[0], &pair[1])
                    && space.contains(final_addr)
                {
                    xrefs.insert((pair[1].addr, XrefKind::Data, final_addr));
                }
            }
        }
    }
    for (site, target) in &jumps.pairs {
        if resolved_sites.contains(site) {
            xrefs.insert((*site, XrefKind::InferredCode, *target));
        }
    }
    for (site, slot) in &jumps.slots {
        if resolved_sites.contains(site) {
            xrefs.insert((*site, XrefKind::Data, *slot));
        }
    }
    // Loader-supplied plain Mach-O chained-fixup rebase targets
    // (slot -> target) as Data rows, like every other absolute-pointer
    // Data row; authenticated slots never reach this list (see
    // `loader::macho_chained_fixups`). Inserted before string recovery
    // so a target landing on a string also gains its String row below.
    // The per-kind Data cap further down bounds the total.
    for &(slot, target) in &bin.rebase_xrefs {
        if space.contains(slot) && space.contains(target) {
            xrefs.insert((slot, XrefKind::Data, target));
        }
    }
    let mut strings: Vec<StringHit> = Vec::new();
    for seg in &space.all {
        for mut h in strings::extract(
            &seg.data,
            strings::DEFAULT_MIN_LEN,
            strings::DEFAULT_MAX_HITS,
            Some(seg.vaddr),
        ) {
            let (section, executable) = locate_hit(&bin.sections, seg, h.vaddr);
            h.section = section;
            h.executable = executable;
            strings.push(h);
        }
    }
    strings.sort_by_key(|h| h.vaddr.unwrap_or(u64::MAX));
    let spans: Vec<(u64, u64)> = strings
        .iter()
        .filter_map(|h| {
            // String-xref recovery spans the byte-exact classic passes
            // only (ASCII plus ASCII-subset UTF-16). Multibyte hits
            // (UTF-8, BMP letters) are listing coverage: their shifted
            // readings of code and ASCII text would otherwise swallow
            // neighboring classic spans and reroute established string
            // refs, so they never participate in xref recovery.
            let len = match h.encoding {
                Encoding::Ascii => h.value.len() as u64,
                Encoding::Utf16Le | Encoding::Utf16Be => h.value.len() as u64 * 2,
                Encoding::Utf8 | Encoding::Utf16LeBmp | Encoding::Base64 => return None,
            };
            h.vaddr.map(|v| (v, v.wrapping_add(len)))
        })
        .collect();
    let span_index = StringSpanIndex::new(spans);
    let data_tos: Vec<(u64, u64)> = xrefs
        .iter()
        .filter(|(_, k, _)| *k == XrefKind::Data)
        .map(|(f, _, t)| (*f, *t))
        .collect();
    for (from, to) in data_tos {
        if let Some(s) = span_index.lookup(to) {
            xrefs.insert((from, XrefKind::String, s));
        }
    }
    let xrefs: Vec<Xref> = xrefs
        .into_iter()
        .map(|(from, kind, to)| Xref { from, to, kind })
        .collect();
    // Inferred rows count jointly against the `Code` budget so they cannot
    // evade the cap by relabeling; hard budgets stay [`Error::Limit`].
    let code_like = xrefs
        .iter()
        .filter(|x| matches!(x.kind, XrefKind::Code | XrefKind::InferredCode))
        .count();
    if code_like > MAX_XREFS_PER_KIND {
        return Err(Error::Limit(format!(
            "more than {MAX_XREFS_PER_KIND} {:?} xrefs",
            XrefKind::Code
        )));
    }
    for kind in [XrefKind::Data, XrefKind::String, XrefKind::Import] {
        if xrefs.iter().filter(|x| x.kind == kind).count() > MAX_XREFS_PER_KIND {
            return Err(Error::Limit(format!(
                "more than {MAX_XREFS_PER_KIND} {kind:?} xrefs"
            )));
        }
    }

    // Resolved sites leave the diagnostics set; failed and skipped sites
    // keep theirs.
    for site in &resolved_sites {
        diagnostic_set.remove(&Diagnostic {
            addr: *site,
            kind: DiagnosticKind::UnresolvedIndirectJump,
        });
    }
    let mut diagnostics = Diagnostics::collect(diagnostic_set.into_iter().collect(), false, 0);
    diagnostics.inferred_truncated = jumps.truncated;
    diagnostics.inferred_omitted = jumps.omitted;

    Ok(Analysis {
        arch,
        functions,
        callgraph,
        xrefs,
        to_index: OnceLock::new(),
        import_stubs: stubs,
        strings,
        diagnostics,
    })
}

/// Analyze a raw byte blob mapped at `base`, for tests and shellcode.
pub fn analyze_raw(bytes: &[u8], base: u64, arch: Arch, entry: Option<u64>) -> Result<Analysis> {
    let bin = load_raw(bytes, RawOptions { base, arch, entry })?;
    analyze(&bin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_of_maps_lift_ops() {
        let ret = Insn {
            addr: 0x1000,
            size: 1,
            bytes: vec![0xC3],
            mnem: "ret".to_string(),
            ops: Vec::new(),
            branch_target: None,
            mem_target: None,
            table_base: None,
            import: None,
            target_name: None,
            comment: None,
            string: None,
            operands: Vec::new(),
            thumb: false,
        };
        assert_eq!(flow_of(Arch::X86_64, &ret), Flow::Ret);
        let call = Insn {
            addr: 0x1000,
            size: 5,
            bytes: vec![0xE8, 0, 0, 0, 0],
            mnem: "call".to_string(),
            ops: vec!["0x1005".to_string()],
            branch_target: Some(0x1005),
            mem_target: None,
            table_base: None,
            import: None,
            target_name: None,
            comment: None,
            string: None,
            operands: Vec::new(),
            thumb: false,
        };
        assert_eq!(
            flow_of(Arch::X86_64, &call),
            Flow::Call {
                target: Some(0x1005)
            }
        );
    }

    #[test]
    fn pages_truncate_at_max_rows() {
        let items: Vec<u64> = (0..10).collect();
        assert_eq!(page_slice(&items, 0, usize::MAX).len(), 10);
        assert!(page_slice(&items, 0, 3) == [0, 1, 2]);
        assert!(page_slice(&items, 20, 5).is_empty());
    }

    #[test]
    fn block_id_is_stable() {
        let b = BasicBlock {
            start: 0x2007,
            insns: Vec::new(),
        };
        assert_eq!(b.id(0x2000), "block@0x2000+0x2007");
    }

    #[test]
    fn noreturn_import_names_are_exact() {
        for name in [
            "exit",
            "_exit",
            "_Exit",
            "abort",
            "quick_exit",
            "longjmp",
            "siglongjmp",
            "pthread_exit",
            "exit_group",
            "__assert_fail",
            "__assert_rtn",
            "__stack_chk_fail",
            "__fortify_fail",
            "_Unwind_Resume",
            "__cxa_throw",
            "__cxa_rethrow",
            "ExitProcess",
            "ExitThread",
            "TerminateProcess",
            "TerminateThread",
            "FatalExit",
            "os_fatal",
            // Mach-O `_` prefix convention.
            "_abort",
            "___stack_chk_fail",
            "_pthread_exit",
        ] {
            assert!(is_noreturn_import(name), "{name:?} is noreturn");
        }
        for name in [
            "foo",
            "myexit",
            "exit2",
            "exiting",
            "Exit",
            "ABORT",
            "abort_handler",
            "pthread_create",
            "",
        ] {
            assert!(!is_noreturn_import(name), "{name:?} returns");
        }
    }

    /// Eager pre-fix oracle: collect every candidate, sort, dedup, filter,
    /// cap. For ARM this is verbatim the old behavior; for x86 it is the
    /// specified sorted-prefix contract (the old code stopped over-budget
    /// inputs in collection order instead of sorting).
    fn oracle_seeds(arch: Arch, space: &AddrSpace, reached: &BTreeSet<u64>) -> Result<Vec<u64>> {
        let mut out: Vec<u64> = Vec::new();
        for seg in &space.exec {
            if arch == Arch::Aarch64 {
                let mut off = 0usize;
                while off + 4 <= seg.data.len() {
                    let raw = seg.data.get(off..off + 4).expect("word in bounds");
                    let w = u32::from_le_bytes(raw.try_into().expect("word converts"));
                    if (w & 0xFFC0_7FFF) == 0xA980_7BFD {
                        out.push(seg.vaddr.wrapping_add(off as u64));
                    }
                    off += 4;
                }
                continue;
            }
            if arch == Arch::Arm32 {
                let mut off = 0usize;
                while off + 4 <= seg.data.len() {
                    let raw = seg.data.get(off..off + 4).expect("word in bounds");
                    let w = u32::from_le_bytes(raw.try_into().expect("word converts"));
                    if is_arm_push_lr(w) {
                        out.push(seg.vaddr.wrapping_add(off as u64));
                    }
                    off += 4;
                }
                continue;
            }
            if arch == Arch::Thumb {
                let mut off = 0usize;
                while off + 2 <= seg.data.len() {
                    let raw = seg.data.get(off..off + 2).expect("halfword in bounds");
                    let hw = u16::from_le_bytes(raw.try_into().expect("halfword converts"));
                    if (hw & 0xFF00) == 0xB500 && (hw & 0x0100) != 0 {
                        out.push(seg.vaddr.wrapping_add(off as u64));
                    } else if off + 4 <= seg.data.len() {
                        let raw = seg.data.get(off..off + 4).expect("word in bounds");
                        let w = u32::from_le_bytes(raw.try_into().expect("word converts"));
                        if is_arm_push_lr(w) {
                            out.push(seg.vaddr.wrapping_add(off as u64));
                        }
                    }
                    off += 2;
                }
                continue;
            }
            if arch == Arch::Riscv32 || arch == Arch::Riscv64 {
                let mut off = 0usize;
                while off + 2 <= seg.data.len() {
                    let raw = seg.data.get(off..off + 2).expect("halfword in bounds");
                    let hw = u16::from_le_bytes(raw.try_into().expect("halfword converts"));
                    if is_riscv_c_addi16sp(hw) {
                        out.push(seg.vaddr.wrapping_add(off as u64));
                    } else if off + 4 <= seg.data.len() {
                        let raw = seg.data.get(off..off + 4).expect("word in bounds");
                        let w = u32::from_le_bytes(raw.try_into().expect("word converts"));
                        if is_riscv_addi_sp(w) {
                            out.push(seg.vaddr.wrapping_add(off as u64));
                        }
                    }
                    off += 2;
                }
                continue;
            }
            if arch == Arch::Mips32 {
                let mut off = 0usize;
                while off + 4 <= seg.data.len() {
                    let raw = seg.data.get(off..off + 4).expect("word in bounds");
                    let w = u32::from_le_bytes(raw.try_into().expect("word converts"));
                    if is_mips_addiu_sp(w) {
                        out.push(seg.vaddr.wrapping_add(off as u64));
                    }
                    off += 4;
                }
                continue;
            }
            for pat in prologue_patterns(arch) {
                for (i, win) in seg.data.windows(pat.len()).enumerate() {
                    if win != *pat {
                        continue;
                    }
                    let mut va = seg.vaddr.wrapping_add(i as u64);
                    if i > 0 && seg.data[i - 1] == 0x55 {
                        va = va.wrapping_sub(1);
                    }
                    out.push(va);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        let mut seeds: Vec<u64> = Vec::new();
        for va in out {
            if seeds.len() >= MAX_SEEDS {
                break;
            }
            if !reached.contains(&va) && decode_one(arch, space, va)?.is_some() {
                seeds.push(va);
            }
        }
        Ok(seeds)
    }

    fn seed_test_binary(arch: Arch, entry: Option<u64>, segs: Vec<(u64, Vec<u8>)>) -> LoadedBinary {
        LoadedBinary {
            format: crate::format::loader::BinaryFormat::Raw,
            arch,
            entry,
            segments: segs
                .into_iter()
                .map(|(vaddr, data)| Segment {
                    vaddr,
                    mem_size: data.len() as u64,
                    data,
                    readable: true,
                    writable: false,
                    executable: true,
                })
                .collect(),
            sections: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            symbols: Vec::new(),
            pdata_funcs: Vec::new(),
            tls_callbacks: Vec::new(),
            init_funcs: Vec::new(),
            func_starts: Vec::new(),
            debug_funcs: Vec::new(),
            relocatable: false,
            arm_hints: Default::default(),
            rebase_xrefs: Vec::new(),
        }
    }

    /// One match (`M`), decoder-rejected match (`U`), or junk (`J`) unit.
    fn seed_words(arch: Arch) -> (&'static [u8], &'static [u8], &'static [u8]) {
        match arch {
            Arch::Aarch64 => (
                &[0xFD, 0x7B, 0x80, 0xA9],
                &[0xFD, 0x7B, 0x80, 0xA9],
                &[0x1F, 0x20, 0x03, 0xD5],
            ),
            Arch::Arm32 => (
                &[0xF0, 0x40, 0x2D, 0xE9],
                &[0xF0, 0x40, 0x2D, 0xF9],
                &[0x1E, 0xFF, 0x2F, 0xE1],
            ),
            Arch::Thumb => (&[0xF0, 0xB5], &[0xF0, 0xB5], &[0x00, 0xBF]),
            // `addi sp, sp, -16`; the reserved `c.addi16sp` zero-immediate
            // form still decodes (no rejected form exists, so U behaves
            // as a second M, like Aarch64); `c.unimp` junk.
            Arch::Riscv32 | Arch::Riscv64 => {
                (&[0x13, 0x01, 0x01, 0xFF], &[0x01, 0x61], &[0x00, 0x00])
            }
            // `addiu sp, sp, -16`; every masked word decodes (no rejected
            // form exists, so U behaves as a second M, like Aarch64);
            // all-set junk.
            Arch::Mips32 => (
                &[0xF0, 0xFF, 0xBD, 0x27],
                &[0xF0, 0xFF, 0xBD, 0x27],
                &[0xFF, 0xFF, 0xFF, 0xFF],
            ),
            // `stwu r1, -16(r1)` big-endian; every masked word decodes (no
            // rejected form exists, so U behaves as a second M, like
            // Aarch64); all-set junk.
            Arch::Ppc32 | Arch::Ppc64 => (
                &[0x94, 0x21, 0xFF, 0xF0],
                &[0x94, 0x21, 0xFF, 0xF0],
                &[0xFF, 0xFF, 0xFF, 0xFF],
            ),
            Arch::X86_64 => (&[0x48, 0x89, 0xE5], &[0x48, 0x89, 0xE5], &[0x90]),
            Arch::X86_32 => (&[0x89, 0xE5], &[0x89, 0xE5], &[0x90]),
        }
    }

    /// Adversarial layout: out-of-order file order, an overlap with
    /// identical bytes (duplicate addresses), a wrapped segment, empty and
    /// short segments, and a zero-based segment.
    fn tricky_segments(arch: Arch) -> Vec<(u64, Vec<u8>)> {
        let (m, u, j) = seed_words(arch);
        let mut hi = Vec::new();
        for w in [m, j, m, u, j, m] {
            hi.extend_from_slice(w);
        }
        hi.push(0x00);
        if arch == Arch::Thumb {
            // 32-bit ARM-form word where the halfword is not a push; kept
            // halfword-aligned so the scan's word branch can hit it.
            hi.push(0x00);
            hi.extend_from_slice(&[0xF0, 0x40, 0x2D, 0xE9]);
        }
        if arch == Arch::X86_64 || arch == Arch::X86_32 {
            // Leading `push rbp`/`push ebp` steps the next match back a byte.
            hi.push(0x55);
            hi.extend_from_slice(m);
        }
        let mut lo = Vec::new();
        lo.extend_from_slice(j);
        lo.extend_from_slice(j);
        lo.extend_from_slice(&hi[..0x18.min(hi.len())]);
        let mut wrap = Vec::new();
        while wrap.len() + m.len() + j.len() <= 16 {
            wrap.extend_from_slice(m);
            wrap.extend_from_slice(j);
        }
        // End on a match so the wrapped-low tail holds a candidate.
        wrap.truncate(16 - m.len());
        wrap.extend_from_slice(m);
        let mut zero = Vec::new();
        for w in [m, j, m] {
            zero.extend_from_slice(w);
        }
        vec![
            (0x5000, hi),
            (0x4FF0, lo),
            (u64::MAX - 8, wrap),
            (0x6000, Vec::new()),
            (0x6100, vec![0x90]),
            (0, zero),
        ]
    }

    #[test]
    fn seed_streams_match_eager_oracle() {
        for arch in [
            Arch::Aarch64,
            Arch::Arm32,
            Arch::Thumb,
            Arch::X86_64,
            Arch::X86_32,
            Arch::Riscv32,
            Arch::Riscv64,
            Arch::Mips32,
        ] {
            let bin = seed_test_binary(arch, None, tricky_segments(arch));
            let space = AddrSpace::new(&bin);
            let reached: BTreeSet<u64> = [0x5000, 0x5001, 0x5002, 0x5003, 0x4FF0, u64::MAX, 1]
                .into_iter()
                .collect();
            let got =
                prologue_seeds(arch, &space, |va| reached.contains(&va)).expect("streaming seeds");
            let want = oracle_seeds(arch, &space, &reached).expect("oracle seeds");
            assert_eq!(got, want, "seed mismatch for {arch:?}");
            assert!(
                got.windows(2).all(|w| w[0] < w[1]),
                "seeds must be sorted and deduped for {arch:?}"
            );
        }
    }

    #[test]
    fn x86_wrap_edge_step_back_sorts_last() {
        // Pattern at the wrap point with a `0x55` step-back lands on
        // `u64::MAX`; it must sort after the high run, not first.
        let vaddr = u64::MAX - 4;
        let data = vec![
            0x48, 0x89, 0xE5, 0x90, 0x55, 0x48, 0x89, 0xE5, 0x48, 0x89, 0xE5,
        ];
        let bin = seed_test_binary(Arch::X86_64, None, vec![(vaddr, data)]);
        let space = AddrSpace::new(&bin);
        let reached = BTreeSet::new();
        let got = prologue_seeds(Arch::X86_64, &space, |va| reached.contains(&va)).expect("seeds");
        // `vaddr + 8` wraps to `3`, which is unmapped (`seg_at` uses plain
        // comparison), so it is offered first and rejected; the stashed
        // `u64::MAX` still sorts after the high run.
        assert_eq!(got, [vaddr, u64::MAX]);
        let want = oracle_seeds(Arch::X86_64, &space, &reached).expect("oracle");
        assert_eq!(got, want);
    }

    /// Drive Pass A plus entry computation over `bytes`, then resolve with
    /// an explicit edge budget. Mirrors [`analyze`] without block building.
    fn run_inferred_cap(
        bytes: &[u8],
        max_edges: usize,
    ) -> (Vec<(u64, u64)>, bool, usize, Vec<u64>) {
        let bin = load_raw(
            bytes,
            RawOptions {
                base: 0x1000,
                arch: Arch::X86_32,
                entry: Some(0x1000),
            },
        )
        .expect("raw loads");
        let space = AddrSpace::new(&bin);
        let mut walk = Walker::new(&space);
        let seeds = authoritative_seeds(&space, &bin, &[], AnalyzeOptions::default()).0;
        walk.run(seeds.clone()).expect("round one walks");
        let seeds2 = prologue_seeds(Arch::X86_32, &space, |va| walk.decoded.contains_key(&va))
            .expect("prologue scans");
        walk.run(seeds2.iter().map(|&a| (a, Arch::X86_32)).collect())
            .expect("round two walks");
        let mut entries: BTreeSet<u64> = BTreeSet::new();
        for s in seeds.iter().map(|(a, _)| a).chain(seeds2.iter()) {
            if walk.decoded.contains_key(s) {
                entries.insert(*s);
            }
        }
        let targets: Vec<u64> = walk.call_targets.iter().copied().collect();
        for t in targets {
            if walk.decoded.contains_key(&t) {
                entries.insert(t);
            }
        }
        let entry_list: Vec<u64> = entries.into_iter().collect();
        let jumps = resolve_indirect_jumps(
            &mut walk,
            Arch::X86_32,
            BinaryFormat::Raw,
            &space,
            &entry_list,
            max_edges,
        )
        .expect("resolution walks");
        (jumps.pairs, jumps.truncated, jumps.omitted, entry_list)
    }

    #[test]
    fn inferred_cap_reports_omissions_without_clipping() {
        // Two Pass-A-visible single-slot sites (x86-32, 27 bytes): the
        // entry calls 0x1010, each site jumps through its own slot at a
        // same-function ret.
        let bytes = vec![
            0xE8, 0x0B, 0x00, 0x00, 0x00, // 0x1000: call 0x1010
            0xFF, 0x25, 0x0B, 0x10, 0x00, 0x00, // 0x1005: jmp [0x100b]
            0x0F, 0x10, 0x00, 0x00, // 0x100b: dd 0x100f
            0xC3, // 0x100f: ret
            0xFF, 0x25, 0x16, 0x10, 0x00, 0x00, // 0x1010: jmp [0x1016]
            0x1A, 0x10, 0x00, 0x00, // 0x1016: dd 0x101a
            0xC3, // 0x101a: ret
        ];
        assert_eq!(bytes.len(), 27);
        // A budget of one resolves the first site and counts the skip
        // explicitly; the skipped site is left for the caller unresolved.
        let (pairs, truncated, omitted, entries) = run_inferred_cap(&bytes, 1);
        assert_eq!(entries, [0x1000, 0x1010]);
        assert_eq!(pairs, [(0x1005, 0x100F)]);
        assert!(truncated);
        assert_eq!(omitted, 1);
        // A full budget resolves both with clean accounting.
        let (pairs, truncated, omitted, _) = run_inferred_cap(&bytes, MAX_INFERRED_EDGES);
        assert_eq!(pairs, [(0x1005, 0x100F), (0x1010, 0x101A)]);
        assert!(!truncated);
        assert_eq!(omitted, 0);
    }

    #[test]
    fn table_cap_counts_unique_edges_against_shared_budget() {
        // One guarded x86-32 table site (base 0x1000): two slots, two
        // unique same-function ret targets, probe slot past the cap
        // window holding nop bytes (unmapped value, exact end).
        let mut bytes = vec![
            0x83, 0xF8, 0x01, // 0x1000: cmp eax,1
            0x73, 0x07, // 0x1003: jae 0x100c
            0xFF, 0x24, 0x85, 0x12, 0x10, 0x00, 0x00, // 0x1005: jmp [eax*4+0x1012]
            0xB8, 0x01, 0x00, 0x00, 0x00, // 0x100c: mov eax,1
            0xC3, // 0x1011: ret
            0x22, 0x10, 0x00, 0x00, // 0x1012: slot 0 -> 0x1022
            0x23, 0x10, 0x00, 0x00, // 0x1016: slot 1 -> 0x1023
        ];
        bytes.extend([0x90; 8]); // 0x101a: probe window (value unmapped)
        bytes.extend([0xC3, 0xC3]); // 0x1022/0x1023: bodies
        assert_eq!(bytes.len(), 36);
        // A budget below the unique-edge cost skips the whole site and
        // counts every edge that would have resolved, never a prefix.
        let (pairs, truncated, omitted, entries) = run_inferred_cap(&bytes, 1);
        assert_eq!(entries, [0x1000]);
        assert!(pairs.is_empty());
        assert!(truncated);
        assert_eq!(omitted, 2);
        // A full budget resolves both edges with clean accounting.
        let (pairs, truncated, omitted, _) = run_inferred_cap(&bytes, MAX_INFERRED_EDGES);
        assert_eq!(pairs, [(0x1005, 0x1022), (0x1005, 0x1023)]);
        assert!(!truncated);
        assert_eq!(omitted, 0);
    }

    #[test]
    fn seed_budget_truncates_accepted_prefix() {
        // 120k raw candidates with the first 12k reached: rejected rows must
        // not consume budget, so seeds are the next 100k accepted addresses.
        for arch in [
            Arch::Aarch64,
            Arch::Arm32,
            Arch::Thumb,
            Arch::X86_64,
            Arch::X86_32,
            Arch::Riscv32,
            Arch::Riscv64,
            Arch::Mips32,
        ] {
            let (m, _, _) = seed_words(arch);
            let base: u64 = 0x1_0000;
            let period = m.len() as u64;
            let raw: usize = 120_000;
            let mut data = Vec::with_capacity(raw * m.len());
            for _ in 0..raw {
                data.extend_from_slice(m);
            }
            let bin = seed_test_binary(arch, None, vec![(base, data)]);
            let space = AddrSpace::new(&bin);
            let reached: BTreeSet<u64> = (0..12_000).map(|i| base + i * period).collect();
            let got =
                prologue_seeds(arch, &space, |va| reached.contains(&va)).expect("streaming seeds");
            let want = oracle_seeds(arch, &space, &reached).expect("oracle seeds");
            assert_eq!(got.len(), MAX_SEEDS, "budget must fill for {arch:?}");
            assert_eq!(got, want, "truncated prefix mismatch for {arch:?}");
            assert_eq!(got[0], base + 12_000 * period);
            assert!(got.windows(2).all(|w| w[0] < w[1]));
        }
    }
}
