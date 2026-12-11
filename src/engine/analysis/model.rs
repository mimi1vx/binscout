use super::MAX_DIAGNOSTICS;
use crate::arch::Arch;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};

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
/// (see [`crate::project::store::FuncSeed`]).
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
    /// [`crate::engine::analysis::MAX_INFERRED_EDGES`].
    pub inferred_truncated: bool,
    /// Edges omitted by the [`crate::engine::analysis::MAX_INFERRED_EDGES`] cap (zero unless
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

#[cfg(test)]
mod tests {
    use super::{parse_diagnostic_kind, parse_xref_kind};
    use crate::engine::analysis::XrefKind;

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
        use crate::engine::analysis::DiagnosticKind;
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
}
