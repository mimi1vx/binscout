//! M2 disassembler: x86_64 via iced-x86, AArch64/ARM32/Thumb via
//! yaxpeax-arm, RISC-V 32/64 via rvdasm, MIPS32 via rabbitizer,
//! PowerPC 32/64 via powerpc.
//!
//! [`Disassembler::disasm_range`] decodes `bytes` assumed loaded at virtual
//! address `va`. Decoding stops at the first invalid opcode
//! ([`crate::error::Error::Invalid`]) or when `max_insns` would be exceeded
//! ([`crate::error::Error::Limit`]). [`Disassembler::disasm_range_partial`] (and the free
//! [`disasm_range_partial`]) instead return the valid prefix plus
//! [`PartialDisasm::error_at`], so agents keep the decodable instructions
//! rather than losing them to the first bad opcode.
//!
//! MIPS32 decodes fixed 4-byte little-endian words (big-endian containers
//! are rejected at load). Branch delay slots stay plain sequential rows
//! here; [`crate::engine::analysis`] keeps each delay slot in its branch's block.

mod aarch64;
mod armv7;
mod control;
mod mips;
mod pairs;
mod ppc;
mod riscv;
mod text;
mod x86;

use serde::{Deserialize, Serialize};

use crate::error::Result;

use self::aarch64::{disasm_aarch64, disasm_aarch64_partial, disasm_first_aarch64};
use self::armv7::{
    disasm_arm32, disasm_arm32_partial, disasm_first_arm32, disasm_first_thumb, disasm_thumb,
    disasm_thumb_partial,
};
use self::mips::{disasm_first_mips, disasm_mips, disasm_mips_partial};
use self::ppc::{disasm_first_ppc, disasm_ppc, disasm_ppc_partial};
use self::riscv::{disasm_first_riscv, disasm_riscv, disasm_riscv_partial};
use self::x86::{disasm_first_x86, disasm_x86, disasm_x86_partial};

pub use self::control::{ControlFlow, control_flow};

pub(crate) use self::armv7::{arm_base_mnem, it_block_len};
pub(crate) use self::control::{
    ARM_CBRANCH, ARM_CONDS, ARM_RETURN, ARM32_STORE, MIPS_CALL, MIPS_CBRANCH, PPC_CBRANCH_BASES,
    RISCV_CALL, RISCV_CBRANCH, X86_CALL, X86_JCC, X86_RETURN, is_arm_call, is_arm_cbranch,
    is_arm_return, is_arm32_ldm, is_arm32_store, is_mips_cbranch, is_riscv_cbranch, is_riscv_jump,
    is_x86_call, is_x86_jcc, is_x86_return, mips_is_uncond_branch, ppc_is_branch, ppc_is_call,
    ppc_is_cbranch, ppc_is_ret,
};
pub(crate) use self::pairs::{
    resolve_adrp_pair, resolve_auipc_pair, resolve_const_pair, resolve_mips_pair, resolve_movw_pair,
};

pub use crate::arch::Arch;

/// Default cap on instructions per [`Disassembler::disasm_range`] call.
pub const DEFAULT_MAX_INSNS: usize = 100_000;

impl Arch {
    /// Default disassembler for this architecture.
    #[must_use]
    pub fn disassembler(self) -> AnyDisasm {
        match self {
            Self::X86_64 => AnyDisasm::X86_64(X86_64Disasm::new()),
            Self::X86_32 => AnyDisasm::X86_32(X86_32Disasm::new()),
            Self::Aarch64 => AnyDisasm::Aarch64(Aarch64Disasm::new()),
            Self::Arm32 => AnyDisasm::Arm32(Arm32Disasm::new()),
            Self::Thumb => AnyDisasm::Thumb(ThumbDisasm::new()),
            Self::Riscv32 => AnyDisasm::Riscv32(Riscv32Disasm::new()),
            Self::Riscv64 => AnyDisasm::Riscv64(Riscv64Disasm::new()),
            Self::Mips32 => AnyDisasm::Mips32(Mips32Disasm::new()),
            Self::Ppc32 => AnyDisasm::Ppc32(Ppc32Disasm::new()),
            Self::Ppc64 => AnyDisasm::Ppc64(Ppc64Disasm::new()),
        }
    }
}

/// Structured x86 operand decoded from iced-x86 at disassembly time.
///
/// Additive typed form alongside [`Insn::ops`]: the strings stay the
/// display rendering (and the only cross-arch form), while `operands`
/// carries decoder facts in assembly order for x86 (`op_count` order).
/// AArch64/ARM32/Thumb rows report an empty vec: structured decode there
/// is a follow-up, never a silent mistranslation. Old rows without the
/// key still deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Operand {
    /// Register operand: lowercase iced name (`rax`, `eax`, `xmm0`) plus
    /// width in bits.
    Reg {
        /// Lowercase register name.
        reg: String,
        /// Width in bits.
        bits: u32,
    },
    /// Immediate operand: signed value plus width in bits. Unsigned
    /// immediates zero-extend; `imm8to*`/`imm32to64` sign-extend; 64-bit
    /// immediates wrap into `i64` bit-preservingly.
    Imm {
        /// Signed immediate value.
        value: i64,
        /// Width in bits.
        bits: u32,
    },
    /// Memory operand: base/index register names (lowercase, `None` when
    /// absent), scale, signed displacement, access width in bits, and the
    /// explicit segment prefix (`None` when no prefix; default DS/SS is
    /// not recorded). Absolute slots have no base/index with the address
    /// in `disp`; RIP-relative forms keep `base "rip"` with the signed
    /// offset in `disp`.
    Mem {
        /// Lowercase base register, if any.
        base: Option<String>,
        /// Lowercase index register, if any.
        index: Option<String>,
        /// Index scale (1 when no index).
        scale: u32,
        /// Signed displacement.
        disp: i64,
        /// Access width in bits (0 when unknown, e.g. `lea`).
        bits: u32,
        /// Explicit segment prefix, if any.
        segment: Option<String>,
    },
}

impl Operand {
    /// Lowercase register name when this is a register operand.
    #[must_use]
    pub fn as_reg(&self) -> Option<&str> {
        match self {
            Self::Reg { reg, .. } => Some(reg),
            _ => None,
        }
    }

    /// Immediate value when this is an immediate operand.
    #[must_use]
    pub fn as_imm(&self) -> Option<i64> {
        match self {
            Self::Imm { value, .. } => Some(*value),
            _ => None,
        }
    }

    /// `(base, disp)` when this is a plain base-plus-displacement memory
    /// operand with no index register.
    #[must_use]
    pub fn as_base_disp(&self) -> Option<(&str, i64)> {
        match self {
            Self::Mem {
                base, index, disp, ..
            } if index.is_none() => base.as_deref().map(|b| (b, *disp)),
            _ => None,
        }
    }
}

/// `(base, disp, bits)` when `op` is a stack-slot memory operand:
/// base is `rsp`/`esp`/`rbp`/`ebp` (case-insensitive) with no index
/// register. Anything else reports `None`.
#[must_use]
pub fn stack_slot(op: &Operand) -> Option<(&str, i64, u32)> {
    match op {
        Operand::Mem {
            base,
            index,
            disp,
            bits,
            ..
        } if index.is_none() => match base.as_deref() {
            Some(b)
                if b.eq_ignore_ascii_case("rsp")
                    || b.eq_ignore_ascii_case("esp")
                    || b.eq_ignore_ascii_case("rbp")
                    || b.eq_ignore_ascii_case("ebp") =>
            {
                Some((b, *disp, *bits))
            }
            _ => None,
        },
        _ => None,
    }
}

/// One decoded instruction.
///
/// JSON carries every address twice: the integer (`addr`, `branch_target`,
/// `mem_target`) plus its canonical `0x`-hex twin (`addr_hex`, ...), via
/// [`crate::protocol::addr_hex`]. Old rows without the twins still deserialize (the
/// twins are recomputed on serialize, never stored).
///
/// Render-time enrichment (never stored, filled by
/// [`crate::Project`] read paths): `target_name` names the branch target
/// (or data target when there is no branch), `comment` carries the
/// annotation at `addr`, and `string` previews the referenced string.
/// Old rows without these keys still deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Insn {
    /// Virtual address of the first byte.
    pub addr: u64,
    /// Length in bytes (x86: 1-15, AArch64/ARM32/MIPS32/PowerPC: always 4,
    /// Thumb and RISC-V: 2 or 4).
    pub size: u8,
    /// Raw instruction bytes.
    pub bytes: Vec<u8>,
    /// Lowercase mnemonic (`nop`, `ret`, `bl`, ...).
    pub mnem: String,
    /// Operand strings in assembly order.
    pub ops: Vec<String>,
    /// Absolute target for direct branches/calls, if any.
    pub branch_target: Option<u64>,
    /// Absolute address of a data access, if any: x86 RIP-relative memory
    /// operands, x86 absolute immediates and displacements (32-bit
    /// `push 0x402100`, `mov eax, [0x403000]`; 64-bit non-PIE
    /// `mov edi, <str>` = `bf imm32`, `mov eax, [abs32]`, `lea` with
    /// disp32), AArch64
    /// `adr`/`adrp`/literal loads, ARM32/Thumb PC-relative literal
    /// loads (`ldr r0, [pc, ...]`), the RISC-V `auipc` page base, and the
    /// MIPS32 `lui` high-halfword base (pairs resolve the exact address
    /// via `resolve_mips_pair`). MIPS32 has no PC-relative access.
    /// Distinct from [`Insn::branch_target`]: an indirect `call [rip+..]`
    /// reports its pointer slot here and `None` for `branch_target`.
    pub mem_target: Option<u64>,
    /// Typed base of a scaled-index table load (`jmp [index*scale+base]`),
    /// if any: x86 only, from the decoder's memory-operand fields (index
    /// register present, no base register, scale equal to the slot width,
    /// displacement as the table start). Never parsed from operand text;
    /// indexed forms report `None` for [`Insn::mem_target`], and plain
    /// absolute/RIP-relative slots report `None` here. ARM `tbb`/`tbh`
    /// carry no displacement and are excluded.
    #[serde(default)]
    pub table_base: Option<u64>,
    /// Name of the import this instruction calls through, if any:
    /// indirect `call`/`jmp` sites whose slot resolves to an import, and
    /// direct `call`/`jmp` sites targeting a PLT stub or import thunk.
    /// Pure agent-pivot annotation; never affects decoding. Old rows
    /// without the key still deserialize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import: Option<String>,
    /// Render-time display name of the branch target, or of the data
    /// target when there is no branch: rename wins over symbol-table and
    /// import names, with a `func@0x...` fallback for code targets.
    /// Pure listing annotation; never affects decoding. Old rows without
    /// the key still deserialize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    /// Render-time copy of the annotation comment at [`Insn::addr`], if
    /// any. Pure listing annotation; old rows without the key still
    /// deserialize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Render-time preview of the string referenced by the data target
    /// (escaped, clipped to [`STRING_PREVIEW_MAX_CHARS`] characters), if
    /// the target lands in a recovered string. Pure listing annotation;
    /// old rows without the key still deserialize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string: Option<String>,
    /// Structured x86 operands in decoder (`op_count`) order (see
    /// [`Operand`]). Empty for AArch64/ARM32/Thumb/RISC-V/MIPS32 and for
    /// rows decoded before typed operands existed. Omitted from JSON when empty so
    /// old goldens keep passing; `ops` stays the display form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operands: Vec<Operand>,
    /// Whether this instruction decoded in Thumb mode (32-bit ARM only).
    ///
    /// Always false on other architectures, including [`Arch::Arm32`]
    /// rows. Pure decode fact, like `size`: set by the range decoders,
    /// never edited by analysis or enrichment.
    #[serde(default)]
    pub thumb: bool,
}

/// Max characters in an [`Insn::string`] preview (counted after escaping).
pub const STRING_PREVIEW_MAX_CHARS: usize = 64;

/// Escape `value` for one-line display, clipped to
/// [`STRING_PREVIEW_MAX_CHARS`] characters.
///
/// Backslash and double quote are backslash-escaped, newline/carriage
/// return/tab become `\\n`/`\\r`/`\\t`, and any other character that
/// [`crate::decode::ident::hides_text`] (controls, bidirectional marks, invisible
/// format characters) becomes `\\u{...}`; printable text passes through
/// untouched. Clipping counts escaped characters, so the result is always
/// one line of at most [`STRING_PREVIEW_MAX_CHARS`] characters.
#[must_use]
pub fn string_preview(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        let escaped = match c {
            '\\' => "\\\\".to_string(),
            '"' => "\\\"".to_string(),
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => "\\t".to_string(),
            c if crate::decode::ident::hides_text(c) => format!("\\u{{{:x}}}", c as u32),
            c => c.to_string(),
        };
        if out.chars().count() + escaped.chars().count() > STRING_PREVIEW_MAX_CHARS {
            break;
        }
        out.push_str(&escaped);
    }
    out
}

impl Serialize for Insn {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut len = 13;
        for present in [
            self.import.is_some(),
            self.target_name.is_some(),
            self.comment.is_some(),
            self.string.is_some(),
            !self.operands.is_empty(),
        ] {
            if present {
                len += 1;
            }
        }
        let mut st = serializer.serialize_struct("Insn", len)?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("addr_hex", &crate::protocol::addr_hex(self.addr))?;
        st.serialize_field("size", &self.size)?;
        st.serialize_field("bytes", &self.bytes)?;
        st.serialize_field("mnem", &self.mnem)?;
        st.serialize_field("ops", &self.ops)?;
        st.serialize_field("branch_target", &self.branch_target)?;
        st.serialize_field(
            "branch_target_hex",
            &self.branch_target.map(crate::protocol::addr_hex),
        )?;
        st.serialize_field("mem_target", &self.mem_target)?;
        st.serialize_field(
            "mem_target_hex",
            &self.mem_target.map(crate::protocol::addr_hex),
        )?;
        st.serialize_field("table_base", &self.table_base)?;
        st.serialize_field(
            "table_base_hex",
            &self.table_base.map(crate::protocol::addr_hex),
        )?;
        st.serialize_field("thumb", &self.thumb)?;
        if self.import.is_some() {
            st.serialize_field("import", &self.import)?;
        } else {
            st.skip_field("import")?;
        }
        if self.target_name.is_some() {
            st.serialize_field("target_name", &self.target_name)?;
        } else {
            st.skip_field("target_name")?;
        }
        if self.comment.is_some() {
            st.serialize_field("comment", &self.comment)?;
        } else {
            st.skip_field("comment")?;
        }
        if self.string.is_some() {
            st.serialize_field("string", &self.string)?;
        } else {
            st.skip_field("string")?;
        }
        if !self.operands.is_empty() {
            st.serialize_field("operands", &self.operands)?;
        } else {
            st.skip_field("operands")?;
        }
        st.end()
    }
}

/// Address and reason of the first undecodable instruction in a partial
/// decode. The message names only the virtual address and opcode context;
/// it never carries host paths. JSON pairs `addr` with `addr_hex`
/// (see [`Insn`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DecodeError {
    /// Virtual address of the failing instruction.
    pub addr: u64,
    /// Human-readable reason (e.g. `x86 invalid opcode at 0x4 (64-bit)`).
    pub message: String,
}

impl Serialize for DecodeError {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("DecodeError", 3)?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("addr_hex", &crate::protocol::addr_hex(self.addr))?;
        st.serialize_field("message", &self.message)?;
        st.end()
    }
}

/// Prefix decode: the valid instructions plus the first failure, if any.
///
/// A clean range reports `error_at: None`; a range with trailing garbage
/// keeps every instruction before the first bad opcode and reports it in
/// `error_at`. Instruction-cap overruns are still [`crate::error::Error::Limit`], never a
/// partial result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialDisasm {
    /// Valid instructions before the first failure (empty when the first
    /// byte fails).
    pub insns: Vec<Insn>,
    /// First failure, or `None` for a clean decode.
    pub error_at: Option<DecodeError>,
}

/// Byte-range disassembler over already-loaded bytes.
pub trait Disassembler {
    /// Decode `bytes` loaded at `va`.
    ///
    /// # Errors
    /// [`crate::error::Error::Invalid`] on the first undecodable instruction,
    /// [`crate::error::Error::Limit`] if the range holds more than the cap.
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>>;

    /// Decode the valid prefix of `bytes` loaded at `va`.
    ///
    /// Returns every instruction before the first bad opcode plus
    /// `error_at` for it (`None` when the whole range decodes).
    ///
    /// # Errors
    /// [`crate::error::Error::Limit`] if the range holds more than the cap; undecodable
    /// bytes are reported in `error_at`, never as an error.
    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm>;
}

/// x86_64 disassembler (iced-x86).
#[derive(Debug, Clone, Copy)]
pub struct X86_64Disasm {
    max_insns: usize,
}

/// 32-bit x86 disassembler (iced-x86; covers DOS4GW/LE code for M1).
#[derive(Debug, Clone, Copy)]
pub struct X86_32Disasm {
    max_insns: usize,
}

/// AArch64 disassembler (yaxpeax-arm).
#[derive(Debug, Clone, Copy)]
pub struct Aarch64Disasm {
    max_insns: usize,
}

/// ARM32 disassembler in ARM mode (yaxpeax-arm armv7, fixed 4-byte words).
#[derive(Debug, Clone, Copy)]
pub struct Arm32Disasm {
    max_insns: usize,
}

/// Thumb disassembler (yaxpeax-arm armv7 in Thumb mode, mixed 2/4-byte).
#[derive(Debug, Clone, Copy)]
pub struct ThumbDisasm {
    max_insns: usize,
}

/// RISC-V 32-bit disassembler (rvdasm, mixed 2/4-byte with the C extension).
#[derive(Debug, Clone, Copy)]
pub struct Riscv32Disasm {
    max_insns: usize,
}

/// RISC-V 64-bit disassembler (rvdasm, mixed 2/4-byte with the C extension).
#[derive(Debug, Clone, Copy)]
pub struct Riscv64Disasm {
    max_insns: usize,
}

/// MIPS32 disassembler (rabbitizer, fixed 4-byte little-endian words).
#[derive(Debug, Clone, Copy)]
pub struct Mips32Disasm {
    max_insns: usize,
}

/// PowerPC 32-bit disassembler (powerpc crate, fixed 4-byte big-endian).
#[derive(Debug, Clone, Copy)]
pub struct Ppc32Disasm {
    max_insns: usize,
}

/// PowerPC 64-bit disassembler (powerpc crate, fixed 4-byte big-endian).
#[derive(Debug, Clone, Copy)]
pub struct Ppc64Disasm {
    max_insns: usize,
}

impl X86_64Disasm {
    /// Default instruction cap ([`DEFAULT_MAX_INSNS`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_insns: DEFAULT_MAX_INSNS,
        }
    }

    /// Custom instruction cap.
    #[must_use]
    pub fn with_limit(max_insns: usize) -> Self {
        Self { max_insns }
    }
}

impl Default for X86_64Disasm {
    fn default() -> Self {
        Self::new()
    }
}

impl X86_32Disasm {
    /// Default instruction cap ([`DEFAULT_MAX_INSNS`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_insns: DEFAULT_MAX_INSNS,
        }
    }

    /// Custom instruction cap.
    #[must_use]
    pub fn with_limit(max_insns: usize) -> Self {
        Self { max_insns }
    }
}

impl Default for X86_32Disasm {
    fn default() -> Self {
        Self::new()
    }
}

impl Aarch64Disasm {
    /// Default instruction cap ([`DEFAULT_MAX_INSNS`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_insns: DEFAULT_MAX_INSNS,
        }
    }

    /// Custom instruction cap.
    #[must_use]
    pub fn with_limit(max_insns: usize) -> Self {
        Self { max_insns }
    }
}

impl Default for Aarch64Disasm {
    fn default() -> Self {
        Self::new()
    }
}

impl Arm32Disasm {
    /// Default instruction cap ([`DEFAULT_MAX_INSNS`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_insns: DEFAULT_MAX_INSNS,
        }
    }

    /// Custom instruction cap.
    #[must_use]
    pub fn with_limit(max_insns: usize) -> Self {
        Self { max_insns }
    }
}

impl Default for Arm32Disasm {
    fn default() -> Self {
        Self::new()
    }
}

impl ThumbDisasm {
    /// Default instruction cap ([`DEFAULT_MAX_INSNS`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_insns: DEFAULT_MAX_INSNS,
        }
    }

    /// Custom instruction cap.
    #[must_use]
    pub fn with_limit(max_insns: usize) -> Self {
        Self { max_insns }
    }
}

impl Default for ThumbDisasm {
    fn default() -> Self {
        Self::new()
    }
}

impl Riscv32Disasm {
    /// Default instruction cap ([`DEFAULT_MAX_INSNS`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_insns: DEFAULT_MAX_INSNS,
        }
    }

    /// Custom instruction cap.
    #[must_use]
    pub fn with_limit(max_insns: usize) -> Self {
        Self { max_insns }
    }
}

impl Default for Riscv32Disasm {
    fn default() -> Self {
        Self::new()
    }
}

impl Riscv64Disasm {
    /// Default instruction cap ([`DEFAULT_MAX_INSNS`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_insns: DEFAULT_MAX_INSNS,
        }
    }

    /// Custom instruction cap.
    #[must_use]
    pub fn with_limit(max_insns: usize) -> Self {
        Self { max_insns }
    }
}

impl Default for Riscv64Disasm {
    fn default() -> Self {
        Self::new()
    }
}

impl Mips32Disasm {
    /// Default instruction cap ([`DEFAULT_MAX_INSNS`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_insns: DEFAULT_MAX_INSNS,
        }
    }

    /// Custom instruction cap.
    #[must_use]
    pub fn with_limit(max_insns: usize) -> Self {
        Self { max_insns }
    }
}

impl Default for Mips32Disasm {
    fn default() -> Self {
        Self::new()
    }
}

impl Ppc32Disasm {
    /// Default instruction cap ([`DEFAULT_MAX_INSNS`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_insns: DEFAULT_MAX_INSNS,
        }
    }

    /// Custom instruction cap.
    #[must_use]
    pub fn with_limit(max_insns: usize) -> Self {
        Self { max_insns }
    }
}

impl Default for Ppc32Disasm {
    fn default() -> Self {
        Self::new()
    }
}

impl Ppc64Disasm {
    /// Default instruction cap ([`DEFAULT_MAX_INSNS`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_insns: DEFAULT_MAX_INSNS,
        }
    }

    /// Custom instruction cap.
    #[must_use]
    pub fn with_limit(max_insns: usize) -> Self {
        Self { max_insns }
    }
}

impl Default for Ppc64Disasm {
    fn default() -> Self {
        Self::new()
    }
}

impl Disassembler for X86_64Disasm {
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>> {
        disasm_x86(bytes, va, self.max_insns, 64)
    }

    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm> {
        disasm_x86_partial(bytes, va, self.max_insns, 64)
    }
}

impl Disassembler for X86_32Disasm {
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>> {
        disasm_x86(bytes, va, self.max_insns, 32)
    }

    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm> {
        disasm_x86_partial(bytes, va, self.max_insns, 32)
    }
}

impl Disassembler for Aarch64Disasm {
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>> {
        disasm_aarch64(bytes, va, self.max_insns)
    }

    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm> {
        disasm_aarch64_partial(bytes, va, self.max_insns)
    }
}

impl Disassembler for Arm32Disasm {
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>> {
        disasm_arm32(bytes, va, self.max_insns)
    }

    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm> {
        disasm_arm32_partial(bytes, va, self.max_insns)
    }
}

impl Disassembler for ThumbDisasm {
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>> {
        disasm_thumb(bytes, va, self.max_insns)
    }

    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm> {
        disasm_thumb_partial(bytes, va, self.max_insns)
    }
}

impl Disassembler for Riscv32Disasm {
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>> {
        disasm_riscv(bytes, va, self.max_insns, 32)
    }

    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm> {
        disasm_riscv_partial(bytes, va, self.max_insns, 32)
    }
}

impl Disassembler for Riscv64Disasm {
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>> {
        disasm_riscv(bytes, va, self.max_insns, 64)
    }

    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm> {
        disasm_riscv_partial(bytes, va, self.max_insns, 64)
    }
}

impl Disassembler for Mips32Disasm {
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>> {
        disasm_mips(bytes, va, self.max_insns)
    }

    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm> {
        disasm_mips_partial(bytes, va, self.max_insns)
    }
}

impl Disassembler for Ppc32Disasm {
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>> {
        disasm_ppc(bytes, va, self.max_insns, false)
    }

    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm> {
        disasm_ppc_partial(bytes, va, self.max_insns, false)
    }
}

impl Disassembler for Ppc64Disasm {
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>> {
        disasm_ppc(bytes, va, self.max_insns, true)
    }

    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm> {
        disasm_ppc_partial(bytes, va, self.max_insns, true)
    }
}

/// Arch-dispatched disassembler (object-safe use of [`Disassembler`]).
#[derive(Debug, Clone, Copy)]
pub enum AnyDisasm {
    /// 64-bit x86 backend.
    X86_64(X86_64Disasm),
    /// 32-bit x86 backend.
    X86_32(X86_32Disasm),
    /// AArch64 backend.
    Aarch64(Aarch64Disasm),
    /// ARM32 (ARM mode) backend.
    Arm32(Arm32Disasm),
    /// Thumb backend.
    Thumb(ThumbDisasm),
    /// RISC-V 32-bit backend.
    Riscv32(Riscv32Disasm),
    /// RISC-V 64-bit backend.
    Riscv64(Riscv64Disasm),
    /// MIPS32 backend.
    Mips32(Mips32Disasm),
    /// PowerPC 32-bit backend.
    Ppc32(Ppc32Disasm),
    /// PowerPC 64-bit backend.
    Ppc64(Ppc64Disasm),
}

impl Disassembler for AnyDisasm {
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>> {
        match self {
            Self::X86_64(d) => d.disasm_range(bytes, va),
            Self::X86_32(d) => d.disasm_range(bytes, va),
            Self::Aarch64(d) => d.disasm_range(bytes, va),
            Self::Arm32(d) => d.disasm_range(bytes, va),
            Self::Thumb(d) => d.disasm_range(bytes, va),
            Self::Riscv32(d) => d.disasm_range(bytes, va),
            Self::Riscv64(d) => d.disasm_range(bytes, va),
            Self::Mips32(d) => d.disasm_range(bytes, va),
            Self::Ppc32(d) => d.disasm_range(bytes, va),
            Self::Ppc64(d) => d.disasm_range(bytes, va),
        }
    }

    fn disasm_range_partial(&self, bytes: &[u8], va: u64) -> Result<PartialDisasm> {
        match self {
            Self::X86_64(d) => d.disasm_range_partial(bytes, va),
            Self::X86_32(d) => d.disasm_range_partial(bytes, va),
            Self::Aarch64(d) => d.disasm_range_partial(bytes, va),
            Self::Arm32(d) => d.disasm_range_partial(bytes, va),
            Self::Thumb(d) => d.disasm_range_partial(bytes, va),
            Self::Riscv32(d) => d.disasm_range_partial(bytes, va),
            Self::Riscv64(d) => d.disasm_range_partial(bytes, va),
            Self::Mips32(d) => d.disasm_range_partial(bytes, va),
            Self::Ppc32(d) => d.disasm_range_partial(bytes, va),
            Self::Ppc64(d) => d.disasm_range_partial(bytes, va),
        }
    }
}

/// One-shot decode without holding a disassembler value.
pub fn disasm_range(arch: Arch, bytes: &[u8], va: u64, max_insns: usize) -> Result<Vec<Insn>> {
    match arch {
        Arch::X86_64 => disasm_x86(bytes, va, max_insns, 64),
        Arch::X86_32 => disasm_x86(bytes, va, max_insns, 32),
        Arch::Aarch64 => disasm_aarch64(bytes, va, max_insns),
        Arch::Arm32 => disasm_arm32(bytes, va, max_insns),
        Arch::Thumb => disasm_thumb(bytes, va, max_insns),
        Arch::Riscv32 => disasm_riscv(bytes, va, max_insns, 32),
        Arch::Riscv64 => disasm_riscv(bytes, va, max_insns, 64),
        Arch::Mips32 => disasm_mips(bytes, va, max_insns),
        Arch::Ppc32 => disasm_ppc(bytes, va, max_insns, false),
        Arch::Ppc64 => disasm_ppc(bytes, va, max_insns, true),
    }
}

/// One-shot prefix decode: valid instructions plus `error_at` for the first
/// bad opcode (`None` when the whole range decodes).
///
/// Cap overruns are still [`crate::error::Error::Limit`]; undecodable bytes are data, not
/// an error.
///
/// # Errors
/// [`crate::error::Error::Limit`] if the range holds more than `max_insns`.
pub fn disasm_range_partial(
    arch: Arch,
    bytes: &[u8],
    va: u64,
    max_insns: usize,
) -> Result<PartialDisasm> {
    match arch {
        Arch::X86_64 => disasm_x86_partial(bytes, va, max_insns, 64),
        Arch::X86_32 => disasm_x86_partial(bytes, va, max_insns, 32),
        Arch::Aarch64 => disasm_aarch64_partial(bytes, va, max_insns),
        Arch::Arm32 => disasm_arm32_partial(bytes, va, max_insns),
        Arch::Thumb => disasm_thumb_partial(bytes, va, max_insns),
        Arch::Riscv32 => disasm_riscv_partial(bytes, va, max_insns, 32),
        Arch::Riscv64 => disasm_riscv_partial(bytes, va, max_insns, 64),
        Arch::Mips32 => disasm_mips_partial(bytes, va, max_insns),
        Arch::Ppc32 => disasm_ppc_partial(bytes, va, max_insns, false),
        Arch::Ppc64 => disasm_ppc_partial(bytes, va, max_insns, true),
    }
}

/// Decode only the first instruction in `bytes` (loaded at `va`).
///
/// Uses the same decoder options and the same [`Insn`] conversion as the
/// range decoders, but stops after one instruction: trailing bytes are never
/// formatted or allocated, and trailing garbage cannot change the first
/// result. An empty input reports `Ok(None)`; an undecodable or truncated
/// first instruction is [`crate::error::Error::Invalid`], never a partial result.
///
/// # Errors
/// [`crate::error::Error::Invalid`] when the first instruction does not decode.
pub fn disasm_first(arch: Arch, bytes: &[u8], va: u64) -> Result<Option<Insn>> {
    match arch {
        Arch::X86_64 => disasm_first_x86(bytes, va, 64),
        Arch::X86_32 => disasm_first_x86(bytes, va, 32),
        Arch::Aarch64 => disasm_first_aarch64(bytes, va),
        Arch::Arm32 => disasm_first_arm32(bytes, va),
        Arch::Thumb => disasm_first_thumb(bytes, va),
        Arch::Riscv32 => disasm_first_riscv(bytes, va, 32),
        Arch::Riscv64 => disasm_first_riscv(bytes, va, 64),
        Arch::Mips32 => disasm_first_mips(bytes, va),
        Arch::Ppc32 => disasm_first_ppc(bytes, va, false),
        Arch::Ppc64 => disasm_first_ppc(bytes, va, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_preview_passes_plain_text_through() {
        assert_eq!(string_preview("Hello"), "Hello");
        assert_eq!(string_preview(""), "");
    }

    #[test]
    fn string_preview_escapes_quote_backslash_and_controls() {
        assert_eq!(string_preview("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(string_preview("a\nb\rc\td"), "a\\nb\\rc\\td");
        assert_eq!(string_preview("a\x07b"), "a\\u{7}b");
    }

    #[test]
    fn string_preview_escapes_bidi_and_format_chars() {
        // Overrides/isolates, zero-width marks, BOM/ZWNBSP and the line
        // separator are not controls, so `is_control` alone passed them
        // through raw; they now become visible escapes like controls.
        assert_eq!(
            string_preview("a\u{202e}b\u{2066}c\u{200b}d\u{feff}e\u{2028}f"),
            "a\\u{202e}b\\u{2066}c\\u{200b}d\\u{feff}e\\u{2028}f"
        );
        // Existing escapes keep their short forms (no double-escaping of
        // `\n`, `\"` or `\\` into `\u{...}` forms).
        assert_eq!(string_preview("a\n\u{202e}\\\"b"), "a\\n\\u{202e}\\\\\\\"b");
        // Clipping counts the `\u{202e}` escape (8 chars) atomically:
        // eight of them exactly fill the 64-character preview.
        let preview = string_preview(&"\u{202e}".repeat(20));
        assert_eq!(preview, "\\u{202e}".repeat(8));
        assert_eq!(preview.chars().count(), STRING_PREVIEW_MAX_CHARS);
        assert!(!preview.contains('\u{202e}'));
    }

    #[test]
    fn string_preview_clips_to_64_escaped_chars() {
        let long = "x".repeat(100);
        let preview = string_preview(&long);
        assert_eq!(preview.chars().count(), STRING_PREVIEW_MAX_CHARS);
        assert_eq!(preview, "x".repeat(64));
        // A leading quote costs two escaped characters of budget.
        let preview = string_preview(&format!("\"{long}"));
        assert_eq!(preview.chars().count(), STRING_PREVIEW_MAX_CHARS);
        assert!(preview.starts_with("\\\""));
    }
}
