//! M2 disassembler: x86_64 via iced-x86, AArch64/ARM32/Thumb via
//! yaxpeax-arm, RISC-V 32/64 via rvdasm, MIPS32 via rabbitizer,
//! PowerPC 32/64 via powerpc.
//!
//! [`Disassembler::disasm_range`] decodes `bytes` assumed loaded at virtual
//! address `va`. Decoding stops at the first invalid opcode
//! ([`Error::Invalid`]) or when `max_insns` would be exceeded
//! ([`Error::Limit`]). [`Disassembler::disasm_range_partial`] (and the free
//! [`disasm_range_partial`]) instead return the valid prefix plus
//! [`PartialDisasm::error_at`], so agents keep the decodable instructions
//! rather than losing them to the first bad opcode.
//!
//! MIPS32 decodes fixed 4-byte little-endian words (big-endian containers
//! are rejected at load). Branch delay slots stay plain sequential rows
//! here; [`crate::analysis`] keeps each delay slot in its branch's block.

use iced_x86::{
    Decoder, DecoderOptions, Formatter as _, Instruction, IntelFormatter, OpKind, Register,
};
use powerpc::{Extensions as PpcExtensions, Ins as PpcIns};
use rabbitizer::isa::IsaVersion as MipsIsa;
use rabbitizer::operands::DefaultLabelDisplay as MipsLabelDisplay;
use rabbitizer::{
    Instruction as MipsInstruction, InstructionDisplayFlags as MipsDisplayFlags,
    InstructionFlags as MipsFlags, Vram as MipsVram,
};
use rvdasm::disassembler::{Disassembler as RiscvDecoder, Xlen as RiscvXlen};
use rvdasm::insn::Insn as RiscvInsn;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use yaxpeax_arch::Decoder as ArmDecoder;
use yaxpeax_arm::armv7::{
    ConditionCode as ArmV7Condition, InstDecoder as ArmV7Decoder, Instruction as ArmV7Instruction,
    Opcode as ArmV7Opcode, Operand as ArmV7Operand,
};
use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand as A64Operand};

use crate::error::{Error, Result};

/// Default cap on instructions per [`Disassembler::disasm_range`] call.
pub const DEFAULT_MAX_INSNS: usize = 100_000;

/// Target architecture for disassembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    /// 64-bit x86.
    X86_64,
    /// 32-bit x86 (LE/DOS code).
    X86_32,
    /// 64-bit ARM.
    Aarch64,
    /// 32-bit ARM (ARM mode, fixed 4-byte instructions).
    Arm32,
    /// 32-bit ARM (Thumb mode, mixed 2/4-byte instructions).
    Thumb,
    /// 32-bit RISC-V (mixed 2/4-byte instructions with the C extension).
    Riscv32,
    /// 64-bit RISC-V (mixed 2/4-byte instructions with the C extension).
    Riscv64,
    /// 32-bit MIPS (fixed 4-byte little-endian instructions).
    Mips32,
    /// 32-bit PowerPC (fixed 4-byte big-endian instructions, base ISA).
    Ppc32,
    /// 64-bit PowerPC (fixed 4-byte big-endian instructions, base ISA).
    Ppc64,
}

impl Arch {
    /// Whether this is an x86 mode (32- or 64-bit).
    ///
    /// Corpus signatures scoped to "any x86" match exactly these modes;
    /// ARM-family modes never match x86 byte idioms.
    #[must_use]
    pub fn is_x86(self) -> bool {
        matches!(self, Self::X86_64 | Self::X86_32)
    }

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
/// [`crate::ident::hides_text`] (controls, bidirectional marks, invisible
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
            c if crate::ident::hides_text(c) => format!("\\u{{{:x}}}", c as u32),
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
/// `error_at`. Instruction-cap overruns are still [`Error::Limit`], never a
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
    /// [`Error::Invalid`] on the first undecodable instruction,
    /// [`Error::Limit`] if the range holds more than the cap.
    fn disasm_range(&self, bytes: &[u8], va: u64) -> Result<Vec<Insn>>;

    /// Decode the valid prefix of `bytes` loaded at `va`.
    ///
    /// Returns every instruction before the first bad opcode plus
    /// `error_at` for it (`None` when the whole range decodes).
    ///
    /// # Errors
    /// [`Error::Limit`] if the range holds more than the cap; undecodable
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
/// Cap overruns are still [`Error::Limit`]; undecodable bytes are data, not
/// an error.
///
/// # Errors
/// [`Error::Limit`] if the range holds more than `max_insns`.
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
/// first instruction is [`Error::Invalid`], never a partial result.
///
/// # Errors
/// [`Error::Invalid`] when the first instruction does not decode.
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

fn limit_err(max_insns: usize) -> Error {
    Error::Limit(format!("more than {max_insns} instructions in range"))
}

/// Legacy x86 prefixes (plus the CET/MPX/HLE prefix words iced-x86 folds
/// into formatted text: `notrack`, `bnd`, `xacquire`, `xrelease`).
/// [`split_asm`]
/// strips these so the mnemonic is the real operation (`rep movsb` becomes
/// `movsb`, `lock add ..` becomes `add`); no ARM backend prints these words
/// as a mnemonic head, so the strip is x86-only in effect.
const X86_PREFIXES: &[&str] = &[
    "rep", "repe", "repne", "lock", "notrack", "bnd", "xacquire", "xrelease",
];

/// Split `mnem op1, op2` into a lowercase mnemonic and operand strings.
///
/// iced-x86 folds legacy prefixes into the formatted text
/// (`rep movsb`, `lock add ..`), which would otherwise surface as bogus
/// `rep`/`lock` mnemonics. [`X86_PREFIXES`] are stripped here so both the
/// disassembly listing and the IR lift see the real operation; operand
/// immediates leave iced-x86 in MASM suffix form (`402100h`), so each
/// operand goes through [`masm_to_hex`] so agents only ever see `0x` form.
///
/// Commas inside `[...]`/`{...}` never split: `ldr pc, [pc, #-4]` keeps
/// `[pc, #-4]` as one operand and `ldm r0, {r1, r2}` keeps `{r1, r2}`.
fn split_asm(text: &str) -> (String, Vec<String>) {
    let text = text.trim();
    let (mut head, mut tail) = match text.find(char::is_whitespace) {
        Some(i) => (&text[..i], text[i..].trim()),
        None => (text, ""),
    };
    // At most one prefix is ever present, but loop against the table length
    // so stacked prefixes (`lock` + `rep`) still terminate.
    for _ in 0..X86_PREFIXES.len() {
        if !X86_PREFIXES.contains(&head.to_ascii_lowercase().as_str()) {
            break;
        }
        match tail.find(char::is_whitespace) {
            Some(i) => {
                head = &tail[..i];
                tail = tail[i..].trim();
            }
            None => {
                head = tail;
                tail = "";
                break;
            }
        }
    }
    let ops = if tail.is_empty() {
        Vec::new()
    } else {
        split_operands(tail)
            .into_iter()
            .map(|s| masm_to_hex(s.trim()))
            .collect()
    };
    (head.to_lowercase(), ops)
}

/// Split an operand tail on commas at bracket/brace depth 0.
///
/// `[`/`{` nest one level deeper, `]`/`}` come back out (saturating at 0
/// so a stray closer cannot swallow the rest of the line); commas at
/// depth 0 separate operands, anything nested is operand-internal
/// (`[pc, #-4]`, `{r1, r2}`).
fn split_operands(tail: &str) -> Vec<&str> {
    let mut depth: u32 = 0;
    let mut start = 0;
    let bytes = tail.as_bytes();
    let mut ends: Vec<usize> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'[' | b'{' => depth = depth.saturating_add(1),
            b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                ends.push(i);
            }
            _ => {}
        }
        i += 1;
    }
    let mut splits: Vec<&str> = Vec::with_capacity(ends.len() + 1);
    for end in ends {
        splits.push(&tail[start..end]);
        start = end + 1;
    }
    splits.push(&tail[start..]);
    splits
}

/// Rewrite MASM-suffixed hex inside one operand as canonical `0x`-hex.
///
/// iced-x86's `IntelFormatter` emits `402100h` / `0052C2E0h` (with a leading
/// `0` when the digits start with `A`-`F`, e.g. `0FFFFFFFFh`). Only words
/// that start with a decimal digit qualify, so registers (`ah`, `bh`),
/// keywords (`short`, `near`, `ptr`), and symbols pass through untouched;
/// every other character (brackets, `+`, spaces) is preserved verbatim.
fn masm_to_hex(op: &str) -> String {
    let mut out = String::with_capacity(op.len());
    let mut word = String::new();
    for c in op.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
        } else {
            out.push_str(&masm_word(&word));
            word.clear();
            out.push(c);
        }
    }
    out.push_str(&masm_word(&word));
    out
}

/// Rewrite one word of [`masm_to_hex`]: `402100h` becomes `0x402100`.
fn masm_word(word: &str) -> String {
    let b = word.as_bytes();
    let is_suffixed = b.len() >= 2
        && b[0].is_ascii_digit()
        && (b[b.len() - 1] == b'h' || b[b.len() - 1] == b'H')
        && b[..b.len() - 1].iter().all(|c| c.is_ascii_hexdigit());
    if !is_suffixed {
        return word.to_string();
    }
    let digits = &word[..word.len() - 1];
    match u64::from_str_radix(digits, 16) {
        Ok(v) => crate::protocol::addr_hex(v),
        Err(_) => format!("0x{}", digits.to_ascii_lowercase()),
    }
}

fn disasm_x86(bytes: &[u8], va: u64, max_insns: usize, bitness: u32) -> Result<Vec<Insn>> {
    let partial = disasm_x86_partial(bytes, va, max_insns, bitness)?;
    match partial.error_at {
        Some(e) => Err(Error::Invalid(e.message)),
        None => Ok(partial.insns),
    }
}

thread_local! {
    /// Reused x86 format scratch for single-instruction decodes.
    ///
    /// [`disasm_first`] runs once per decoded instruction during the Pass-A
    /// walk, so a fresh [`IntelFormatter`] plus text buffer per call is pure
    /// churn; the range decoders already reuse one instance per call.
    /// Thread-local because decoding may run on any thread.
    static FIRST_FORMATTER: RefCell<IntelFormatter> = RefCell::new(IntelFormatter::new());
    static FIRST_TEXT: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Decode only the first x86 instruction in `bytes` (loaded at `va`).
///
/// Uses the same [`Decoder`] options (`DecoderOptions::NONE`, IP `va`) and
/// the same [`x86_insn`] conversion as [`disasm_x86_partial`], but stops
/// after one instruction instead of formatting the whole window. Returns
/// [`Error::Invalid`] with the same message the range decoder reports when
/// the first instruction is undecodable or truncated.
///
/// # Errors
/// [`Error::Invalid`] when the first instruction does not decode.
fn disasm_first_x86(bytes: &[u8], va: u64, bitness: u32) -> Result<Option<Insn>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    // x86 instructions are at most 15 bytes; the window bound mirrors the
    // old shrink-and-retry prefix and cannot change the first decode.
    let win = &bytes[..bytes.len().min(15)];
    let mut decoder = Decoder::new(bitness, win, DecoderOptions::NONE);
    decoder.set_ip(va);
    let addr = decoder.ip();
    let start = decoder.position();
    let insn = decoder.decode();
    if insn.is_invalid() {
        return Err(Error::Invalid(format!(
            "x86 invalid opcode at {addr:#x} ({bitness}-bit)"
        )));
    }
    let size = insn.len();
    let Some(raw) = win.get(start..start + size).map(<[u8]>::to_vec) else {
        return Err(Error::Invalid(format!(
            "x86 invalid opcode at {addr:#x} ({bitness}-bit)"
        )));
    };
    FIRST_FORMATTER.with(|formatter| {
        FIRST_TEXT.with(|text| {
            let mut formatter = formatter.borrow_mut();
            let mut text = text.borrow_mut();
            Ok(Some(x86_insn(
                &insn,
                addr,
                raw,
                bitness,
                &mut formatter,
                &mut text,
            )))
        })
    })
}

/// Lowercase iced register name (`rax`, `xmm0`, `rip`).
fn reg_name(reg: Register) -> String {
    format!("{reg:?}").to_lowercase()
}

/// Register width in bits (0 for [`Register::None`]).
fn reg_bits(reg: Register) -> u32 {
    u32::try_from(reg.size()).unwrap_or(0).saturating_mul(8)
}

/// Signed memory displacement for one iced instruction.
///
/// Absolute slots (no base, no index) keep the address zero-extended;
/// every other shape sign-extends per `memory_displ_size`, so
/// `[rbp-0x10]` reports `-16`.
fn mem_disp(insn: &Instruction) -> i64 {
    let base = insn.memory_base();
    let index = insn.memory_index();
    if base == Register::None && index == Register::None {
        return insn.memory_displacement64() as i64;
    }
    match insn.memory_displ_size() {
        0 => 0,
        1 => i64::from(insn.memory_displacement64() as u8 as i8),
        2 => i64::from(insn.memory_displacement64() as u16 as i16),
        4 => i64::from(insn.memory_displacement32() as i32),
        _ => insn.memory_displacement64() as i64,
    }
}

/// Explicit segment prefix, if any (default DS/SS is not recorded).
fn seg_prefix(insn: &Instruction) -> Option<String> {
    let seg = insn.segment_prefix();
    (seg != Register::None).then(|| reg_name(seg))
}

/// Structured x86 operands in decoder (`op_count`) order.
///
/// Maps every iced operand kind: registers, immediates (unsigned kinds
/// zero-extend, `imm8to*`/`imm32to64` sign-extend, 64-bit wraps), direct
/// branches (absolute target as an immediate), plain memory (typed
/// base/index/scale/disp), and the implicit string-operation slots
/// (`seg:[rsi]`/`es:[rdi]` families) as memory with their fixed base.
fn x86_operands(insn: &Instruction) -> Vec<Operand> {
    let mut out = Vec::with_capacity(insn.op_count() as usize);
    for op in 0..insn.op_count() {
        let operand = match insn.op_kind(op) {
            OpKind::Register => {
                let reg = insn.op_register(op);
                Operand::Reg {
                    reg: reg_name(reg),
                    bits: reg_bits(reg),
                }
            }
            OpKind::Memory => {
                let base = insn.memory_base();
                let index = insn.memory_index();
                let bits = u32::try_from(insn.memory_size().size())
                    .unwrap_or(0)
                    .saturating_mul(8);
                Operand::Mem {
                    base: (base != Register::None).then(|| reg_name(base)),
                    index: (index != Register::None).then(|| reg_name(index)),
                    scale: insn.memory_index_scale(),
                    disp: mem_disp(insn),
                    bits,
                    segment: seg_prefix(insn),
                }
            }
            OpKind::Immediate8 => Operand::Imm {
                value: i64::from(insn.immediate8()),
                bits: 8,
            },
            OpKind::Immediate8_2nd => Operand::Imm {
                value: i64::from(insn.immediate8_2nd()),
                bits: 8,
            },
            OpKind::Immediate16 => Operand::Imm {
                value: i64::from(insn.immediate16()),
                bits: 16,
            },
            OpKind::Immediate32 => Operand::Imm {
                value: i64::from(insn.immediate32()),
                bits: 32,
            },
            OpKind::Immediate64 => Operand::Imm {
                value: insn.immediate64() as i64,
                bits: 64,
            },
            OpKind::Immediate8to16 => Operand::Imm {
                value: i64::from(insn.immediate8to16()),
                bits: 16,
            },
            OpKind::Immediate8to32 => Operand::Imm {
                value: i64::from(insn.immediate8to32()),
                bits: 32,
            },
            OpKind::Immediate8to64 => Operand::Imm {
                value: insn.immediate8to64(),
                bits: 64,
            },
            OpKind::Immediate32to64 => Operand::Imm {
                value: insn.immediate32to64(),
                bits: 64,
            },
            OpKind::NearBranch16 => Operand::Imm {
                value: insn.near_branch_target() as i64,
                bits: 16,
            },
            OpKind::NearBranch32 => Operand::Imm {
                value: insn.near_branch_target() as i64,
                bits: 32,
            },
            OpKind::NearBranch64 => Operand::Imm {
                value: insn.near_branch_target() as i64,
                bits: 64,
            },
            OpKind::FarBranch16 => Operand::Imm {
                value: i64::from(insn.far_branch16()),
                bits: 16,
            },
            OpKind::FarBranch32 => Operand::Imm {
                value: i64::from(insn.far_branch32()),
                bits: 32,
            },
            OpKind::MemorySegSI
            | OpKind::MemorySegESI
            | OpKind::MemorySegRSI
            | OpKind::MemorySegDI
            | OpKind::MemorySegEDI
            | OpKind::MemorySegRDI
            | OpKind::MemoryESDI
            | OpKind::MemoryESEDI
            | OpKind::MemoryESRDI => {
                let kind = insn.op_kind(op);
                let base = match kind {
                    OpKind::MemorySegSI => "si",
                    OpKind::MemorySegESI => "esi",
                    OpKind::MemorySegRSI => "rsi",
                    OpKind::MemorySegDI => "di",
                    OpKind::MemorySegEDI => "edi",
                    OpKind::MemorySegRDI => "rdi",
                    OpKind::MemoryESDI => "di",
                    OpKind::MemoryESEDI => "edi",
                    _ => "rdi",
                };
                let bits = u32::try_from(insn.memory_size().size())
                    .unwrap_or(0)
                    .saturating_mul(8);
                Operand::Mem {
                    base: Some(base.to_string()),
                    index: None,
                    scale: 1,
                    disp: 0,
                    bits,
                    segment: seg_prefix(insn),
                }
            }
        };
        out.push(operand);
    }
    out
}

/// Convert one decoded iced-x86 instruction to [`Insn`].
///
/// Shared by the range prefix decoder and the first-instruction decoder so
/// both report identical mnemonics, operands, and branch/memory targets.
fn x86_insn(
    insn: &Instruction,
    addr: u64,
    raw: Vec<u8>,
    bitness: u32,
    formatter: &mut IntelFormatter,
    text: &mut String,
) -> Insn {
    text.clear();
    formatter.format(insn, text);
    let (mnem, ops) = split_asm(text);
    let branch_target = match insn.op0_kind() {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Some(insn.near_branch_target())
        }
        _ => None,
    };
    let mem_target = insn
        .is_ip_rel_memory_operand()
        .then(|| insn.ip_rel_memory_address());
    let mem_target = match mem_target {
        Some(_) => mem_target,
        None => absolute_target(bitness, insn),
    };
    let table_base = table_base_for(bitness, insn);
    let operands = x86_operands(insn);
    Insn {
        addr,
        size: insn.len() as u8,
        bytes: raw,
        mnem,
        ops,
        branch_target,
        mem_target,
        table_base,
        import: None,
        target_name: None,
        comment: None,
        string: None,
        operands,
        thumb: false,
    }
}

/// Prefix decode over x86 bytes: each position decodes independently via
/// iced-x86, so trailing garbage cannot change the first decode (the same
/// prefix property [`crate::analysis`] relies on for single-instruction
/// `decode_one`). The first invalid opcode ends the prefix with `error_at`.
fn disasm_x86_partial(
    bytes: &[u8],
    va: u64,
    max_insns: usize,
    bitness: u32,
) -> Result<PartialDisasm> {
    let mut decoder = Decoder::new(bitness, bytes, DecoderOptions::NONE);
    decoder.set_ip(va);
    let mut formatter = IntelFormatter::new();
    let mut text = String::new();
    let mut out = Vec::new();
    while decoder.position() < bytes.len() {
        if out.len() >= max_insns {
            return Err(limit_err(max_insns));
        }
        let addr = decoder.ip();
        let start = decoder.position();
        let insn = decoder.decode();
        if insn.is_invalid() {
            return Ok(PartialDisasm {
                insns: out,
                error_at: Some(DecodeError {
                    addr,
                    message: format!("x86 invalid opcode at {addr:#x} ({bitness}-bit)"),
                }),
            });
        }
        let size = insn.len();
        let raw = match bytes.get(start..start + size) {
            Some(b) => b.to_vec(),
            None => {
                return Ok(PartialDisasm {
                    insns: out,
                    error_at: Some(DecodeError {
                        addr,
                        message: format!("x86 invalid opcode at {addr:#x} ({bitness}-bit)"),
                    }),
                });
            }
        };
        out.push(x86_insn(
            &insn,
            addr,
            raw,
            bitness,
            &mut formatter,
            &mut text,
        ));
    }
    Ok(PartialDisasm {
        insns: out,
        error_at: None,
    })
}

/// Typed base of a scaled-index table load, if any.
///
/// Reports the displacement of an x86 memory operand with an index register,
/// no base register, and a scale equal to the slot width (4 for 32-bit,
/// 8 for 64-bit): the compiler switch shape `jmp [index*scale+table]`.
/// RIP-relative forms (base `RIP`) and plain absolute slots (no index)
/// report `None` here; those keep their [`Insn::mem_target`] path.
/// Strided scales (e.g. `*2` in 32-bit mode) report `None`: the analysis
/// scan assumes dense slots. 64-bit displacements use the decoder's
/// sign-extended form.
fn table_base_for(bitness: u32, insn: &Instruction) -> Option<u64> {
    let width: u64 = match bitness {
        32 => 4,
        64 => 8,
        _ => return None,
    };
    for op in 0..insn.op_count() {
        if insn.op_kind(op) == OpKind::Memory
            && insn.memory_base() == Register::None
            && insn.memory_index() != Register::None
            && u64::from(insn.memory_index_scale()) == width
        {
            let disp = match bitness {
                32 => u64::from(insn.memory_displacement32()),
                _ => insn.memory_displacement64(),
            };
            return Some(disp);
        }
    }
    None
}

/// Absolute data address referenced by an x86 instruction, if any.
///
/// 32-bit code addresses data absolutely (`push 0x402100`,
/// `mov eax, 0x403000`, `mov eax, [0x403000]`); 64-bit non-PIE code does
/// the same (`mov edi, <str>` = `bf imm32`, `mov eax, [abs32]`, `lea`
/// with disp32) while PIE code uses RIP-relative operands instead
/// (handled by the caller). Absolute memory operands win over
/// immediates: in `mov [0x403000], 0x1` the store slot is the reference,
/// not the stored constant. Small constants report here too (e.g.
/// `mov eax, 0` reports `Some(0)`); the analysis layer filters
/// unmapped targets, so only mapped addresses become data/string xrefs.
fn absolute_target(bitness: u32, insn: &Instruction) -> Option<u64> {
    for op in 0..insn.op_count() {
        if insn.op_kind(op) == OpKind::Memory
            && insn.memory_base() == Register::None
            && insn.memory_index() == Register::None
        {
            return Some(match bitness {
                32 => u64::from(insn.memory_displacement32()),
                _ => insn.memory_displacement64(),
            });
        }
    }
    for op in 0..insn.op_count() {
        if insn.op_kind(op) == OpKind::Immediate32 {
            return Some(u64::from(insn.immediate32()));
        }
        if insn.op_kind(op) == OpKind::Immediate32to64 {
            return u64::try_from(insn.immediate32to64()).ok();
        }
    }
    None
}

fn disasm_aarch64(bytes: &[u8], va: u64, max_insns: usize) -> Result<Vec<Insn>> {
    let partial = disasm_aarch64_partial(bytes, va, max_insns)?;
    match partial.error_at {
        Some(e) => Err(Error::Invalid(e.message)),
        None => Ok(partial.insns),
    }
}

/// Decode only the first AArch64 instruction in `bytes` (loaded at `va`).
///
/// Decodes the leading 4-byte word with the same decoder and the same
/// [`aarch64_insn`] conversion as [`disasm_aarch64_partial`]; trailing bytes
/// cannot change the first word decode. Returns [`Error::Invalid`] with the
/// same message the range decoder reports when the first word is undecodable
/// or truncated.
///
/// # Errors
/// [`Error::Invalid`] when the first word does not decode.
fn disasm_first_aarch64(bytes: &[u8], va: u64) -> Result<Option<Insn>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut reader =
        <&[u8] as yaxpeax_arch::ReaderBuilder<u64, u8>>::read_from(&bytes[..4.min(bytes.len())]);
    let decoder = InstDecoder::default();
    let inst = match ArmDecoder::decode(&decoder, &mut reader) {
        Ok(inst) => inst,
        Err(e) => {
            return Err(Error::Invalid(format!(
                "aarch64 decode error at {va:#x}: {e:?}"
            )));
        }
    };
    let Some(raw) = bytes.get(..4).map(<[u8]>::to_vec) else {
        return Err(Error::Invalid(format!(
            "aarch64 decode error at {va:#x}: truncated word"
        )));
    };
    Ok(Some(aarch64_insn(va, raw, &inst)))
}

/// Convert one decoded AArch64 instruction to [`Insn`].
///
/// Shared by the range prefix decoder and the first-instruction decoder so
/// both report identical mnemonics, operands, and branch/memory targets.
fn aarch64_insn(addr: u64, raw: Vec<u8>, inst: &yaxpeax_arm::armv8::a64::Instruction) -> Insn {
    let (mnem, ops) = split_asm(&inst.to_string());
    Insn {
        addr,
        size: 4,
        bytes: raw,
        mnem,
        ops,
        branch_target: arm_branch_target(inst, addr),
        mem_target: arm_data_target(inst, addr),
        table_base: None,
        import: None,
        target_name: None,
        comment: None,
        string: None,
        operands: Vec::new(),
        thumb: false,
    }
}

/// Prefix decode over AArch64 bytes: fixed 4-byte words decode
/// independently, so the first bad word ends the prefix with `error_at`.
/// A short tail (< 4 bytes) fails its word decode the same way.
fn disasm_aarch64_partial(bytes: &[u8], va: u64, max_insns: usize) -> Result<PartialDisasm> {
    let mut reader = <&[u8] as yaxpeax_arch::ReaderBuilder<u64, u8>>::read_from(bytes);
    let decoder = InstDecoder::default();
    let mut out = Vec::new();
    let mut addr = va;
    let mut off = 0usize;
    while off < bytes.len() {
        if out.len() >= max_insns {
            return Err(limit_err(max_insns));
        }
        let inst = match ArmDecoder::decode(&decoder, &mut reader) {
            Ok(inst) => inst,
            Err(e) => {
                return Ok(PartialDisasm {
                    insns: out,
                    error_at: Some(DecodeError {
                        addr,
                        message: format!("aarch64 decode error at {addr:#x}: {e:?}"),
                    }),
                });
            }
        };
        let Some(raw) = bytes.get(off..off + 4).map(<[u8]>::to_vec) else {
            return Ok(PartialDisasm {
                insns: out,
                error_at: Some(DecodeError {
                    addr,
                    message: format!("aarch64 decode error at {addr:#x}: truncated word"),
                }),
            });
        };
        out.push(aarch64_insn(addr, raw, &inst));
        addr = addr.wrapping_add(4);
        off += 4;
    }
    Ok(PartialDisasm {
        insns: out,
        error_at: None,
    })
}

/// Absolute target of PC-relative data access (`adr`/`adrp`/literal loads),
/// else `None`. Branch opcodes are excluded (see [`arm_branch_target`).
/// `adrp` carries a page offset, so the PC is page-masked first.
fn arm_data_target(inst: &yaxpeax_arm::armv8::a64::Instruction, addr: u64) -> Option<u64> {
    if matches!(
        inst.opcode,
        Opcode::B
            | Opcode::BL
            | Opcode::Bcc(_)
            | Opcode::BCcc(_)
            | Opcode::CBZ
            | Opcode::CBNZ
            | Opcode::TBZ
            | Opcode::TBNZ
    ) {
        return None;
    }
    inst.operands.iter().find_map(|op| match op {
        A64Operand::PCOffset(off) if inst.opcode == Opcode::ADRP => {
            Some((addr & !0xfff).wrapping_add_signed(*off))
        }
        A64Operand::PCOffset(off) => Some(addr.wrapping_add_signed(*off)),
        _ => None,
    })
}

/// Absolute target for direct PC-relative branches, else `None`.
fn arm_branch_target(inst: &yaxpeax_arm::armv8::a64::Instruction, addr: u64) -> Option<u64> {
    if !matches!(
        inst.opcode,
        Opcode::B
            | Opcode::BL
            | Opcode::Bcc(_)
            | Opcode::BCcc(_)
            | Opcode::CBZ
            | Opcode::CBNZ
            | Opcode::TBZ
            | Opcode::TBNZ
    ) {
        return None;
    }
    inst.operands.iter().find_map(|op| match op {
        A64Operand::PCOffset(off) => Some(addr.wrapping_add_signed(*off)),
        _ => None,
    })
}

/// Final address of an `adrp` + `add`/`ldr` pair, if any.
///
/// `adrp` materializes only the 4K page base (see [`Insn::mem_target`]);
/// the page offset rides in the next instruction, so the referenced address
/// spans two instructions. Returns the `adrp` page plus the second
/// instruction's immediate when `first` is an `adrp` with a decoded page
/// base and `second` consumes the same register:
///
/// - `add <dst>, <base>, #<imm>` with exactly three operands (`<base>`
///   equals the `adrp` destination; shifted forms such as `lsl #12` add a
///   fourth operand and are rejected) and
/// - `ldr <dst>, [<base>, #<imm>]`, plus the zero-offset `ldr <dst>,
///   [<base>]` form (final address is the page itself).
///
/// The `add`/`ldr` destination may differ from the `adrp` register (e.g.
/// `ldr w0, [x0, #..]`); only the consumed base register must match.
/// Anything else (wrong mnemonics, register mismatch, unparseable
/// immediates, missing page base) returns `None`; the function never
/// guesses. Pairing (adjacency, same block) is the caller's job.
pub(crate) fn resolve_adrp_pair(first: &Insn, second: &Insn) -> Option<u64> {
    if first.mnem != "adrp" {
        return None;
    }
    let page = first.mem_target?;
    let base = first.ops.first()?;
    match second.mnem.as_str() {
        "add" => {
            if second.ops.len() != 3 || second.ops[1] != *base {
                return None;
            }
            let off = parse_hash_imm(&second.ops[2])?;
            Some(page.wrapping_add(off))
        }
        "ldr" => {
            if second.ops.len() == 2 {
                // Single-operand shape from depth-aware splitting:
                // `[<base>]` (final address is the page) or
                // `[<base>, #<imm>]` (page plus offset).
                if let Some(inner) = second.ops[1]
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                {
                    let mut parts = inner.split(',');
                    let reg = parts.next()?.trim();
                    if reg != base.as_str() {
                        return None;
                    }
                    return match parts.next() {
                        None => Some(page),
                        Some(imm) => {
                            if parts.next().is_some() {
                                return None;
                            }
                            let off = parse_hash_imm(imm.trim())?;
                            Some(page.wrapping_add(off))
                        }
                    };
                }
                // Not a bracketed memory operand: fall through to the
                // legacy three-operand shape below, which rejects len 2.
                return None;
            }
            // Legacy three-operand shape (`[<base>`, `#<imm>]`) from
            // comma-oblivious splitting; kept so hand-built rows still
            // resolve.
            if second.ops.len() != 3 {
                return None;
            }
            let reg = second.ops[1].strip_prefix('[')?;
            if reg.contains(['[', ']']) || reg != base.as_str() {
                return None;
            }
            let off = parse_hash_imm(second.ops[2].strip_suffix(']')?)?;
            Some(page.wrapping_add(off))
        }
        _ => None,
    }
}

/// Strict `#`-immediate (`#0x10`, `#16`): anything else is `None`.
fn parse_hash_imm(op: &str) -> Option<u64> {
    parse_digits(op.strip_prefix('#')?)
}

/// Strict bare immediate (`0x10`, `16`): anything else is `None`.
///
/// ARM `mov`/`movt` immediates print without the `#` prefix (`mov r0,
/// 0x1234`), unlike AArch64 `add`/`ldr` forms, so the pair resolver takes
/// the operand as printed. An optional `#` is accepted so both shapes
/// resolve.
fn parse_bare_imm(digits: &str) -> Option<u64> {
    parse_digits(digits.strip_prefix('#').unwrap_or(digits))
}

fn parse_digits(digits: &str) -> Option<u64> {
    if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u64>().ok()
    }
}

/// Final address of a `movw` + `movt` pair materializing a 32-bit constant,
/// if any.
///
/// `movw` writes the low halfword (yaxpeax-arm prints it as plain `mov`:
/// `mov r0, 0x1234`) and `movt` the high halfword, so the referenced
/// address spans two instructions — the ARM32 equivalent of
/// [`resolve_adrp_pair`]. Returns `(hi << 16) | lo` when `first` is a
/// two-operand `mov` with a bare-hex immediate destination-equal to
/// `second`'s `movt` destination, else `None`. A plain `mov rX, #imm`
/// first row resolves identically: it fully writes the register, so the
/// following `movt` still determines the high halfword. Register sources
/// (`mov r0, r1`), extra operands, mismatched destinations, and
/// halfwords wider than 16 bits return `None`; the function never
/// guesses. Pairing (adjacency, same block) is the caller's job.
pub(crate) fn resolve_movw_pair(first: &Insn, second: &Insn) -> Option<u64> {
    if !matches!(first.mnem.as_str(), "mov" | "movw") || second.mnem != "movt" {
        return None;
    }
    if first.ops.len() != 2 || second.ops.len() != 2 {
        return None;
    }
    if first.ops[0] != second.ops[0] {
        return None;
    }
    let lo = parse_bare_imm(&first.ops[1])?;
    let hi = parse_bare_imm(&second.ops[1])?;
    if lo > 0xffff || hi > 0xffff {
        return None;
    }
    Some((hi << 16) | lo)
}

/// Base mnemonic of an ARMv7 row: one trailing `.w`/`.n` width suffix
/// stripped (`bl.w` decodes as `bl`).
///
/// Conditional suffixes stay intact (`blxeq` is not `blx`): mode-switch and
/// literal-pool checks only fire on unconditional forms.
pub(crate) fn arm_base_mnem(mnem: &str) -> &str {
    mnem.strip_suffix(".w")
        .or_else(|| mnem.strip_suffix(".n"))
        .unwrap_or(mnem)
}

/// Final address of a two-instruction constant pair ending at `second`,
/// if any: an AArch64 `adrp`+`add`/`ldr` pair, an ARM32 `movw`+`movt`
/// pair (see [`resolve_adrp_pair`] and [`resolve_movw_pair`]), a
/// MIPS32 `lui` pair (see [`resolve_mips_pair`]), or a RISC-V `auipc`
/// pair (see [`resolve_auipc_pair`]). The arches never share a row, so
/// trying each in turn never double-resolves.
pub(crate) fn resolve_const_pair(first: &Insn, second: &Insn) -> Option<u64> {
    resolve_adrp_pair(first, second)
        .or_else(|| resolve_movw_pair(first, second))
        .or_else(|| resolve_mips_pair(first, second))
        .or_else(|| resolve_auipc_pair(first, second))
}

/// Decode exactly one ARMv7 instruction from the start of `bytes`
/// (`thumb` selects the decoder mode), with the same decoder and the same
/// [`armv7_insn`] conversion as [`disasm_armv7_partial`].
///
/// Returns [`Error::Invalid`] with the same message the range decoder
/// reports when the instruction is undecodable or truncated.
///
/// # Errors
/// [`Error::Invalid`] when the first instruction does not decode.
fn decode_single_armv7(bytes: &[u8], va: u64, thumb: bool) -> Result<Insn> {
    let mut reader = <&[u8] as yaxpeax_arch::ReaderBuilder<u32, u8>>::read_from(bytes);
    let decoder = ArmV7Decoder::default().with_thumb_mode(thumb);
    let label = if thumb { "thumb" } else { "arm32" };
    // yaxpeax-arm panics on some words (e.g. STRD with Rt == 15 builds
    // Reg(16)); contain it so hostile bytes report Invalid, never abort.
    let decoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ArmDecoder::decode(&decoder, &mut reader)
    }));
    let inst = match decoded {
        Ok(Ok(inst)) => inst,
        Ok(Err(e)) => {
            return Err(Error::Invalid(format!(
                "{label} decode error at {va:#x}: {e:?}"
            )));
        }
        Err(_) => {
            return Err(Error::Invalid(format!(
                "{label} decode error at {va:#x}: invalid encoding (decoder panic)"
            )));
        }
    };
    let size: usize = if inst.thumb() && !inst.wide() { 2 } else { 4 };
    let Some(raw) = bytes.get(..size).map(<[u8]>::to_vec) else {
        return Err(Error::Invalid(format!(
            "{label} decode error at {va:#x}: truncated word"
        )));
    };
    Ok(armv7_insn(va, raw, &inst))
}

/// Decode only the first ARM32 instruction in `bytes` (loaded at `va`).
///
/// Decodes the leading 4-byte word; trailing bytes cannot change the first
/// word decode. A short tail fails the word decode the same way the range
/// decoder reports it.
///
/// # Errors
/// [`Error::Invalid`] when the first word does not decode.
fn disasm_first_arm32(bytes: &[u8], va: u64) -> Result<Option<Insn>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(decode_single_armv7(
        &bytes[..4.min(bytes.len())],
        va,
        false,
    )?))
}

/// Decode only the first Thumb instruction in `bytes` (loaded at `va`).
///
/// A 4-byte window decodes both 16- and 32-bit forms; only when it fails is
/// a lone halfword tried, so a 32-bit prefix is never misread as 16-bit —
/// the same fallback [`disasm_thumb`] relies on, minus decoding the rest of
/// the window.
///
/// # Errors
/// [`Error::Invalid`] when neither the 4-byte nor the 2-byte window decodes.
fn disasm_first_thumb(bytes: &[u8], va: u64) -> Result<Option<Insn>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() >= 4 {
        match decode_single_armv7(&bytes[..4], va, true) {
            Ok(insn) => return Ok(Some(insn)),
            Err(Error::Invalid(_)) => {}
            Err(e) => return Err(e),
        }
    }
    if bytes.len() >= 2 {
        return Ok(Some(decode_single_armv7(&bytes[..2], va, true)?));
    }
    Err(Error::Invalid(format!(
        "thumb decode error at {va:#x}: truncated word"
    )))
}

/// Convert one decoded ARMv7 instruction to [`Insn`].
///
/// Shared by the range prefix decoder and the first-instruction decoder so
/// both report identical mnemonics, operands, and branch/memory targets.
fn armv7_insn(addr: u64, raw: Vec<u8>, inst: &ArmV7Instruction) -> Insn {
    let size: usize = if inst.thumb() && !inst.wide() { 2 } else { 4 };
    let (mnem, ops) = split_asm(&inst.to_string());
    Insn {
        addr,
        size: size as u8,
        bytes: raw,
        mnem,
        ops,
        branch_target: armv7_branch_target(inst, addr),
        mem_target: armv7_data_target(inst, addr),
        table_base: None,
        import: None,
        target_name: None,
        comment: None,
        string: None,
        operands: Vec::new(),
        thumb: inst.thumb(),
    }
}

/// Length of the Thumb IT block opened by `mnem` (1-4), else `None`.
///
/// yaxpeax-arm prints the IT mask in the mnemonic (`it`, `ite`, `itt`,
/// `itet`, ...), so the predicated count is the mask length plus one; the
/// base condition rides in the first operand. Only the `e`/`t` mask guard
/// keeps non-IT mnemonics sharing the prefix out. Thumb-only: ARM mode has
/// no IT instruction, so callers gate on [`Arch::Thumb`].
pub(crate) fn it_block_len(mnem: &str) -> Option<u8> {
    let mask = mnem.strip_prefix("it")?;
    if mask.len() > 3 || !mask.bytes().all(|b| b == b'e' || b == b't') {
        return None;
    }
    Some(mask.len() as u8 + 1)
}

fn disasm_arm32(bytes: &[u8], va: u64, max_insns: usize) -> Result<Vec<Insn>> {
    let partial = disasm_arm32_partial(bytes, va, max_insns)?;
    match partial.error_at {
        Some(e) => Err(Error::Invalid(e.message)),
        None => Ok(partial.insns),
    }
}

/// Prefix decode over ARM32 bytes: fixed 4-byte words decode
/// independently, so the first bad word ends the prefix with `error_at`.
/// A short tail (< 4 bytes) fails its word decode the same way.
fn disasm_arm32_partial(bytes: &[u8], va: u64, max_insns: usize) -> Result<PartialDisasm> {
    disasm_armv7_partial(bytes, va, max_insns, false)
}

fn disasm_thumb(bytes: &[u8], va: u64, max_insns: usize) -> Result<Vec<Insn>> {
    let partial = disasm_thumb_partial(bytes, va, max_insns)?;
    match partial.error_at {
        Some(e) => Err(Error::Invalid(e.message)),
        None => Ok(partial.insns),
    }
}

/// Prefix decode over Thumb bytes: the first halfword decides the length
/// (2 or 4 bytes), so the first bad halfword pair ends the prefix with
/// `error_at`. A short tail, including a lone first halfword of a 32-bit
/// instruction, fails its decode the same way.
fn disasm_thumb_partial(bytes: &[u8], va: u64, max_insns: usize) -> Result<PartialDisasm> {
    disasm_armv7_partial(bytes, va, max_insns, true)
}

/// Shared ARMv7 prefix decode; `thumb` selects the decoder mode.
///
/// The reader is stateful across decodes, and each successful decode
/// consumes exactly its instruction (`inst.thumb() && !inst.wide()` is 2
/// bytes, anything else 4), so the byte window always matches what the
/// decoder read — including a 2-byte tail left by a 32-bit prefix, which
/// fails as exhausted input.
fn disasm_armv7_partial(
    bytes: &[u8],
    va: u64,
    max_insns: usize,
    thumb: bool,
) -> Result<PartialDisasm> {
    let mut reader = <&[u8] as yaxpeax_arch::ReaderBuilder<u32, u8>>::read_from(bytes);
    let decoder = ArmV7Decoder::default().with_thumb_mode(thumb);
    let label = if thumb { "thumb" } else { "arm32" };
    let mut out = Vec::new();
    let mut addr = va;
    let mut off = 0usize;
    while off < bytes.len() {
        if out.len() >= max_insns {
            return Err(limit_err(max_insns));
        }
        // See `decode_single_armv7`: contain yaxpeax-arm panics as the first
        // failure so hostile bytes end the prefix, never abort the process.
        let decoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ArmDecoder::decode(&decoder, &mut reader)
        }));
        let inst = match decoded {
            Ok(Ok(inst)) => inst,
            Ok(Err(e)) => {
                return Ok(PartialDisasm {
                    insns: out,
                    error_at: Some(DecodeError {
                        addr,
                        message: format!("{label} decode error at {addr:#x}: {e:?}"),
                    }),
                });
            }
            Err(_) => {
                return Ok(PartialDisasm {
                    insns: out,
                    error_at: Some(DecodeError {
                        addr,
                        message: format!(
                            "{label} decode error at {addr:#x}: invalid encoding (decoder panic)"
                        ),
                    }),
                });
            }
        };
        let size: usize = if inst.thumb() && !inst.wide() { 2 } else { 4 };
        let Some(raw) = bytes.get(off..off + size).map(<[u8]>::to_vec) else {
            return Ok(PartialDisasm {
                insns: out,
                error_at: Some(DecodeError {
                    addr,
                    message: format!("{label} decode error at {addr:#x}: truncated word"),
                }),
            });
        };
        out.push(armv7_insn(addr, raw, &inst));
        addr = addr.wrapping_add(size as u64);
        off += size;
    }
    Ok(PartialDisasm {
        insns: out,
        error_at: None,
    })
}

/// Absolute target for direct ARMv7 branches, else `None`.
///
/// `BranchOffset` (ARM `b`/`bl`) counts words from the instruction address:
/// the decoder already folded the architectural PC+8 bias in.
/// `BranchThumbOffset` counts halfwords (`off * 2`) from PC: `addr + 4` in
/// Thumb, `addr + 8` in ARM. Thumb `blx` switches to ARM state, so its PC
/// is aligned (`(addr + 4) & !3`) before adding the offset. The 16-bit
/// conditional branch (`B<cond>`) and `cbz`/`cbnz` forms carry the `+1` in
/// the decoded offset (the decoder prints `$+imm` with it folded in), so
/// their PC reads as `addr + 2`.
fn armv7_branch_target(inst: &ArmV7Instruction, addr: u64) -> Option<u64> {
    if !matches!(
        inst.opcode,
        ArmV7Opcode::B | ArmV7Opcode::BL | ArmV7Opcode::BLX | ArmV7Opcode::CBZ | ArmV7Opcode::CBNZ
    ) {
        return None;
    }
    inst.operands.iter().find_map(|op| match op {
        ArmV7Operand::BranchOffset(off) => Some(addr.wrapping_add_signed(i64::from(*off) * 4)),
        ArmV7Operand::BranchThumbOffset(off) if inst.thumb() => {
            let plus_one = matches!(inst.opcode, ArmV7Opcode::CBZ | ArmV7Opcode::CBNZ)
                || (inst.opcode == ArmV7Opcode::B
                    && !inst.wide()
                    && inst.condition != ArmV7Condition::AL);
            let base = if matches!(inst.opcode, ArmV7Opcode::BLX) {
                addr.wrapping_add(4) & !3
            } else if plus_one {
                addr.wrapping_add(2)
            } else {
                addr.wrapping_add(4)
            };
            Some(base.wrapping_add_signed(i64::from(*off) * 2))
        }
        ArmV7Operand::BranchThumbOffset(off) => Some(
            addr.wrapping_add(8)
                .wrapping_add_signed(i64::from(*off) * 2),
        ),
        _ => None,
    })
}

/// Absolute target of a PC-relative literal load (`ldr` family with a `pc`
/// base), else `None`. Branch opcodes are excluded (see
/// [`armv7_branch_target`]). ARM reads PC as `addr + 8`; Thumb reads an
/// aligned PC (`addr + 4` rounded down to 4) and the decoder already scaled
/// 16-bit offsets to bytes.
///
/// `adr` is deliberately excluded: its Display folds the add/sub form away
/// (`adr r0, pc, 0x4` for both), so the sign is unrecoverable from the
/// decoded instruction.
fn armv7_data_target(inst: &ArmV7Instruction, addr: u64) -> Option<u64> {
    if matches!(
        inst.opcode,
        ArmV7Opcode::B | ArmV7Opcode::BL | ArmV7Opcode::BLX | ArmV7Opcode::CBZ | ArmV7Opcode::CBNZ
    ) {
        return None;
    }
    if !matches!(
        inst.opcode,
        ArmV7Opcode::LDR
            | ArmV7Opcode::LDRB
            | ArmV7Opcode::LDRH
            | ArmV7Opcode::LDRSB
            | ArmV7Opcode::LDRSH
    ) {
        return None;
    }
    inst.operands.iter().find_map(|op| match op {
        ArmV7Operand::RegDerefPreindexOffset(reg, off, add, _) if reg.number() == 15 => {
            let base = if inst.thumb() {
                addr.wrapping_add(4) & !3
            } else {
                addr.wrapping_add(8)
            };
            let delta = u64::from(*off);
            Some(if *add {
                base.wrapping_add(delta)
            } else {
                base.wrapping_sub(delta)
            })
        }
        _ => None,
    })
}

/// Convert one decoded RISC-V instruction to [`Insn`].
///
/// Shared by the range prefix decoder and the first-instruction decoder so
/// both report identical mnemonics, operands, and branch/memory targets.
/// Text is rvdasm's `no-aliases` form (canonical mnemonics, ABI register
/// names, branch targets as absolute `0x` addresses) split by
/// [`split_asm`]; structured [`Operand`] rows stay empty like the other
/// non-x86 backends.
fn riscv_insn(addr: u64, raw: Vec<u8>, inst: &RiscvInsn, xlen: u8) -> Insn {
    let (mnem, ops) = split_asm(&inst.asm_no_aliases(addr));
    Insn {
        addr,
        size: inst.get_len(),
        bytes: raw,
        mnem,
        ops,
        branch_target: riscv_branch_target(inst, addr, xlen),
        mem_target: riscv_mem_target(inst, addr),
        table_base: None,
        import: None,
        target_name: None,
        comment: None,
        string: None,
        operands: Vec::new(),
        thumb: false,
    }
}

/// Absolute target for a direct PC-relative RISC-V branch or jump, else
/// `None`. rvdasm's `offset` is the already-scaled byte offset for branches,
/// jumps, and `auipc` alike; indirect jumps (`jalr` family, `ret`) carry no
/// target. RV32 wraps at 32 bits, matching the hardware PC.
fn riscv_branch_target(inst: &RiscvInsn, addr: u64, xlen: u8) -> Option<u64> {
    if !(inst.is_branch() || inst.is_direct_jump()) {
        return None;
    }
    let off = inst.offset;
    Some(if xlen == 32 {
        u64::from((addr as u32).wrapping_add_signed(off))
    } else {
        addr.wrapping_add_signed(i64::from(off))
    })
}

/// Absolute page base produced by `auipc`, else `None`. Loads and stores
/// need a base register, so only the PC-relative upper-immediate form
/// resolves; `lui` is not PC-relative. Branch and jump opcodes are excluded
/// (see [`riscv_branch_target`]).
fn riscv_mem_target(inst: &RiscvInsn, addr: u64) -> Option<u64> {
    if inst.get_name() != "auipc" {
        return None;
    }
    let off = i64::from(inst.offset);
    Some(addr.wrapping_add_signed(off))
}

/// Final address of an `auipc` + second-instruction pair, if any.
///
/// `auipc` materializes only the PC-relative page base (see
/// [`Insn::mem_target`]); the low 12 bits ride in the next instruction,
/// so the referenced address spans two instructions. Returns the `auipc`
/// page plus the second instruction's signed offset when `first` is an
/// `auipc` with a decoded page base and `second` consumes the same
/// register:
///
/// - `addi`/`addiw <dst>, <base>, <simm>` with exactly three operands
///   (`<base>` equals the `auipc` destination; `<dst>` may differ) and
/// - `lw`/`ld` loads `<dst>, <simm>(<base>)` plus `sw` stores `<src>,
///   <simm>(<base>)` (the final address is the referenced global).
///
/// These are the linker-relaxation shapes (`PCREL_HI20` paired with
/// `PCREL_LO12_I/S`: what `la` and global data accesses expand to).
/// Anything else (wrong mnemonics, register mismatch, unparseable
/// offsets, missing page base) returns `None`; the function never
/// guesses. Pairing (adjacency, same block) is the caller's job.
pub(crate) fn resolve_auipc_pair(first: &Insn, second: &Insn) -> Option<u64> {
    if first.mnem != "auipc" {
        return None;
    }
    let page = first.mem_target?;
    let base = first.ops.first()?;
    match second.mnem.as_str() {
        "addi" | "addiw" => {
            if second.ops.len() != 3 || second.ops[1] != *base {
                return None;
            }
            let off = parse_riscv_simm(&second.ops[2])?;
            Some(page.wrapping_add_signed(off))
        }
        "lw" | "ld" | "sw" => {
            if second.ops.len() != 2 {
                return None;
            }
            let (off, reg) = split_riscv_offset(&second.ops[1])?;
            if reg != base.as_str() {
                return None;
            }
            Some(page.wrapping_add_signed(off))
        }
        _ => None,
    }
}

/// Signed RISC-V immediate as printed (`52`, `-4`, `0x34`): an optional
/// sign, then decimal or `0x`-hex digits. Anything else is `None`.
fn parse_riscv_simm(op: &str) -> Option<i64> {
    let (neg, digits) = match op.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, op.strip_prefix('+').unwrap_or(op)),
    };
    let mag = i64::try_from(parse_digits(digits)?).ok()?;
    Some(if neg { mag.wrapping_neg() } else { mag })
}

/// Signed offset and base register of an `off(base)` memory operand, if
/// it has that shape.
fn split_riscv_offset(slot: &str) -> Option<(i64, &str)> {
    let (off, rest) = slot.split_once('(')?;
    let reg = rest.strip_suffix(')')?;
    if reg.is_empty() || reg.contains(['(', ')']) {
        return None;
    }
    Some((parse_riscv_simm(off)?, reg))
}

/// Decode only the first RISC-V instruction in `bytes` (loaded at `va`).
///
/// Reads the leading halfword to pick the 2- or 4-byte form, then decodes
/// with the same rvdasm decoder and the same [`riscv_insn`] conversion as
/// [`disasm_riscv_partial`]. Returns [`Error::Invalid`] with the same
/// message the range decoder reports when the first instruction is
/// undecodable or truncated.
///
/// # Errors
/// [`Error::Invalid`] when the first instruction does not decode.
fn disasm_first_riscv(bytes: &[u8], va: u64, xlen: u8) -> Result<Option<Insn>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let label = if xlen == 32 { "riscv32" } else { "riscv64" };
    let wide = bytes[0] & 0x03 == 0x03;
    let need = if wide { 4 } else { 2 };
    let Some(win) = bytes.get(..need) else {
        return Err(Error::Invalid(format!(
            "{label} decode error at {va:#x}: truncated word"
        )));
    };
    let mut word = [0u8; 4];
    word[..need].copy_from_slice(win);
    let decoder = RiscvDecoder::new(if xlen == 32 {
        RiscvXlen::XLEN32
    } else {
        RiscvXlen::XLEN64
    });
    let code = u32::from_le_bytes(word);
    let inst = decoder
        .disassmeble_one(code)
        .ok_or_else(|| Error::Invalid(format!("{label} invalid opcode at {va:#x}")))?;
    let raw = win.to_vec();
    Ok(Some(riscv_insn(va, raw, &inst, xlen)))
}

fn disasm_riscv(bytes: &[u8], va: u64, max_insns: usize, xlen: u8) -> Result<Vec<Insn>> {
    let partial = disasm_riscv_partial(bytes, va, max_insns, xlen)?;
    match partial.error_at {
        Some(e) => Err(Error::Invalid(e.message)),
        None => Ok(partial.insns),
    }
}

/// Prefix decode over RISC-V bytes: length follows the low two bits (2 or
/// 4 bytes with the C extension), so the first bad word ends the prefix
/// with `error_at`. A short tail (< 2 bytes, or a 4-byte form with only 3)
/// fails its word decode the same way.
fn disasm_riscv_partial(
    bytes: &[u8],
    va: u64,
    max_insns: usize,
    xlen: u8,
) -> Result<PartialDisasm> {
    let label = if xlen == 32 { "riscv32" } else { "riscv64" };
    let decoder = RiscvDecoder::new(if xlen == 32 {
        RiscvXlen::XLEN32
    } else {
        RiscvXlen::XLEN64
    });
    let mut out = Vec::new();
    let mut addr = va;
    let mut off = 0usize;
    while off < bytes.len() {
        if out.len() >= max_insns {
            return Err(limit_err(max_insns));
        }
        let wide = bytes[off] & 0x03 == 0x03;
        let need = if wide { 4 } else { 2 };
        let Some(win) = bytes.get(off..off + need) else {
            return Ok(PartialDisasm {
                insns: out,
                error_at: Some(DecodeError {
                    addr,
                    message: format!("{label} decode error at {addr:#x}: truncated word"),
                }),
            });
        };
        let mut word = [0u8; 4];
        word[..need].copy_from_slice(win);
        let code = u32::from_le_bytes(word);
        let Some(inst) = decoder.disassmeble_one(code) else {
            return Ok(PartialDisasm {
                insns: out,
                error_at: Some(DecodeError {
                    addr,
                    message: format!("{label} invalid opcode at {addr:#x}"),
                }),
            });
        };
        out.push(riscv_insn(addr, win.to_vec(), &inst, xlen));
        addr = addr.wrapping_add(need as u64);
        off += need;
    }
    Ok(PartialDisasm {
        insns: out,
        error_at: None,
    })
}

/// Decode flags for MIPS32: ISA level IV with pseudo-instructions
/// disabled.
///
/// Level IV covers the MIPS32r1 user-mode set over plain MIPS I:
/// branch-likely forms, `ll`/`sc`, `movn`/`movz`, `sync`, `pref`, and
/// `cache`. Disabling pseudos prints canonical base names (`beq`, not
/// `beqz`; `bgezal`, not `bal`), like the RISC-V `no-aliases` form, so
/// the lift tables stay small. MIPS32r2 bit operations (`seb`, `wsb`,
/// `ext`, `ins`, `rotr`) have no rabbitizer opcode and stay invalid.
fn mips_flags() -> MipsFlags {
    MipsFlags::new(MipsIsa::MIPS_IV).with_enable_pseudos(false)
}

/// Display flags for MIPS32: single-space opcode separator, `$`-prefixed
/// ABI register names, and branch/jump targets as `. + <offset>` relative
/// expressions (absolute labels would invent synthetic `func_...` names).
fn mips_display_flags() -> MipsDisplayFlags {
    MipsDisplayFlags::new()
        .with_opcode_ljust(0)
        .with_branch_default_label_display(MipsLabelDisplay::Computed)
        .with_jump_default_label_display(MipsLabelDisplay::Computed)
}

/// Convert one decoded MIPS32 instruction to [`Insn`].
///
/// Shared by the range prefix decoder and the first-instruction decoder so
/// both report identical mnemonics, operands, and branch targets.
/// Structured [`Operand`] rows stay empty like the other non-x86 backends.
fn mips_insn(addr: u64, raw: Vec<u8>, inst: &MipsInstruction) -> Insn {
    let flags = mips_display_flags();
    let text = inst.display::<&str>(&flags, None, 0).to_string();
    let (mnem, ops) = split_asm(&text);
    let mem_target = mips_lui_base(&mnem, &ops);
    Insn {
        addr,
        size: 4,
        bytes: raw,
        mnem,
        ops,
        branch_target: mips_branch_target(inst),
        mem_target,
        table_base: None,
        import: None,
        target_name: None,
        comment: None,
        string: None,
        operands: Vec::new(),
        thumb: false,
    }
}

/// Extensions decoded per PowerPC mode: base ISA only (32-bit), plus the
/// 64-bit extension on 64-bit. AltiVec, paired-singles, and VMX128 stay
/// off: their opcodes decode as [`powerpc::Opcode::Illegal`] and end the
/// prefix, never as silent mistranslations. Enabling them is a follow-up.
fn ppc_extensions(is64: bool) -> PpcExtensions {
    if is64 {
        PpcExtensions::from_extension(powerpc::Extension::Ppc64)
    } else {
        PpcExtensions::none()
    }
}

/// Convert one decoded PowerPC instruction to [`Insn`].
///
/// Text is the powerpc crate's `simplified` form (canonical mnemonics with
/// LK/AA/BO folded in, e.g. `bl`, `bne`, `blr`) split by [`split_asm`];
/// structured [`Operand`] rows stay empty like the other non-x86 backends.
fn ppc_insn(addr: u64, raw: Vec<u8>, ins: &PpcIns, is64: bool) -> Insn {
    let (mnem, ops) = split_asm(&ins.simplified().to_string());
    Insn {
        addr,
        size: 4,
        bytes: raw,
        mnem,
        ops,
        branch_target: ppc_branch_target(ins, addr, is64),
        mem_target: None,
        table_base: None,
        import: None,
        target_name: None,
        comment: None,
        string: None,
        operands: Vec::new(),
        thumb: false,
    }
}

/// Absolute target for a direct PowerPC branch (`b`/`bc` family), else
/// `None`. Register-indirect forms (`blr`, `bctr` and friends) carry no
/// target. 32-bit targets wrap at 32 bits, matching the hardware NIA;
/// 64-bit targets sign-extend like the 64-bit NIA.
fn ppc_branch_target(ins: &PpcIns, addr: u64, is64: bool) -> Option<u64> {
    let off = ins.branch_offset()?;
    if ins.field_aa() {
        return Some(if is64 {
            (i64::from(off)) as u64
        } else {
            u64::from(off as u32)
        });
    }
    Some(if is64 {
        addr.wrapping_add_signed(i64::from(off))
    } else {
        u64::from((addr as u32).wrapping_add_signed(off))
    })
}

/// Decode a raw PowerPC word: `None` for undecodable opcodes.
fn ppc_decode_word(code: u32, is64: bool) -> Option<PpcIns> {
    use powerpc::Opcode as PpcOpcode;
    let ins = PpcIns::new(code, ppc_extensions(is64));
    (ins.op != PpcOpcode::Illegal).then_some(ins)
}

/// Decode only the first PowerPC instruction in `bytes` (loaded at `va`).
///
/// Reads one big-endian word and converts with the same [`ppc_insn`]
/// mapping as [`disasm_ppc_partial`]. Returns [`Error::Invalid`] with the
/// same message the range decoder reports when the first word is
/// undecodable or truncated.
///
/// # Errors
/// [`Error::Invalid`] when the first instruction does not decode.
fn disasm_first_ppc(bytes: &[u8], va: u64, is64: bool) -> Result<Option<Insn>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let label = if is64 { "ppc64" } else { "ppc32" };
    let Some(win) = bytes.get(..4) else {
        return Err(Error::Invalid(format!(
            "{label} decode error at {va:#x}: truncated word"
        )));
    };
    let code = u32::from_be_bytes(win.try_into().expect("word converts"));
    let Some(ins) = ppc_decode_word(code, is64) else {
        return Err(Error::Invalid(format!("{label} invalid opcode at {va:#x}")));
    };
    Ok(Some(ppc_insn(va, win.to_vec(), &ins, is64)))
}

fn disasm_ppc(bytes: &[u8], va: u64, max_insns: usize, is64: bool) -> Result<Vec<Insn>> {
    let partial = disasm_ppc_partial(bytes, va, max_insns, is64)?;
    match partial.error_at {
        Some(e) => Err(Error::Invalid(e.message)),
        None => Ok(partial.insns),
    }
}

/// Absolute target for a direct MIPS32 jump or branch, else `None`.
///
/// `j`/`jal` carry their target in the instr-index field (upper bits from
/// the delay-slot address, per hardware semantics); conditional branches
/// and link-branches (`bgezal`) resolve through the generic branch
/// offset. Indirect jumps (`jr`/`jalr`) and non-control instructions
/// report `None`.
fn mips_branch_target(inst: &MipsInstruction) -> Option<u64> {
    inst.get_instr_index_as_vram()
        .or_else(|| inst.get_branch_vram_generic())
        .map(|vram| u64::from(vram.inner()))
}

/// Base address materialized by a MIPS32 `lui`, if any.
///
/// `lui $dst, 0x1234` writes `0x12340000`: the high halfword of an
/// absolute address, like the RISC-V `auipc` page base (see
/// [`Insn::mem_target`]). The low half rides in the following
/// instruction (see [`resolve_mips_pair`]). Anything else (wrong
/// mnemonic, wrong operand count, unparseable or wide immediates)
/// reports `None`.
fn mips_lui_base(mnem: &str, ops: &[String]) -> Option<u64> {
    if mnem != "lui" || ops.len() != 2 {
        return None;
    }
    let hi = parse_bare_imm(&ops[1])?;
    if hi > 0xffff {
        return None;
    }
    Some(u64::from((hi as u32) << 16))
}

/// MIPS32 mnemonics with an `off($base)` memory operand: the integer and
/// coprocessor load/store families (mirrors the `MIPS_LOAD`/`MIPS_STORE`
/// lift tables in [`crate::ir`]).
const MIPS_PAIR_MEM: &[&str] = &[
    "lb", "lh", "lw", "lbu", "lhu", "lwl", "lwr", "ll", "lwc1", "ldc1", "ld", "lld", "ldl", "ldr",
    "lwu", "sb", "sh", "sw", "swl", "swr", "sc", "swc1", "sdc1", "sd", "scd", "sdl", "sdr",
];

/// Signed MIPS32 16-bit immediate as printed (`0x10`, `-0x10`):
/// rabbitizer prints hex with an optional `-` sign for sign-extended
/// fields. Anything else (unparseable, wider than 16 bits) is `None`.
fn parse_mips_simm(op: &str) -> Option<i32> {
    let (neg, digits) = match op.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, op),
    };
    let mag = parse_bare_imm(digits)?;
    if mag > 0xffff {
        return None;
    }
    let v = mag as i32;
    Some(if neg { -v } else { v })
}

/// Split a MIPS32 `off($base)` memory operand into its signed offset and
/// base register: `0x10($t0)` splits to `(0x10, "$t0")`. A bare `($base)`
/// reads as a zero offset. Anything else is `None`.
fn parse_mips_mem(op: &str) -> Option<(i32, &str)> {
    let (off, rest) = op.split_once('(')?;
    let reg = rest.strip_suffix(')')?;
    if reg.is_empty() || reg.contains(['(', ')']) {
        return None;
    }
    let off = if off.is_empty() {
        0
    } else {
        parse_mips_simm(off)?
    };
    Some((off, reg))
}

/// Final address of a MIPS32 `lui` pair, if any.
///
/// `lui` materializes only the high halfword (see [`mips_lui_base`]);
/// the low half rides in the next instruction, so the referenced address
/// spans two instructions — the MIPS32 equivalent of
/// [`resolve_adrp_pair`]. Returns the `lui` base combined with the second
/// instruction's low part when `first` is a `lui` and `second` consumes
/// the same register:
///
/// - `addiu`/`addi` (plus `daddiu`/`daddi`): `addiu $dst, $base, $simm`
///   with exactly three operands; the immediate is signed, added with
///   32-bit wraparound like the hardware ALU;
/// - `addu`/`add` (plus `daddu`/`dadd`): the `move` idiom
///   `addu $dst, $base, $zero` (either operand order), copying the base;
/// - loads and stores (`lw`, `sw`, and the rest of [`MIPS_PAIR_MEM`]):
///   `lw $dst, off($base)` with a signed offset.
///
/// Anything else (wrong mnemonics, register mismatch, unparseable
/// immediates, wide `lui` halves) returns `None`; the function never
/// guesses. Pairing (adjacency, same block) is the caller's job.
pub(crate) fn resolve_mips_pair(first: &Insn, second: &Insn) -> Option<u64> {
    if first.mnem != "lui" || first.ops.len() != 2 {
        return None;
    }
    let base_reg = first.ops.first()?;
    let hi = parse_bare_imm(&first.ops[1])?;
    if hi > 0xffff {
        return None;
    }
    let base = (hi as u32) << 16;
    match second.mnem.as_str() {
        "addiu" | "addi" | "daddiu" | "daddi" => {
            if second.ops.len() != 3 || second.ops[1] != *base_reg {
                return None;
            }
            let lo = parse_mips_simm(&second.ops[2])?;
            Some(u64::from(base.wrapping_add_signed(lo)))
        }
        "addu" | "add" | "daddu" | "dadd" => {
            if second.ops.len() != 3 {
                return None;
            }
            let (src, other) = (&second.ops[1], &second.ops[2]);
            if (src == base_reg && other == "$zero") || (src == "$zero" && other == base_reg) {
                Some(u64::from(base))
            } else {
                None
            }
        }
        s if MIPS_PAIR_MEM.contains(&s) => {
            if second.ops.len() != 2 {
                return None;
            }
            let (off, reg) = parse_mips_mem(&second.ops[1])?;
            if reg != base_reg.as_str() {
                return None;
            }
            Some(u64::from(base.wrapping_add_signed(off)))
        }
        _ => None,
    }
}

/// Decode only the first MIPS32 instruction in `bytes` (loaded at `va`).
///
/// Decodes the leading 4-byte little-endian word with the same flags and
/// the same [`mips_insn`] conversion as [`disasm_mips_partial`]; trailing
/// bytes cannot change the first word decode. Returns [`Error::Invalid`]
/// with the same message the range decoder reports when the first word is
/// undecodable or truncated.
///
/// # Errors
/// [`Error::Invalid`] when the first word does not decode.
fn disasm_first_mips(bytes: &[u8], va: u64) -> Result<Option<Insn>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let Some(win) = bytes.get(..4) else {
        return Err(Error::Invalid(format!(
            "mips32 decode error at {va:#x}: truncated word"
        )));
    };
    let word = u32::from_le_bytes(win.try_into().expect("four bytes convert"));
    // MIPS32 addresses are 32-bit: the truncation matches hardware PC
    // semantics (RISC-V 32-bit wraps the same way).
    let vram = MipsVram::new(va as u32);
    let Some(inst) = MipsInstruction::new_checked(word, vram, mips_flags()) else {
        return Err(Error::Invalid(format!("mips32 invalid opcode at {va:#x}")));
    };
    Ok(Some(mips_insn(va, win.to_vec(), &inst)))
}

fn disasm_mips(bytes: &[u8], va: u64, max_insns: usize) -> Result<Vec<Insn>> {
    let partial = disasm_mips_partial(bytes, va, max_insns)?;
    match partial.error_at {
        Some(e) => Err(Error::Invalid(e.message)),
        None => Ok(partial.insns),
    }
}

/// Prefix decode over MIPS32 bytes: fixed 4-byte little-endian words
/// decode independently, so the first bad word ends the prefix with
/// `error_at`. A short tail (< 4 bytes) fails its word decode the same
/// way.
fn disasm_mips_partial(bytes: &[u8], va: u64, max_insns: usize) -> Result<PartialDisasm> {
    let flags = mips_flags();
    let mut out = Vec::new();
    let mut addr = va;
    let mut off = 0usize;
    while off < bytes.len() {
        if out.len() >= max_insns {
            return Err(limit_err(max_insns));
        }
        let Some(win) = bytes.get(off..off + 4) else {
            return Ok(PartialDisasm {
                insns: out,
                error_at: Some(DecodeError {
                    addr,
                    message: format!("mips32 decode error at {addr:#x}: truncated word"),
                }),
            });
        };
        let word = u32::from_le_bytes(win.try_into().expect("four bytes convert"));
        // See `disasm_first_mips`: 32-bit truncation matches hardware PC.
        let Some(inst) = MipsInstruction::new_checked(word, MipsVram::new(addr as u32), flags)
        else {
            return Ok(PartialDisasm {
                insns: out,
                error_at: Some(DecodeError {
                    addr,
                    message: format!("mips32 invalid opcode at {addr:#x}"),
                }),
            });
        };
        out.push(mips_insn(addr, win.to_vec(), &inst));
        addr = addr.wrapping_add(4);
        off += 4;
    }
    Ok(PartialDisasm {
        insns: out,
        error_at: None,
    })
}

/// Prefix decode over PowerPC bytes: fixed 4-byte big-endian words, so the
/// first [`powerpc::Opcode::Illegal`] word ends the prefix with `error_at`.
/// A short tail (< 4 bytes) fails its word decode the same way.
fn disasm_ppc_partial(
    bytes: &[u8],
    va: u64,
    max_insns: usize,
    is64: bool,
) -> Result<PartialDisasm> {
    let label = if is64 { "ppc64" } else { "ppc32" };
    let mut out = Vec::new();
    let mut addr = va;
    let mut off = 0usize;
    while off < bytes.len() {
        if out.len() >= max_insns {
            return Err(limit_err(max_insns));
        }
        let Some(win) = bytes.get(off..off + 4) else {
            return Ok(PartialDisasm {
                insns: out,
                error_at: Some(DecodeError {
                    addr,
                    message: format!("{label} decode error at {addr:#x}: truncated word"),
                }),
            });
        };
        let code = u32::from_be_bytes(win.try_into().expect("word converts"));
        let Some(ins) = ppc_decode_word(code, is64) else {
            return Ok(PartialDisasm {
                insns: out,
                error_at: Some(DecodeError {
                    addr,
                    message: format!("{label} invalid opcode at {addr:#x}"),
                }),
            });
        };
        out.push(ppc_insn(addr, win.to_vec(), &ins, is64));
        addr = addr.wrapping_add(4);
        off += 4;
    }
    Ok(PartialDisasm {
        insns: out,
        error_at: None,
    })
}

/// Control-flow effect of one decoded instruction, without lifting.
///
/// Decode-layer fact (see [`control_flow`]): how the instruction moves
/// control, plus its direct target when the decoder resolves one.
/// Indirect forms report `None` for the target and keep their operands in
/// [`Insn::ops`]; fallthrough instructions (including unmapped mnemonics)
/// report `None` for the whole classification, never a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFlow {
    /// Unconditional direct branch with its target when resolved.
    Branch(Option<u64>),
    /// Conditional direct branch with its target when resolved.
    CBranch(Option<u64>),
    /// Direct call with its target when resolved.
    Call(Option<u64>),
    /// Function return; never carries a target.
    Return,
}

/// Classify the control-flow effect of one instruction, without lifting.
///
/// Returns the control operation plus its direct target for branches,
/// calls, and returns, or `None` when the instruction falls through.
/// Same outcome as the lifters restricted to their control arms, with no
/// allocation: only the small control tables are consulted, never the
/// full data-movement/ALU tables. Hot walker paths call this instead of
/// lifting.
#[must_use]
pub fn control_flow(arch: Arch, insn: &Insn) -> Option<ControlFlow> {
    match arch {
        Arch::X86_64 | Arch::X86_32 => {
            let mnem = insn.mnem.as_str();
            if mnem == "jmp" {
                Some(ControlFlow::Branch(insn.branch_target))
            } else if is_x86_jcc(mnem) {
                Some(ControlFlow::CBranch(insn.branch_target))
            } else if is_x86_call(mnem) {
                Some(ControlFlow::Call(insn.branch_target))
            } else if is_x86_return(mnem) {
                Some(ControlFlow::Return)
            } else {
                None
            }
        }
        Arch::Aarch64 => {
            let mnem = insn.mnem.as_str();
            if matches!(mnem, "b" | "br" | "braa" | "brab" | "braaz" | "brabz") {
                Some(ControlFlow::Branch(insn.branch_target))
            } else if is_arm_cbranch(mnem) {
                Some(ControlFlow::CBranch(insn.branch_target))
            } else if matches!(mnem, "bl" | "blr" | "blraa" | "blrab" | "blraaz" | "blrabz") {
                Some(ControlFlow::Call(insn.branch_target))
            } else if is_arm_call(mnem) {
                Some(ControlFlow::Call(None))
            } else if is_arm_return(mnem) {
                Some(ControlFlow::Return)
            } else {
                None
            }
        }
        Arch::Arm32 | Arch::Thumb => {
            let (base, cond) = split_arm_control_mnem(&insn.mnem);
            // Same guards and outcomes as the lifters' `pc`-write rule.
            if !is_arm32_store(base)
                && !is_arm32_branch(base)
                && !is_arm32_ldm(base)
                && arm32_dest_is_pc(insn)
            {
                if base == "mov" && !cond {
                    return Some(ControlFlow::Return);
                } else if cond {
                    return Some(ControlFlow::CBranch(None));
                } else {
                    return Some(ControlFlow::Branch(insn.branch_target));
                }
            }
            if is_arm32_ldm(base) && ops_contain_pc(insn) {
                if cond {
                    return Some(ControlFlow::CBranch(None));
                } else {
                    return Some(ControlFlow::Return);
                }
            }
            match base {
                "b" if cond => Some(ControlFlow::CBranch(insn.branch_target)),
                "b" => Some(ControlFlow::Branch(insn.branch_target)),
                "bl" | "blx" => Some(ControlFlow::Call(insn.branch_target)),
                "bx" if !cond && insn.ops.as_slice() == ["lr"] => Some(ControlFlow::Return),
                "bx" if cond => Some(ControlFlow::CBranch(None)),
                "bx" => Some(ControlFlow::Branch(insn.branch_target)),
                "cbz" | "cbnz" => Some(ControlFlow::CBranch(insn.branch_target)),
                "tbb" | "tbh" => Some(ControlFlow::Branch(None)),
                _ if is_arm32_call(base) => Some(ControlFlow::Call(None)),
                _ => None,
            }
        }
        Arch::Riscv32 | Arch::Riscv64 => {
            let mnem = insn.mnem.as_str();
            // Same guards and outcomes as the lifters' jump arms.
            if riscv_is_ret(mnem, insn) || mnem == "ret" {
                Some(ControlFlow::Return)
            } else if is_riscv_cbranch(mnem) {
                Some(ControlFlow::CBranch(insn.branch_target))
            } else if is_riscv_call(mnem, insn) {
                Some(ControlFlow::Call(insn.branch_target))
            } else if is_riscv_jump(mnem) {
                Some(ControlFlow::Branch(insn.branch_target))
            } else {
                None
            }
        }
        Arch::Mips32 => {
            let mnem = insn.mnem.as_str();
            // Same guards and outcomes as the lifters' jump arms; the
            // zero-zero `beq` reads as unconditional before the CBranch
            // table claims it.
            if mips_is_ret(mnem, insn) {
                Some(ControlFlow::Return)
            } else if mips_is_uncond_branch(mnem, insn) {
                Some(ControlFlow::Branch(insn.branch_target))
            } else if is_mips_cbranch(mnem) {
                Some(ControlFlow::CBranch(insn.branch_target))
            } else if is_mips_call(mnem, insn) {
                Some(ControlFlow::Call(insn.branch_target))
            } else if is_mips_jump(mnem, insn) {
                Some(ControlFlow::Branch(insn.branch_target))
            } else {
                None
            }
        }
        Arch::Ppc32 | Arch::Ppc64 => {
            let mnem = insn.mnem.as_str();
            // Same guards and outcomes as the lifters' control arms.
            if ppc_is_ret(mnem) {
                Some(ControlFlow::Return)
            } else if ppc_is_branch(mnem) {
                Some(ControlFlow::Branch(insn.branch_target))
            } else if ppc_is_cbranch(mnem) {
                Some(ControlFlow::CBranch(insn.branch_target))
            } else if ppc_is_call(mnem) {
                Some(ControlFlow::Call(insn.branch_target))
            } else {
                None
            }
        }
    }
}

/// x86 conditional-branch mnemonics (`jcc` plus `jcxz`/`jecxz`/`jrcxz`
/// and `loop`/`loope`/`loopne`).
pub(crate) const X86_JCC: &[&str] = &[
    "jo", "jno", "jb", "jnae", "jc", "jnb", "jae", "jnc", "je", "jz", "jne", "jnz", "jbe", "jna",
    "jnbe", "ja", "js", "jns", "jp", "jpe", "jnp", "jpo", "jl", "jnge", "jnl", "jge", "jle", "jng",
    "jnle", "jg", "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne",
];
/// x86 call mnemonics, including traps that mirror `int3`.
pub(crate) const X86_CALL: &[&str] = &["call", "syscall", "sysenter", "int", "int3"];
/// x86 return mnemonics.
pub(crate) const X86_RETURN: &[&str] = &[
    "ret", "retn", "retf", "iret", "iretd", "iretq", "sysret", "sysexit",
];

/// Whether `s` is an x86 conditional branch.
pub(crate) fn is_x86_jcc(s: &str) -> bool {
    X86_JCC.contains(&s)
}

/// Whether `s` is an x86 call.
pub(crate) fn is_x86_call(s: &str) -> bool {
    X86_CALL.contains(&s)
}

/// Whether `s` is an x86 return.
pub(crate) fn is_x86_return(s: &str) -> bool {
    X86_RETURN.contains(&s)
}

/// AArch64 conditional-branch mnemonics with operands (`cbz`/`cbnz`/
/// `tbz`/`tbnz`); `b.<cond>`/`bc.<cond>` match by prefix (see
/// [`is_arm_cbranch`]).
pub(crate) const ARM_CBRANCH: &[&str] = &["cbz", "cbnz", "tbz", "tbnz"];
/// AArch64 call mnemonics without operands (traps).
pub(crate) const ARM_CALL: &[&str] = &["svc", "hvc", "smc"];
/// AArch64 return mnemonics.
pub(crate) const ARM_RETURN: &[&str] = &["ret", "eret", "retaa", "retab", "eretaa", "eretab"];

/// Whether `s` is an AArch64 conditional branch.
pub(crate) fn is_arm_cbranch(s: &str) -> bool {
    ARM_CBRANCH.contains(&s) || s.starts_with("b.") || s.starts_with("bc.")
}

/// Whether `s` is an AArch64 call.
pub(crate) fn is_arm_call(s: &str) -> bool {
    ARM_CALL.contains(&s)
}

/// Whether `s` is an AArch64 return.
pub(crate) fn is_arm_return(s: &str) -> bool {
    ARM_RETURN.contains(&s)
}

/// ARM32 call mnemonics (traps).
pub(crate) const ARM32_CALL: &[&str] = &["svc", "hvc", "smc"];
/// ARM32 store mnemonics, for the `pc`-write exclusion (see
/// [`is_arm32_store`]).
pub(crate) const ARM32_STORE: &[&str] = &[
    "str", "strb", "strh", "strd", "stm", "stmia", "stmdb", "stmda", "push", "strt", "strbt",
    "strht", "strex", "strexb", "strexh", "strexd",
];

/// Whether `s` is an ARM32 call.
pub(crate) fn is_arm32_call(s: &str) -> bool {
    ARM32_CALL.contains(&s)
}

/// Whether `s` is an ARM32 branch mnemonic handled by the explicit
/// control-flow arms (never a `pc`-writing data instruction).
pub(crate) fn is_arm32_branch(s: &str) -> bool {
    matches!(
        s,
        "b" | "bl" | "blx" | "bx" | "cbz" | "cbnz" | "tbb" | "tbh"
    ) || is_arm32_call(s)
}

/// Whether `s` is a load-multiple covered by the `pop`/`ldm`-with-`pc`
/// return rule (`ldm` and its `ia`/`db`/`da` addressing-mode spellings).
pub(crate) fn is_arm32_ldm(s: &str) -> bool {
    s == "pop" || s == "ldm" || s == "ldmia" || s == "ldmdb" || s == "ldmda"
}

/// Whether `s` is an ARM32 store (see [`ARM32_STORE`]).
pub(crate) fn is_arm32_store(s: &str) -> bool {
    ARM32_STORE.contains(&s)
}

/// Whether any operand names `pc` (return-via-`pop`/`ldm` check).
pub(crate) fn ops_contain_pc(insn: &Insn) -> bool {
    insn.ops
        .iter()
        .any(|o| o.split(|c: char| !c.is_alphanumeric()).any(|w| w == "pc"))
}

/// Whether the first operand names `pc` as the written destination.
///
/// Operands split on commas, so `ldr pc, [pc, #-4]` arrives with `ops[0]`
/// exactly `pc`; the match is on the first alphanumeric word for stray
/// writeback/bracket punctuation. Only the destination position counts: a
/// `pc` base in a later operand (`ldr r0, [pc, #4]`) is a literal load.
pub(crate) fn arm32_dest_is_pc(insn: &Insn) -> bool {
    insn.ops.first().is_some_and(|o| {
        o.split(|c: char| !c.is_alphanumeric())
            .find(|w| !w.is_empty())
            == Some("pc")
    })
}

/// Condition suffixes for [`split_arm_control_mnem`], matching the
/// decoder's `ConditionCode` names (`hs`/`lo`, never the `cs`/`cc`
/// aliases).
pub(crate) const ARM_CONDS: [&str; 14] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

/// Whether `s` is an ARM32 control base for [`split_arm_control_mnem`]:
/// the explicit branch/call words, plus `mov` (return-via-`pc`) and the
/// load-multiples (return-via-`pop`/`ldm`-with-`pc`).
fn is_arm32_control_base(s: &str) -> bool {
    matches!(
        s,
        "b" | "bl"
            | "blx"
            | "bx"
            | "cbz"
            | "cbnz"
            | "tbb"
            | "tbh"
            | "svc"
            | "hvc"
            | "smc"
            | "mov"
            | "pop"
            | "ldm"
            | "ldmia"
            | "ldmdb"
            | "ldmda"
    )
}

/// Reduce an ARMv7 mnemonic to its control base plus whether it carries a
/// condition code, for control classification only.
///
/// Strips one `.w`/`.n` width suffix, then one condition suffix (`eq`..`le`,
/// only when the remainder is a control base so `teq`/`bics` survive), then
/// one flag `s` (same guard, so `mrs`/`svc` survive). The full lifters'
/// split guards on any known data base; for control classification a
/// data-base split can only produce a non-control base anyway, so outcomes
/// are identical while this stays free of lift tables.
fn split_arm_control_mnem(mnem: &str) -> (&str, bool) {
    let base = mnem
        .strip_suffix(".w")
        .or_else(|| mnem.strip_suffix(".n"))
        .unwrap_or(mnem);
    if base.len() > 2 {
        let (prefix, suffix) = base.split_at(base.len() - 2);
        if ARM_CONDS.contains(&suffix) && is_arm32_control_base(prefix) {
            return (prefix, true);
        }
    }
    if let Some(prefix) = base.strip_suffix('s')
        && is_arm32_control_base(prefix)
    {
        return (prefix, false);
    }
    (base, false)
}

/// RISC-V call mnemonics without link operands (traps and pseudo-calls).
pub(crate) const RISCV_CALL: &[&str] = &["c.jal", "call", "tail", "ecall", "ebreak", "c.ebreak"];
/// RISC-V conditional-branch mnemonics.
pub(crate) const RISCV_CBRANCH: &[&str] = &[
    "beq", "bne", "blt", "bge", "bltu", "bgeu", "c.beqz", "c.bnez",
];

/// Base register of an `imm(rs1)` memory operand, if it has that shape.
pub(crate) fn riscv_mem_base(slot: &str) -> Option<&str> {
    slot.split_once('(')?.1.strip_suffix(')')
}

/// Whether a RISC-V jump writes a link register (`ra`/`t0`): the call
/// forms of `jal`/`jalr`. Compressed `c.jal` has no destination operand
/// and always links `ra`, so it is matched statically instead.
pub(crate) fn riscv_writes_link(insn: &Insn) -> bool {
    matches!(insn.ops.first().map(String::as_str), Some("ra" | "t0"))
}

/// Whether a RISC-V indirect jump is a return: `jalr x0, 0(ra)` and its
/// `jr`/`c.jr`/`c.jalr` spellings (what objdump prints as `ret`).
pub(crate) fn riscv_is_ret(mnem: &str, insn: &Insn) -> bool {
    if mnem == "ret" {
        return true;
    }
    if !matches!(mnem, "jalr" | "jr" | "c.jalr" | "c.jr") {
        return false;
    }
    match insn.ops.as_slice() {
        [rd, slot] => rd == "zero" && riscv_mem_base(slot) == Some("ra"),
        [rs1] => mnem == "c.jr" && rs1 == "ra",
        _ => false,
    }
}

/// Whether `mnem` is a RISC-V jump mnemonic handled by the explicit
/// control-flow arms (never a link-writing call or a return).
pub(crate) fn is_riscv_jump(mnem: &str) -> bool {
    matches!(mnem, "jal" | "jalr" | "jr" | "c.jalr" | "c.jr" | "c.j")
}

/// Whether `mnem` is a RISC-V call: the static trap/pseudo forms, or a
/// link-writing `jal`/`jalr`/`c.jalr`.
pub(crate) fn is_riscv_call(mnem: &str, insn: &Insn) -> bool {
    RISCV_CALL.contains(&mnem)
        || (matches!(mnem, "jal" | "jalr" | "c.jalr") && riscv_writes_link(insn))
}

/// Whether `mnem` is a RISC-V conditional branch.
pub(crate) fn is_riscv_cbranch(s: &str) -> bool {
    RISCV_CBRANCH.contains(&s)
}

/// MIPS32 conditional-branch mnemonics.
pub(crate) const MIPS_CBRANCH: &[&str] = &[
    "beq", "bne", "blez", "bgtz", "beql", "bnel", "blezl", "bgtzl", "bltz", "bgez", "bltzl",
    "bgezl", "bc1f", "bc1t", "bc1fl", "bc1tl",
];
/// MIPS32 call mnemonics: `jal`, link branches, and traps.
pub(crate) const MIPS_CALL: &[&str] = &[
    "jal", "bgezal", "bgezall", "bltzal", "bltzall", "syscall", "break", "teq", "tge", "tgeu",
    "tlt", "tltu", "tne", "teqi", "tgei", "tgeiu", "tlti", "tltiu", "tnei",
];

/// Whether a MIPS32 jump is a return: `jr $ra`, `jalr $zero, $ra`, or the
/// exception return `eret`.
pub(crate) fn mips_is_ret(mnem: &str, insn: &Insn) -> bool {
    if mnem == "eret" {
        return true;
    }
    if mnem == "jr" {
        return insn.ops.as_slice() == ["$ra"];
    }
    if mnem == "jalr" {
        return insn.ops.as_slice() == ["$zero", "$ra"];
    }
    false
}

/// Whether `mnem` is an unconditional MIPS32 branch by operand: only the
/// zero-zero `beq` (what the `b` pseudo prints as with pseudos off).
pub(crate) fn mips_is_uncond_branch(mnem: &str, insn: &Insn) -> bool {
    if mnem != "beq" {
        return false;
    }
    matches!(insn.ops.as_slice(), [rs, rt, _] if rs == "$zero" && rt == "$zero")
}

/// Whether `insn` is a `jalr` writing `$zero`: no link is written, so the
/// `ra`-targeting shape is a return and any other target is an indirect
/// jump rather than a call.
pub(crate) fn is_mips_jalr_branch_shape(insn: &Insn) -> bool {
    matches!(insn.ops.as_slice(), [rd, _] if rd == "$zero")
}

/// Whether `mnem` is a MIPS32 jump handled by the branch arm
/// (never a link-writing call or a return).
pub(crate) fn is_mips_jump(mnem: &str, insn: &Insn) -> bool {
    match mnem {
        "j" | "jr" => true,
        "jalr" => is_mips_jalr_branch_shape(insn),
        _ => false,
    }
}

/// Whether `mnem` is a MIPS32 call: the static trap/link forms, or a
/// link-writing `jalr`.
pub(crate) fn is_mips_call(mnem: &str, insn: &Insn) -> bool {
    MIPS_CALL.contains(&mnem) || (mnem == "jalr" && !is_mips_jalr_branch_shape(insn))
}

/// Whether `mnem` is a MIPS32 conditional branch.
pub(crate) fn is_mips_cbranch(s: &str) -> bool {
    MIPS_CBRANCH.contains(&s)
}

/// Condition bases of the powerpc `simplified` branch mnemonics (link `l`,
/// absolute `a`, `lr`/`ctr`, and `+`/`-` hints stripped by the control
/// helpers; see [`ppc_control_core`]).
pub(crate) const PPC_CBRANCH_BASES: &[&str] = &[
    "blt", "ble", "beq", "bge", "bgt", "bso", "bns", "bdnz", "bdnzt", "bdnzf", "bdz", "bdzt",
    "bdzf", "bne",
];

/// Strip one `+`/`-` branch-prediction hint.
pub(crate) fn ppc_strip_hint(mnem: &str) -> &str {
    mnem.strip_suffix(['+', '-']).unwrap_or(mnem)
}

/// Core of a branch mnemonic after stripping hint, absolute `a`, link
/// `l`, and `lr`/`ctr` suffixes: `(core, has_link)`, or `None` when the
/// shape is not a branch form. `blr`/`blrl`/`bctr`/`bctrl` and the `b`/
/// `bl`/`ba`/`bla` unconditional forms are handled by the exact matches
/// in the callers, never here.
pub(crate) fn ppc_control_core(mnem: &str) -> Option<(&str, bool)> {
    let s = ppc_strip_hint(mnem);
    // Indirect `lr` forms: `beqlr` (no link) vs `beqlrl` (link).
    if let Some(core) = s.strip_suffix("lrl") {
        return Some((core, true));
    }
    if let Some(core) = s.strip_suffix("lr") {
        return Some((core, false));
    }
    // Indirect `ctr` forms: `beqctr` vs `beqctrl`.
    if let Some(core) = s.strip_suffix("ctrl") {
        return Some((core, true));
    }
    if let Some(core) = s.strip_suffix("ctr") {
        return Some((core, false));
    }
    // Direct forms: optional absolute `a`, then optional link `l`.
    let s = s.strip_suffix('a').unwrap_or(s);
    if let Some(core) = s.strip_suffix('l') {
        return Some((core, true));
    }
    Some((s, false))
}

/// Whether `mnem` is an unconditional PowerPC return: exactly `blr`
/// (branch to LR, no link) or the interrupt returns `rfi`/`rfid`.
pub(crate) fn ppc_is_ret(mnem: &str) -> bool {
    matches!(ppc_strip_hint(mnem), "blr" | "rfi" | "rfid")
}

/// Whether `mnem` is an unconditional PowerPC branch: `b`/`ba` direct or
/// `bctr` indirect (each with an optional hint, no link).
pub(crate) fn ppc_is_branch(mnem: &str) -> bool {
    matches!(ppc_strip_hint(mnem), "b" | "ba" | "bctr")
}

/// Whether `mnem` is a conditional PowerPC branch: a `bc`-family
/// condition, `lr`, or `ctr` form without link (direct forms carry
/// `branch_target`; indirect forms keep operands).
pub(crate) fn ppc_is_cbranch(mnem: &str) -> bool {
    if ppc_is_ret(mnem) || ppc_is_branch(mnem) || ppc_is_call(mnem) {
        return false;
    }
    let Some((core, link)) = ppc_control_core(mnem) else {
        return false;
    };
    if link {
        return false;
    }
    core == "bc" || PPC_CBRANCH_BASES.contains(&core)
}

/// Whether `mnem` is a PowerPC call: unconditional-link `bl`/`bla`,
/// indirect-link `blrl`/`bctrl`, link-suffixed conditionals (`bnel`,
/// `bltl`, `bnelrl`, `beqctrl`, `bcctrl`, `bclrl`), or traps (`sc`,
/// `tw*`, `td*`, `trap`, mirror x86 `int3`).
pub(crate) fn ppc_is_call(mnem: &str) -> bool {
    let s = ppc_strip_hint(mnem);
    if matches!(s, "bl" | "bla" | "blrl" | "bctrl" | "sc" | "trap") {
        return true;
    }
    if s == "tw" || s == "td" || s.starts_with("twi") || s.starts_with("tdi") {
        return true;
    }
    if s.starts_with("tw") || s.starts_with("td") {
        // `tweq`, `twgti`, `tdge`, ... (simplified_tw/twi/td/tdi aliases).
        return true;
    }
    let Some((core, link)) = ppc_control_core(mnem) else {
        return false;
    };
    link && (core == "bc" || PPC_CBRANCH_BASES.contains(&core))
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

    #[test]
    fn x86_32_push_imm32_reports_mem_target() {
        // push 0x402100 at 0x401003.
        let v = disasm_x86(&[0x68, 0x00, 0x21, 0x40, 0x00], 0x401003, 8, 32).expect("push decodes");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mem_target, Some(0x402100));
        assert_eq!(v[0].branch_target, None);
    }

    #[test]
    fn x86_32_mov_abs_mem_reports_mem_target() {
        // mov eax, [0x403000] at 0x401000.
        let v = disasm_x86(&[0xA1, 0x00, 0x30, 0x40, 0x00], 0x401000, 8, 32)
            .expect("moffs load decodes");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mem_target, Some(0x403000));
    }

    #[test]
    fn x86_64_push_imm32_reports_mem_target() {
        // Same bytes in 64-bit non-PIE mode: an absolute address.
        // Unmapped small constants are filtered downstream by the
        // analysis mapped check, not here.
        let v = disasm_x86(&[0x68, 0x00, 0x21, 0x40, 0x00], 0x401003, 8, 64).expect("push decodes");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mem_target, Some(0x402100));
    }

    #[test]
    fn x86_64_mov_edi_imm32_reports_mem_target() {
        // mov edi, 0x402000 at 0x400000: the non-PIE string-arg shape.
        let v = disasm_x86(&[0xBF, 0x00, 0x20, 0x40, 0x00], 0x400000, 8, 64)
            .expect("mov imm32 decodes");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnem, "mov");
        assert_eq!(v[0].mem_target, Some(0x402000));
        assert_eq!(v[0].branch_target, None);
    }

    #[test]
    fn x86_64_mov_abs_mem_reports_mem_target() {
        // mov edi, [0x402000] at 0x400000: SIB disp32 absolute load.
        let v = disasm_x86(&[0x8B, 0x3C, 0x25, 0x00, 0x20, 0x40, 0x00], 0x400000, 8, 64)
            .expect("abs load decodes");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mem_target, Some(0x402000));
    }

    #[test]
    fn x86_64_lea_disp32_reports_mem_target() {
        // lea edi, [0x402000] at 0x400000: SIB disp32 absolute address.
        let v = disasm_x86(&[0x8D, 0x3C, 0x25, 0x00, 0x20, 0x40, 0x00], 0x400000, 8, 64)
            .expect("lea decodes");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnem, "lea");
        assert_eq!(v[0].mem_target, Some(0x402000));
    }

    #[test]
    fn arm32_mov_bx_snapshot() {
        // mov r0, r1 ; bx lr at 0x10000.
        let v = disasm_arm32(
            &[0x01, 0x00, 0xA0, 0xE1, 0x1E, 0xFF, 0x2F, 0xE1],
            0x10000,
            8,
        )
        .expect("arm32 must decode");
        assert_eq!(v.len(), 2);
        assert_eq!(
            v.iter().map(|i| (i.addr, i.size)).collect::<Vec<_>>(),
            [(0x10000, 4), (0x10004, 4)]
        );
        assert_eq!(
            v.iter().map(|i| i.mnem.as_str()).collect::<Vec<_>>(),
            ["mov", "bx"]
        );
        assert_eq!(v[0].ops, ["r0", "r1"]);
        assert_eq!(v[0].bytes, [0x01, 0x00, 0xA0, 0xE1]);
        assert!(v.iter().all(|i| i.branch_target.is_none()));
    }

    #[test]
    fn arm32_b_targets_self() {
        // b . at 0x10000: word offset 0 already folds the PC+8 bias in.
        let v = disasm_arm32(&[0xFE, 0xFF, 0xFF, 0xEA], 0x10000, 8).expect("b decodes");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnem, "b");
        assert_eq!(v[0].branch_target, Some(0x10000));
    }

    #[test]
    fn arm32_bl_folds_pc_bias() {
        // bl with zero field at 0x10000 targets addr+8.
        let v = disasm_arm32(&[0x00, 0x00, 0x00, 0xEB], 0x10000, 8).expect("bl decodes");
        assert_eq!(v[0].mnem, "bl");
        assert_eq!(v[0].branch_target, Some(0x10008));
    }

    #[test]
    fn arm32_literal_ldr_reports_mem_target() {
        // ldr r0, [pc, #4] at 0x10000 reads PC (addr+8) + 4.
        let v = disasm_arm32(&[0x04, 0x00, 0x9F, 0xE5], 0x10000, 8).expect("ldr decodes");
        assert_eq!(v[0].mem_target, Some(0x1000c));
        assert_eq!(v[0].branch_target, None);
        // Sub form subtracts.
        let v = disasm_arm32(&[0x04, 0x00, 0x1F, 0xE5], 0x10000, 8).expect("ldr decodes");
        assert_eq!(v[0].mem_target, Some(0x10004));
    }

    #[test]
    fn thumb_mixed_width_snapshot() {
        // nop (2B) ; bl #0 (4B) ; bx lr (2B) at 0x20000.
        let bytes = [0x00, 0xBF, 0x00, 0xF0, 0x00, 0xF8, 0x70, 0x47];
        let v = disasm_thumb(&bytes, 0x20000, 8).expect("thumb must decode");
        assert_eq!(
            v.iter().map(|i| (i.addr, i.size)).collect::<Vec<_>>(),
            [(0x20000, 2), (0x20002, 4), (0x20006, 2)]
        );
        assert_eq!(v[0].mnem, "nop");
        assert_eq!(v[2].mnem, "bx");
        assert_eq!(v[2].ops, ["lr"]);
        assert_eq!(v[1].branch_target, Some(0x20006));
        assert_eq!(v[1].bytes, [0x00, 0xF0, 0x00, 0xF8]);
    }

    #[test]
    fn thumb_b_targets_pc_relative() {
        // b . (0xE7FE) at 0x20000: halfword offset -2 from PC (addr+4).
        let v = disasm_thumb(&[0xFE, 0xE7], 0x20000, 8).expect("b decodes");
        assert_eq!(v[0].mnem, "b");
        assert_eq!(v[0].branch_target, Some(0x20000));
    }

    #[test]
    fn thumb_literal_ldr_aligns_pc() {
        // ldr r0, [pc, #16] at 0x20001: base is addr+4 rounded down to 4.
        let v = disasm_thumb(&[0x04, 0x48], 0x20001, 8).expect("ldr decodes");
        assert_eq!(v[0].mem_target, Some(((0x20001 + 4) & !3) + 16));
    }

    #[test]
    fn x86_32_scaled_index_reports_typed_table_base() {
        // jmp [eax*4+0x401012]: typed base, never a mem_target, never text.
        let v = disasm_x86(&[0xFF, 0x24, 0x85, 0x12, 0x10, 0x40, 0x00], 0x401005, 8, 32)
            .expect("indexed jmp decodes");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnem, "jmp");
        assert_eq!(v[0].table_base, Some(0x401012));
        assert_eq!(v[0].mem_target, None);
        assert_eq!(v[0].branch_target, None);
    }

    #[test]
    fn x86_64_scaled_index_reports_typed_table_base() {
        // jmp [rax*8+0x400012]: the 64-bit switch shape.
        let v = disasm_x86(
            &[0x48, 0xFF, 0x24, 0xC5, 0x12, 0x00, 0x40, 0x00],
            0x400005,
            8,
            64,
        )
        .expect("indexed jmp decodes");
        assert_eq!(v[0].table_base, Some(0x400012));
        assert_eq!(v[0].mem_target, None);
        assert_eq!(v[0].branch_target, None);
    }

    #[test]
    fn x86_index_wrong_scale_reports_no_table_base() {
        // jmp [eax*2+0x401012] (scale 2, slot width 4): strided tables
        // are unsupported, so no typed base is reported.
        let v = disasm_x86(&[0xFF, 0x24, 0x45, 0x12, 0x10, 0x40, 0x00], 0x401005, 8, 32)
            .expect("strided jmp decodes");
        assert_eq!(v[0].table_base, None);
        assert_eq!(v[0].mem_target, None);
        assert_eq!(v[0].branch_target, None);
    }

    #[test]
    fn x86_plain_slot_reports_no_table_base() {
        // jmp [0x401006]: the single-slot shape keeps mem_target only.
        let v = disasm_x86(&[0xFF, 0x25, 0x06, 0x10, 0x40, 0x00], 0x401000, 8, 32)
            .expect("absolute jmp decodes");
        assert_eq!(v[0].mem_target, Some(0x401006));
        assert_eq!(v[0].table_base, None);
        // RIP-relative slots stay on the mem_target path too.
        let v = disasm_x86(&[0xFF, 0x25, 0x04, 0x00, 0x00, 0x00], 0x400000, 8, 64)
            .expect("rip-relative jmp decodes");
        assert_eq!(v[0].mem_target, Some(0x40000a));
        assert_eq!(v[0].table_base, None);
    }

    fn adrp_pair(bytes: &[u8], va: u64) -> Vec<Insn> {
        disasm_aarch64(bytes, va, 8).expect("adrp pair must decode")
    }

    fn movw_pair(bytes: &[u8], va: u64) -> Vec<Insn> {
        disasm_arm32(bytes, va, 8).expect("movw pair must decode")
    }

    fn auipc_pair(bytes: &[u8], va: u64) -> Vec<Insn> {
        disasm_riscv(bytes, va, 8, 64).expect("auipc pair must decode")
    }

    #[test]
    fn movw_movt_pair_resolves_final_address() {
        // movw r0, #0x9000; movt r0, #0x0 -> 0x9000.
        let v = movw_pair(&[0x00, 0x00, 0x09, 0xE3, 0x00, 0x00, 0x40, 0xE3], 0x8000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mnem, "mov");
        assert_eq!(v[0].ops, ["r0", "0x9000"]);
        assert_eq!(v[1].mnem, "movt");
        assert_eq!(v[1].ops, ["r0", "0x0"]);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), Some(0x9000));
        // Nonzero halves: movw r2, #0x1234; movt r2, #0x5678 -> 0x56781234.
        let v = movw_pair(&[0x34, 0x22, 0x01, 0xE3, 0x78, 0x26, 0x45, 0xE3], 0x8000);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), Some(0x5678_1234));
    }

    #[test]
    fn movw_pair_rejects_non_pairs() {
        // Register mismatch: movt writes r1.
        let v = movw_pair(&[0x00, 0x00, 0x09, 0xE3, 0x00, 0x10, 0x40, 0xE3], 0x8000);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), None);
        // Wrong second mnemonic: mov r0, #0x9000 twice.
        let v = movw_pair(&[0x00, 0x00, 0x09, 0xE3, 0x00, 0x00, 0x09, 0xE3], 0x8000);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), None);
        // Register source is not a constant: mov r0, r1.
        let v = movw_pair(&[0x01, 0x00, 0xA0, 0xE1, 0x00, 0x00, 0x40, 0xE3], 0x8000);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), None);
        // First instruction is not mov: movt; movt.
        let v = movw_pair(&[0x00, 0x00, 0x40, 0xE3, 0x00, 0x00, 0x40, 0xE3], 0x8000);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), None);
        // Unparseable immediates never resolve, never panic.
        let v = movw_pair(&[0x00, 0x00, 0x09, 0xE3, 0x00, 0x00, 0x40, 0xE3], 0x8000);
        let mut bad = v[0].clone();
        bad.ops[1] = "r1".to_string();
        assert_eq!(resolve_movw_pair(&bad, &v[1]), None);
        bad.ops[1] = "0x1_0000".to_string();
        assert_eq!(resolve_movw_pair(&bad, &v[1]), None);
        let mut wide = v[1].clone();
        wide.ops[1] = "0x10000".to_string();
        assert_eq!(resolve_movw_pair(&v[0], &wide), None);
    }

    #[test]
    fn adrp_add_pair_resolves_final_address() {
        // adrp x0, #0 at 0x4000 (page 0x4000); add x0, x0, #0x10.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x40, 0x00, 0x91], 0x4000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mem_target, Some(0x4000));
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x4010));
        // Nonzero page: adrp x2, +0x1000 (page 0x5000); add x2, x2, #0x123.
        let v = adrp_pair(&[0x02, 0x00, 0x00, 0xB0, 0x42, 0x8c, 0x04, 0x91], 0x4000);
        assert_eq!(v[0].mem_target, Some(0x5000));
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x5123));
        // Cross-destination add still resolves: add x1, x0, #0x10.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x01, 0x40, 0x00, 0x91], 0x4000);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x4010));
    }

    #[test]
    fn adrp_ldr_pair_resolves_final_address() {
        // adrp x0, #0 at 0x4000; ldr x0, [x0, #0x8].
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x04, 0x40, 0xF9], 0x4000);
        assert_eq!(v.len(), 2);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x4008));
        // Zero-offset form (ldr x0, [x0]) resolves to the page itself.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x40, 0xF9], 0x4000);
        assert_eq!(v[1].ops, ["x0", "[x0]"]);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x4000));
        // Narrow-destination load resolves too: ldr x1, [x0, #0x10].
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x01, 0x08, 0x40, 0xF9], 0x4000);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x4010));
    }

    #[test]
    fn adrp_pair_rejects_non_pairs() {
        // Register mismatch: adrp x0 but add x0, x1, #0x10.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x20, 0x40, 0x00, 0x91], 0x4000);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), None);
        // Wrong second mnemonic: sub x0, x0, #0x10.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x40, 0x00, 0xD1], 0x4000);
        assert_eq!(v[1].mnem, "sub");
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), None);
        // Shifted add (lsl #12) changes the offset encoding: rejected.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x04, 0x40, 0x91], 0x4000);
        assert_eq!(v[1].ops.len(), 4);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), None);
        // First instruction is not adrp.
        let v = adrp_pair(&[0x00, 0x40, 0x00, 0x91, 0x00, 0x40, 0x00, 0x91], 0x4000);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), None);
        // Missing page base never resolves.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x40, 0x00, 0x91], 0x4000);
        let mut no_page = v[0].clone();
        no_page.mem_target = None;
        assert_eq!(resolve_adrp_pair(&no_page, &v[1]), None);
        // Unparseable immediates never resolve, never panic.
        let mut bad_imm = v[1].clone();
        bad_imm.ops[2] = "#zz".to_string();
        assert_eq!(resolve_adrp_pair(&v[0], &bad_imm), None);
        bad_imm.ops[2] = "x1".to_string();
        assert_eq!(resolve_adrp_pair(&v[0], &bad_imm), None);
        let mut bad_ldr = v[1].clone();
        bad_ldr.mnem = "ldr".to_string();
        bad_ldr.ops = vec!["x0".to_string(), "[x1".to_string(), "#0x8]".to_string()];
        assert_eq!(resolve_adrp_pair(&v[0], &bad_ldr), None);
    }

    #[test]
    fn auipc_addi_pair_resolves_final_address() {
        // auipc a0, 2 at 0x10000 (page 0x12000); addi a0, a0, 52.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x13, 0x05, 0x45, 0x03], 0x10000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mem_target, Some(0x12000));
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
        // addiw decodes the same shape and resolves identically.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x9B, 0x05, 0x45, 0x03], 0x10000);
        assert_eq!(v[1].ops, ["a1", "a0", "52"]);
        assert_eq!(v[1].mnem, "addiw");
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
        // Negative offsets sign-extend: addi a0, a0, -1 off the page.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x13, 0x05, 0xF5, 0xFF], 0x10000);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x11FFF));
        // Cross-destination addi still resolves: only the base must match.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x93, 0x05, 0x45, 0x03], 0x10000);
        assert_eq!(v[1].ops, ["a1", "a0", "52"]);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
    }

    #[test]
    fn auipc_load_store_pair_resolves_final_address() {
        // auipc a0, 2 at 0x10000 (page 0x12000); lw a0, 52(a0).
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x03, 0x25, 0x45, 0x03], 0x10000);
        assert_eq!(v.len(), 2);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
        // ld resolves the same slot shape.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x03, 0x35, 0x45, 0x03], 0x10000);
        assert_eq!(v[1].mnem, "ld");
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
        // sw references the stored-to global the same way.
        let v = auipc_pair(&[0x17, 0x26, 0x00, 0x00, 0x23, 0x22, 0xA6, 0x02], 0x10010);
        assert_eq!(v[0].mem_target, Some(0x12010));
        assert_eq!(v[1].mnem, "sw");
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
        // Negative load offsets sign-extend: lw a0, -4(a0) off the page.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x03, 0x25, 0xC5, 0xFF], 0x10000);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x11FFC));
    }

    #[test]
    fn auipc_pair_rejects_non_pairs() {
        // Base mismatch: auipc a0 but addi a1, a1, 52.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x93, 0x85, 0x45, 0x03], 0x10000);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), None);
        // Wrong second mnemonic: register-register add never resolves.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x33, 0x05, 0xB5, 0x00], 0x10000);
        assert_eq!(v[1].mnem, "add");
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), None);
        // Load base mismatch: lw a0, 52(a1).
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x03, 0xA5, 0x45, 0x03], 0x10000);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), None);
        // First instruction is not auipc.
        let v = auipc_pair(&[0x13, 0x05, 0x45, 0x03, 0x13, 0x05, 0x45, 0x03], 0x10000);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), None);
        // Missing page base never resolves.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x13, 0x05, 0x45, 0x03], 0x10000);
        let mut no_page = v[0].clone();
        no_page.mem_target = None;
        assert_eq!(resolve_auipc_pair(&no_page, &v[1]), None);
        // Unparseable offsets never resolve, never panic.
        let mut bad_imm = v[1].clone();
        bad_imm.ops[2] = "zz".to_string();
        assert_eq!(resolve_auipc_pair(&v[0], &bad_imm), None);
        let mut bad_slot =
            auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x03, 0x25, 0x45, 0x03], 0x10000)[1].clone();
        bad_slot.ops[1] = "52a0)".to_string();
        assert_eq!(resolve_auipc_pair(&v[0], &bad_slot), None);
        bad_slot.ops[1] = "52()".to_string();
        assert_eq!(resolve_auipc_pair(&v[0], &bad_slot), None);
    }

    fn mips_pair(bytes: &[u8], va: u64) -> Vec<Insn> {
        disasm_mips(bytes, va, 8).expect("mips pair must decode")
    }

    #[test]
    fn mips_lui_reports_high_halfword_base() {
        // lui $t0, 0x1234 writes 0x12340000; the low half rides in the
        // next row, so the row itself carries only the base.
        let v = mips_pair(&[0x34, 0x12, 0x08, 0x3C], 0x10000);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnem, "lui");
        assert_eq!(v[0].ops, ["$t0", "0x1234"]);
        assert_eq!(v[0].mem_target, Some(0x1234_0000));
        // A non-lui row carries no base.
        let v = mips_pair(&[0x10, 0x00, 0x08, 0x25], 0x10000);
        assert_eq!(v[0].mnem, "addiu");
        assert_eq!(v[0].mem_target, None);
    }

    #[test]
    fn mips_lui_addiu_pair_resolves_final_address() {
        // lui $t0, 0x4; addiu $t0, $t0, 0x10 -> 0x40010.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x08, 0x25], 0x40000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mem_target, Some(0x40000));
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40010));
        // A negative low part wraps at 32 bits: -0x10 off 0x40000.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0xF0, 0xFF, 0x08, 0x25], 0x40000);
        assert_eq!(v[1].ops, ["$t0", "$t0", "-0x10"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x3FFF0));
        // Cross-destination addiu still resolves: addiu $t1, $t0, 0x10.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x09, 0x25], 0x40000);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40010));
    }

    #[test]
    fn mips_lui_addu_move_pair_resolves_base() {
        // lui $t0, 0x4; addu $t1, $t0, $zero copies the base.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x21, 0x48, 0x00, 0x01], 0x40000);
        assert_eq!(v[1].mnem, "addu");
        assert_eq!(v[1].ops, ["$t1", "$t0", "$zero"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40000));
        // Either operand order copies: addu $t1, $zero, $t0.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x21, 0x48, 0x08, 0x00], 0x40000);
        assert_eq!(v[1].ops, ["$t1", "$zero", "$t0"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40000));
        // A real add of two live registers is not exact.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x21, 0x40, 0x09, 0x01], 0x40000);
        assert_eq!(v[1].ops, ["$t0", "$t0", "$t1"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), None);
    }

    #[test]
    fn mips_lui_mem_pair_resolves_final_address() {
        // lui $t0, 0x4; lw $t1, 0x10($t0) -> 0x40010.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x09, 0x8D], 0x40000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].ops, ["$t1", "0x10($t0)"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40010));
        // Negative offsets wrap too: lw $t1, -0x10($t0) -> 0x3FFF0.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0xF0, 0xFF, 0x09, 0x8D], 0x40000);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x3FFF0));
        // Stores reference their slot the same way: sw $t1, 0x20($t0).
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x20, 0x00, 0x09, 0xAD], 0x40000);
        assert_eq!(v[1].mnem, "sw");
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40020));
    }

    #[test]
    fn mips_pair_rejects_non_pairs() {
        // Register mismatch: addiu reads $t1, not the lui $t0.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x29, 0x25], 0x40000);
        assert_eq!(v[1].ops, ["$t1", "$t1", "0x10"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), None);
        // Wrong second mnemonic: subu $t0, $t0, $t1.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x23, 0x40, 0x09, 0x01], 0x40000);
        assert_eq!(v[1].mnem, "subu");
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), None);
        // First instruction is not lui.
        let v = mips_pair(&[0x10, 0x00, 0x08, 0x25, 0x10, 0x00, 0x08, 0x25], 0x40000);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), None);
        // Memory base mismatch: lw through $t1.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x29, 0x8D], 0x40000);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), None);
        // Unparseable immediates never resolve, never panic.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x08, 0x25], 0x40000);
        let mut bad = v[1].clone();
        bad.ops[2] = "r1".to_string();
        assert_eq!(resolve_mips_pair(&v[0], &bad), None);
        let mut wide = v[0].clone();
        wide.ops[1] = "0x1_0000".to_string();
        assert_eq!(resolve_mips_pair(&wide, &v[1]), None);
        let mut bad_mem = v[1].clone();
        bad_mem.mnem = "lw".to_string();
        bad_mem.ops = vec!["$t1".to_string(), "0x10($t1)".to_string()];
        assert_eq!(resolve_mips_pair(&v[0], &bad_mem), None);
    }
}
