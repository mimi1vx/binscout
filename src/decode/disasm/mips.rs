use rabbitizer::isa::IsaVersion as MipsIsa;
use rabbitizer::operands::DefaultLabelDisplay as MipsLabelDisplay;
use rabbitizer::{
    Instruction as MipsInstruction, InstructionDisplayFlags as MipsDisplayFlags,
    InstructionFlags as MipsFlags, Vram as MipsVram,
};

use crate::error::{Error, Result};

use super::pairs::parse_bare_imm;
use super::text::{limit_err, split_asm};
use super::{DecodeError, Insn, PartialDisasm};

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
/// Structured [`super::Operand`] rows stay empty like the other non-x86 backends.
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
/// instruction (see [`super::pairs::resolve_mips_pair`]). Anything else (wrong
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
pub(super) fn disasm_first_mips(bytes: &[u8], va: u64) -> Result<Option<Insn>> {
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

pub(super) fn disasm_mips(bytes: &[u8], va: u64, max_insns: usize) -> Result<Vec<Insn>> {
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
pub(super) fn disasm_mips_partial(
    bytes: &[u8],
    va: u64,
    max_insns: usize,
) -> Result<PartialDisasm> {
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
