use rvdasm::disassembler::{Disassembler as RiscvDecoder, Xlen as RiscvXlen};
use rvdasm::insn::Insn as RiscvInsn;

use crate::error::{Error, Result};

use super::text::{limit_err, split_asm};
use super::{DecodeError, Insn, PartialDisasm};

/// Convert one decoded RISC-V instruction to [`Insn`].
///
/// Shared by the range prefix decoder and the first-instruction decoder so
/// both report identical mnemonics, operands, and branch/memory targets.
/// Text is rvdasm's `no-aliases` form (canonical mnemonics, ABI register
/// names, branch targets as absolute `0x` addresses) split by
/// [`split_asm`]; structured [`super::Operand`] rows stay empty like the other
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
pub(super) fn disasm_first_riscv(bytes: &[u8], va: u64, xlen: u8) -> Result<Option<Insn>> {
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

pub(super) fn disasm_riscv(bytes: &[u8], va: u64, max_insns: usize, xlen: u8) -> Result<Vec<Insn>> {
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
pub(super) fn disasm_riscv_partial(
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
