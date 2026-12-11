use yaxpeax_arch::Decoder as ArmDecoder;
use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand as A64Operand};

use crate::error::{Error, Result};

use super::text::{limit_err, split_asm};
use super::{DecodeError, Insn, PartialDisasm};

pub(super) fn disasm_aarch64(bytes: &[u8], va: u64, max_insns: usize) -> Result<Vec<Insn>> {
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
pub(super) fn disasm_first_aarch64(bytes: &[u8], va: u64) -> Result<Option<Insn>> {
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
pub(super) fn disasm_aarch64_partial(
    bytes: &[u8],
    va: u64,
    max_insns: usize,
) -> Result<PartialDisasm> {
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
