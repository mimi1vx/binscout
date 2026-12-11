use yaxpeax_arch::Decoder as ArmDecoder;
use yaxpeax_arm::armv7::{
    ConditionCode as ArmV7Condition, InstDecoder as ArmV7Decoder, Instruction as ArmV7Instruction,
    Opcode as ArmV7Opcode, Operand as ArmV7Operand,
};

use crate::error::{Error, Result};

use super::text::{limit_err, split_asm};
use super::{DecodeError, Insn, PartialDisasm};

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
pub(super) fn disasm_first_arm32(bytes: &[u8], va: u64) -> Result<Option<Insn>> {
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
pub(super) fn disasm_first_thumb(bytes: &[u8], va: u64) -> Result<Option<Insn>> {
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
/// no IT instruction, so callers gate on [`crate::decode::disasm::Arch::Thumb`].
pub(crate) fn it_block_len(mnem: &str) -> Option<u8> {
    let mask = mnem.strip_prefix("it")?;
    if mask.len() > 3 || !mask.bytes().all(|b| b == b'e' || b == b't') {
        return None;
    }
    Some(mask.len() as u8 + 1)
}

pub(super) fn disasm_arm32(bytes: &[u8], va: u64, max_insns: usize) -> Result<Vec<Insn>> {
    let partial = disasm_arm32_partial(bytes, va, max_insns)?;
    match partial.error_at {
        Some(e) => Err(Error::Invalid(e.message)),
        None => Ok(partial.insns),
    }
}

/// Prefix decode over ARM32 bytes: fixed 4-byte words decode
/// independently, so the first bad word ends the prefix with `error_at`.
/// A short tail (< 4 bytes) fails its word decode the same way.
pub(super) fn disasm_arm32_partial(
    bytes: &[u8],
    va: u64,
    max_insns: usize,
) -> Result<PartialDisasm> {
    disasm_armv7_partial(bytes, va, max_insns, false)
}

pub(super) fn disasm_thumb(bytes: &[u8], va: u64, max_insns: usize) -> Result<Vec<Insn>> {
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
pub(super) fn disasm_thumb_partial(
    bytes: &[u8],
    va: u64,
    max_insns: usize,
) -> Result<PartialDisasm> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
