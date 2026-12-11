use powerpc::{Extensions as PpcExtensions, Ins as PpcIns};

use crate::error::{Error, Result};

use super::text::{limit_err, split_asm};
use super::{DecodeError, Insn, PartialDisasm};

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
/// structured [`super::Operand`] rows stay empty like the other non-x86 backends.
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
pub(super) fn disasm_first_ppc(bytes: &[u8], va: u64, is64: bool) -> Result<Option<Insn>> {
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

pub(super) fn disasm_ppc(bytes: &[u8], va: u64, max_insns: usize, is64: bool) -> Result<Vec<Insn>> {
    let partial = disasm_ppc_partial(bytes, va, max_insns, is64)?;
    match partial.error_at {
        Some(e) => Err(Error::Invalid(e.message)),
        None => Ok(partial.insns),
    }
}

/// Prefix decode over PowerPC bytes: fixed 4-byte big-endian words, so the
/// first [`powerpc::Opcode::Illegal`] word ends the prefix with `error_at`.
/// A short tail (< 4 bytes) fails its word decode the same way.
pub(super) fn disasm_ppc_partial(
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
