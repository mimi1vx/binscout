use std::cell::RefCell;

use iced_x86::{
    Decoder, DecoderOptions, Formatter as _, Instruction, IntelFormatter, OpKind, Register,
};

use crate::error::{Error, Result};

use super::text::{limit_err, split_asm};
use super::{DecodeError, Insn, Operand, PartialDisasm};

pub(super) fn disasm_x86(
    bytes: &[u8],
    va: u64,
    max_insns: usize,
    bitness: u32,
) -> Result<Vec<Insn>> {
    let partial = disasm_x86_partial(bytes, va, max_insns, bitness)?;
    match partial.error_at {
        Some(e) => Err(Error::Invalid(e.message)),
        None => Ok(partial.insns),
    }
}

thread_local! {
    /// Reused x86 format scratch for single-instruction decodes.
    ///
    /// [`super::disasm_first`] runs once per decoded instruction during the Pass-A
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
pub(super) fn disasm_first_x86(bytes: &[u8], va: u64, bitness: u32) -> Result<Option<Insn>> {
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
/// prefix property [`crate::engine::analysis`] relies on for single-instruction
/// `decode_one`). The first invalid opcode ends the prefix with `error_at`.
pub(super) fn disasm_x86_partial(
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
