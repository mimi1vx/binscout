//! Per-instruction lifting from machine code to the semantic IR.

pub mod aarch64;
pub mod x86;

use crate::arch::Arch;
use crate::decode::disasm::Insn;
use crate::engine::decompile::ir::LiftedInsn;

/// Lift one analysed instruction, or `None` for an unsupported architecture.
pub fn lift_insn(arch: Arch, insn: &Insn) -> Option<LiftedInsn> {
    match arch {
        Arch::X86_64 => Some(x86::lift_x86(64, insn)),
        Arch::X86_32 => Some(x86::lift_x86(32, insn)),
        Arch::Aarch64 => Some(aarch64::lift_a64(insn)),
        _ => None,
    }
}
