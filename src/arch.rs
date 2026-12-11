//! Target architecture vocabulary shared by the loader, disassembler,
//! and analysis layers.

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
}
