//! Target architecture vocabulary shared by the loader, disassembler,
//! and analysis layers.

use crate::error::{Error, Result};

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

/// Canonical arch-name table: the single spelling list for every
/// [`Arch`] mode. [`arch_name`], [`parse_arch`], and [`parse_raw_arch`]
/// all read this table; only case handling and the error variant differ
/// per entry point.
const ARCH_NAMES: [(Arch, &str); 10] = [
    (Arch::X86_64, "x86_64"),
    (Arch::X86_32, "x86_32"),
    (Arch::Aarch64, "aarch64"),
    (Arch::Arm32, "arm32"),
    (Arch::Thumb, "thumb"),
    (Arch::Riscv32, "riscv32"),
    (Arch::Riscv64, "riscv64"),
    (Arch::Mips32, "mips32"),
    (Arch::Ppc32, "ppc32"),
    (Arch::Ppc64, "ppc64"),
];

/// Exact (case-sensitive) lookup in `ARCH_NAMES`.
fn lookup_arch(s: &str) -> Option<Arch> {
    ARCH_NAMES
        .iter()
        .find(|(_, name)| *name == s)
        .map(|(arch, _)| *arch)
}

/// Canonical arch string used in [`crate::project::store::BinaryMeta`] and
/// [`crate::protocol::ProjectInfo`].
#[must_use]
pub fn arch_name(arch: Arch) -> &'static str {
    ARCH_NAMES
        .iter()
        .find(|(candidate, _)| *candidate == arch)
        .map(|(_, name)| *name)
        .expect("every Arch variant appears in ARCH_NAMES")
}

/// Inverse of [`arch_name`].
///
/// # Errors
/// [`Error::Storage`] on an unknown persisted value (corrupt/forged DB).
pub fn parse_arch(s: &str) -> Result<Arch> {
    lookup_arch(s).ok_or_else(|| Error::Storage(format!("unknown arch in project db: {s}")))
}

/// Parse an explicit raw architecture name.
///
/// Accepts the ten disassembler modes (`x86_64`, `x86_32`, `aarch64`,
/// `arm32`, `thumb`, `riscv32`, `riscv64`, `mips32`, `ppc32`, `ppc64`), case-insensitively.
/// `mips32` decodes little-endian words (see [`crate::decode::disasm`]).
///
/// # Errors
/// [`Error::Invalid`] for anything else.
pub fn parse_raw_arch(s: &str) -> Result<crate::arch::Arch> {
    let lowered = s.to_lowercase();
    lookup_arch(&lowered).ok_or_else(|| {
        Error::Invalid(format!(
            "unknown arch: {s:?} (expected one of {})",
            ARCH_NAMES
                .iter()
                .map(|(_, name)| *name)
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })
}
