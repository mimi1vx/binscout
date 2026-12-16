//! Calling-convention tables and call annotation.

use crate::arch::Arch;
use crate::engine::decompile::func::LiftedFunc;
use crate::engine::decompile::ir::{Expr, Stmt, Var};
use crate::format::loader::BinaryFormat;

/// Calling convention of a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum CallConv {
    /// System V AMD64 (ELF, Mach-O, and raw x86_64).
    SysV64,
    /// Microsoft x64 (PE x86_64).
    Win64,
    /// 32-bit x86 cdecl.
    Cdecl32,
    /// 32-bit x86 stdcall; `pop` is the callee-cleaned stack bytes.
    Stdcall32 {
        /// Callee-cleaned stack bytes.
        pop: u16,
    },
    /// ARM64 AAPCS64.
    Aapcs64,
}

/// Convention chosen from `arch` and the container `format`.
pub fn default_conv(arch: Arch, format: BinaryFormat) -> CallConv {
    match arch {
        Arch::X86_64 if format == BinaryFormat::Pe => CallConv::Win64,
        Arch::X86_64 => CallConv::SysV64,
        Arch::X86_32 => CallConv::Cdecl32,
        Arch::Aarch64 => CallConv::Aapcs64,
        other => {
            debug_assert!(false, "unsupported arch for decompile: {other:?}");
            CallConv::SysV64
        }
    }
}

impl CallConv {
    /// Integer parameter registers, in argument order.
    pub fn int_params(self) -> &'static [&'static str] {
        match self {
            CallConv::SysV64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            CallConv::Win64 => &["rcx", "rdx", "r8", "r9"],
            CallConv::Cdecl32 | CallConv::Stdcall32 { .. } => &[],
            CallConv::Aapcs64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        }
    }

    /// Register holding the integer return value.
    pub fn ret_reg(self) -> &'static str {
        match self {
            CallConv::SysV64 | CallConv::Win64 => "rax",
            CallConv::Cdecl32 | CallConv::Stdcall32 { .. } => "eax",
            CallConv::Aapcs64 => "x0",
        }
    }

    /// Registers a call may clobber (caller-saved).
    pub fn caller_saved(self) -> &'static [&'static str] {
        match self {
            CallConv::SysV64 => &["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
            CallConv::Win64 => &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
            CallConv::Cdecl32 | CallConv::Stdcall32 { .. } => &["eax", "ecx", "edx"],
            CallConv::Aapcs64 => &[
                "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
                "x13", "x14", "x15", "x16", "x17", "x18", "x30",
            ],
        }
    }

    /// Entry-relative offset of the first stack-passed parameter.
    pub fn stack_param_base(self) -> i64 {
        match self {
            // 8-byte return address.
            CallConv::SysV64 => 8,
            // Return address plus the 32-byte shadow space.
            CallConv::Win64 => 40,
            CallConv::Cdecl32 | CallConv::Stdcall32 { .. } => 4,
            CallConv::Aapcs64 => 0,
        }
    }

    /// Register width in bits (64 or 32).
    pub fn reg_bits(self) -> u16 {
        match self {
            CallConv::SysV64 | CallConv::Win64 | CallConv::Aapcs64 => 64,
            CallConv::Cdecl32 | CallConv::Stdcall32 { .. } => 32,
        }
    }
}

/// Fill every [`Stmt::Call`] in `f` with `conv` argument, return, and clobber registers.
///
/// The `args` are a superset at this point, trimmed after SSA.
pub fn annotate_calls(f: &mut LiftedFunc, conv: CallConv) {
    let bits = conv.reg_bits();
    let args: Vec<Expr> = conv
        .int_params()
        .iter()
        .map(|name| Expr::Var(Var::reg(name, bits)))
        .collect();
    let ret_reg = conv.ret_reg();
    let ret = Var::reg(ret_reg, bits);
    let mut clobbers: Vec<Var> = conv
        .caller_saved()
        .iter()
        .filter(|name| **name != ret_reg)
        .map(|name| Var::reg(name, bits))
        .collect();
    clobbers.push(Var::Flags);

    for block in f.blocks.values_mut() {
        for insn in &mut block.insns {
            for stmt in &mut insn.stmts {
                if let Stmt::Call {
                    args: call_args,
                    ret: call_ret,
                    clobbers: call_clobbers,
                    ..
                } = stmt
                {
                    *call_args = args.clone();
                    *call_ret = Some(ret.clone());
                    *call_clobbers = clobbers.clone();
                }
            }
        }
    }
}
