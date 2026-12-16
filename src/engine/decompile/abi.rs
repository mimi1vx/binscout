//! Calling-convention tables and call annotation.

use std::collections::BTreeMap;

use crate::arch::Arch;
use crate::engine::decompile::func::LiftedFunc;
use crate::engine::decompile::ir::{BinOp, CallTarget, Expr, Stmt, Var};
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

/// Signed value of a constant expression, sign-extended from its width.
fn const_delta(expr: &Expr) -> Option<i64> {
    let Expr::Const { value, bits } = expr else {
        return None;
    };
    let bits = (*bits).min(64);
    if bits == 0 {
        Some(0)
    } else if bits >= 64 {
        Some(*value as i64)
    } else {
        let shift = 64 - bits;
        Some(((*value << shift) as i64) >> shift)
    }
}

fn is_esp_var(var: &Var) -> bool {
    matches!(var, Var::Reg { name, .. } if name == "esp")
}

fn is_sp_expr(expr: &Expr, sp_reg: &str) -> bool {
    matches!(expr, Expr::Var(Var::Reg { name, .. }) if name == sp_reg)
}

/// Stack-pointer offset after assigning `src` to the stack pointer, if the
/// source is a recognized `sp +/- constant` form.
fn sp_next(cur: Option<i64>, src: &Expr, sp_reg: &str) -> Option<i64> {
    if is_sp_expr(src, sp_reg) {
        return cur;
    }
    let Expr::Bin { op, a, b, .. } = src else {
        return None;
    };
    match op {
        BinOp::Add => {
            if is_sp_expr(a, sp_reg)
                && let Some(d) = const_delta(b)
            {
                cur.and_then(|v| v.checked_add(d))
            } else if is_sp_expr(b, sp_reg)
                && let Some(d) = const_delta(a)
            {
                cur.and_then(|v| v.checked_add(d))
            } else {
                None
            }
        }
        BinOp::Sub if is_sp_expr(a, sp_reg) => {
            const_delta(b).and_then(|d| cur.and_then(|v| v.checked_sub(d)))
        }
        _ => None,
    }
}

/// Fill every [`Stmt::Call`] in `f` with `conv` argument, return, and clobber registers.
///
/// The `args` are a superset at this point, trimmed after SSA. For 32-bit
/// conventions the arguments are the stack slots written since the previous
/// call in the same block, lowest offset first; `callee_pop(t)` bounds a
/// stdcall callee's argument count to its cleaned stack bytes.
pub fn annotate_calls(f: &mut LiftedFunc, conv: CallConv, callee_pop: &dyn Fn(u64) -> Option<u16>) {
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

    let is32 = matches!(conv, CallConv::Cdecl32 | CallConv::Stdcall32 { .. });
    for block in f.blocks.values_mut() {
        let mut pending: BTreeMap<i64, Expr> = BTreeMap::new();
        let mut sp: Option<i64> = if block.start == f.entry {
            Some(0)
        } else {
            None
        };
        for insn in &mut block.insns {
            let sp_before = sp;
            let has_call = insn
                .stmts
                .iter()
                .any(|stmt| matches!(stmt, Stmt::Call { .. }));
            // The call's own return-address slot belongs to this instruction,
            // not to the arguments the caller pushed before it.
            let pending_before = if has_call {
                pending.clone()
            } else {
                BTreeMap::new()
            };
            for stmt in &mut insn.stmts {
                match stmt {
                    Stmt::Assign {
                        dst:
                            Var::Stack {
                                off,
                                bits: slot_bits,
                            },
                        src,
                    } if is32 && *slot_bits == 32 => {
                        pending.insert(*off, src.clone());
                    }
                    Stmt::Assign { dst, src } if is32 && is_esp_var(dst) => {
                        sp = sp_next(sp, src, "esp");
                    }
                    Stmt::Call {
                        target,
                        args: call_args,
                        ret: call_ret,
                        clobbers: call_clobbers,
                    } => {
                        *call_args = args.clone();
                        *call_ret = Some(ret.clone());
                        *call_clobbers = clobbers.clone();
                        if is32 {
                            let pop = match target {
                                CallTarget::Direct(t) => callee_pop(*t),
                                CallTarget::Indirect(_) => None,
                            };
                            let mut exprs: Vec<Expr> = pending_before
                                .iter()
                                .filter(|(off, _)| sp_before.is_none_or(|t| **off >= t))
                                .map(|(_, expr)| expr.clone())
                                .collect();
                            if let Some(n) = pop {
                                exprs.truncate(usize::from(n / 4));
                            }
                            *call_args = exprs;
                            pending.clear();
                            if let Some(n) = pop {
                                sp = sp.and_then(|v| v.checked_add(i64::from(n)));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}
