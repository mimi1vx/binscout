//! Typed semantic IR for the decompiler.
//!
//! The `Display` impls are deterministic debug text, not C output:
//!
//! ```text
//! rax
//! stack[-12]:32
//! rax_3
//! flags
//! t1
//! 0x3:64
//! add.64(rax, 0x3:64)
//! slt(a, b)
//! cond.eq(flags)
//! flags.sub.64(a, b)
//! load.32(addr)
//! select.64(c, t, f)
//! name(args)
//! rax = add.64(rax, 0x3:64)
//! store.32(addr) = v
//! call 0x1014(args) -> rax
//! goto 0x1004
//! if slt(a, b) goto 0x1004 else 0x1002
//! jmp *(e)
//! return
//! return e
//! rax_3 = phi(0x1000: rax_1, 0x1008: rax_2)
//! unlifted cpuid
//! ```

use std::fmt;

/// A variable: register, stack slot, temp, flags, or an SSA version of one.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Var {
    /// Full architectural register; sub-registers are expressed with Trunc/partial writes.
    Reg {
        /// Register name, e.g. `rax`.
        name: String,
        /// Register width in bits.
        bits: u16,
    },
    /// Stack slot; `off` is relative to the stack pointer at function entry (entry sp = 0).
    Stack {
        /// Byte offset from the entry stack pointer.
        off: i64,
        /// Slot width in bits.
        bits: u16,
    },
    /// Compiler-generated temporary.
    Temp {
        /// Temporary number.
        id: u32,
        /// Temporary width in bits.
        bits: u16,
    },
    /// Condition flags (x86 EFLAGS / AArch64 NZCV) as one variable.
    Flags,
    /// SSA version of a base variable; version 0 = value on function entry.
    Ssa {
        /// Variable this version refers to.
        base: Box<Var>,
        /// SSA version number.
        version: u32,
    },
}

impl Var {
    /// Register variable with `name` and width `bits`.
    pub fn reg(name: &str, bits: u16) -> Var {
        Var::Reg {
            name: name.to_owned(),
            bits,
        }
    }

    /// Width in bits of this variable; `Flags` has width 0.
    pub fn bits(&self) -> u16 {
        match self {
            Var::Reg { bits, .. } | Var::Stack { bits, .. } | Var::Temp { bits, .. } => *bits,
            Var::Flags => 0,
            Var::Ssa { base, .. } => base.bits(),
        }
    }
}

/// Binary arithmetic, logic, shift, and short-circuit operators.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum BinOp {
    /// `a + b`
    Add,
    /// `a - b`
    Sub,
    /// `a * b`
    Mul,
    /// Unsigned division.
    UDiv,
    /// Signed division.
    SDiv,
    /// Unsigned remainder.
    URem,
    /// Signed remainder.
    SRem,
    /// Bitwise and.
    And,
    /// Bitwise or.
    Or,
    /// Bitwise xor.
    Xor,
    /// Logical left shift.
    Shl,
    /// Logical right shift.
    LShr,
    /// Arithmetic right shift.
    AShr,
    /// Short-circuit logical and.
    LAnd,
    /// Short-circuit logical or.
    LOr,
}

impl BinOp {
    fn as_str(self) -> &'static str {
        match self {
            BinOp::Add => "add",
            BinOp::Sub => "sub",
            BinOp::Mul => "mul",
            BinOp::UDiv => "udiv",
            BinOp::SDiv => "sdiv",
            BinOp::URem => "urem",
            BinOp::SRem => "srem",
            BinOp::And => "and",
            BinOp::Or => "or",
            BinOp::Xor => "xor",
            BinOp::Shl => "shl",
            BinOp::LShr => "lshr",
            BinOp::AShr => "ashr",
            BinOp::LAnd => "land",
            BinOp::LOr => "lor",
        }
    }
}

/// Unary operators.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum UnOp {
    /// Two's-complement negation.
    Neg,
    /// Bitwise not.
    Not,
    /// Logical not.
    LNot,
}

impl UnOp {
    fn as_str(self) -> &'static str {
        match self {
            UnOp::Neg => "neg",
            UnOp::Not => "not",
            UnOp::LNot => "lnot",
        }
    }
}

/// Condition codes for comparisons and flag tests.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Cond {
    /// Equal / zero.
    Eq,
    /// Not equal / nonzero.
    Ne,
    /// Unsigned less than.
    Ult,
    /// Unsigned less than or equal.
    Ule,
    /// Unsigned greater than.
    Ugt,
    /// Unsigned greater than or equal.
    Uge,
    /// Signed less than.
    Slt,
    /// Signed less than or equal.
    Sle,
    /// Signed greater than.
    Sgt,
    /// Signed greater than or equal.
    Sge,
    /// Negative.
    Neg,
    /// Positive (not negative).
    Pos,
    /// Overflow.
    Ovf,
    /// No overflow.
    NoOvf,
    /// Parity even (x86 PF).
    Parity,
    /// Parity odd.
    NoParity,
}

impl Cond {
    /// The opposite condition.
    pub fn negate(self) -> Cond {
        match self {
            Cond::Eq => Cond::Ne,
            Cond::Ne => Cond::Eq,
            Cond::Ult => Cond::Uge,
            Cond::Ule => Cond::Ugt,
            Cond::Ugt => Cond::Ule,
            Cond::Uge => Cond::Ult,
            Cond::Slt => Cond::Sge,
            Cond::Sle => Cond::Sgt,
            Cond::Sgt => Cond::Sle,
            Cond::Sge => Cond::Slt,
            Cond::Neg => Cond::Pos,
            Cond::Pos => Cond::Neg,
            Cond::Ovf => Cond::NoOvf,
            Cond::NoOvf => Cond::Ovf,
            Cond::Parity => Cond::NoParity,
            Cond::NoParity => Cond::Parity,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Cond::Eq => "eq",
            Cond::Ne => "ne",
            Cond::Ult => "ult",
            Cond::Ule => "ule",
            Cond::Ugt => "ugt",
            Cond::Uge => "uge",
            Cond::Slt => "slt",
            Cond::Sle => "sle",
            Cond::Sgt => "sgt",
            Cond::Sge => "sge",
            Cond::Neg => "neg",
            Cond::Pos => "pos",
            Cond::Ovf => "ovf",
            Cond::NoOvf => "novf",
            Cond::Parity => "parity",
            Cond::NoParity => "noparity",
        }
    }
}

/// Which operation produced a flags value.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum FlagKind {
    /// Flags from a subtraction.
    Sub,
    /// Flags from an addition.
    Add,
    /// Flags from a bitwise and.
    And,
    /// Flags from a logic operation.
    Logic,
}

impl FlagKind {
    fn as_str(self) -> &'static str {
        match self {
            FlagKind::Sub => "sub",
            FlagKind::Add => "add",
            FlagKind::And => "and",
            FlagKind::Logic => "logic",
        }
    }
}

/// An expression value.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Expr {
    /// A variable read.
    Var(Var),
    /// Integer constant; value always masked to `bits`.
    Const {
        /// Constant value, masked to `bits`.
        value: u64,
        /// Width in bits.
        bits: u16,
    },
    /// Memory load of `bits` bits from `addr`.
    Load {
        /// Address expression.
        addr: Box<Expr>,
        /// Width in bits.
        bits: u16,
    },
    /// Unary operation.
    Un {
        /// Operator.
        op: UnOp,
        /// Operand.
        a: Box<Expr>,
        /// Result width in bits.
        bits: u16,
    },
    /// Binary operation.
    Bin {
        /// Operator.
        op: BinOp,
        /// Left operand.
        a: Box<Expr>,
        /// Right operand.
        b: Box<Expr>,
        /// Result width in bits.
        bits: u16,
    },
    /// Comparison with a 1-bit result.
    Cmp {
        /// Condition.
        cc: Cond,
        /// Left operand.
        a: Box<Expr>,
        /// Right operand.
        b: Box<Expr>,
    },
    /// Flags value produced by an operation.
    FlagsOf {
        /// Operation that set the flags.
        kind: FlagKind,
        /// Left operand.
        a: Box<Expr>,
        /// Right operand.
        b: Box<Expr>,
        /// Operand width in bits.
        bits: u16,
    },
    /// Test a condition code against a flags value; 1-bit result.
    CondOf {
        /// Condition to test.
        cc: Cond,
        /// Flags expression.
        flags: Box<Expr>,
    },
    /// Zero- or sign-extension to `bits`.
    Ext {
        /// True for sign-extension, false for zero-extension.
        signed: bool,
        /// Result width in bits.
        bits: u16,
        /// Operand.
        a: Box<Expr>,
    },
    /// Truncation to `bits`.
    Trunc {
        /// Result width in bits.
        bits: u16,
        /// Operand.
        a: Box<Expr>,
    },
    /// Conditional select between `t` and `f` on `cond`.
    Select {
        /// Condition expression.
        cond: Box<Expr>,
        /// Value when `cond` is true.
        t: Box<Expr>,
        /// Value when `cond` is false.
        f: Box<Expr>,
        /// Result width in bits.
        bits: u16,
    },
    /// Named intrinsic with arguments.
    Intrinsic {
        /// Intrinsic name.
        name: String,
        /// Arguments.
        args: Vec<Expr>,
        /// Result width in bits.
        bits: u16,
    },
}

impl Expr {
    /// Constant `value` masked to `bits` (bits 64 keeps every bit).
    pub fn c(value: u64, bits: u16) -> Expr {
        let value = if bits >= 64 {
            value
        } else {
            value & ((1u64 << bits) - 1)
        };
        Expr::Const { value, bits }
    }

    /// Register read of `name` with width `bits`.
    pub fn reg(name: &str, bits: u16) -> Expr {
        Expr::Var(Var::reg(name, bits))
    }

    /// Width in bits of this expression's result; comparisons yield 1.
    pub fn bits(&self) -> u16 {
        match self {
            Expr::Var(var) => var.bits(),
            Expr::Const { bits, .. }
            | Expr::Load { bits, .. }
            | Expr::Un { bits, .. }
            | Expr::Bin { bits, .. }
            | Expr::FlagsOf { bits, .. }
            | Expr::Ext { bits, .. }
            | Expr::Trunc { bits, .. }
            | Expr::Select { bits, .. }
            | Expr::Intrinsic { bits, .. } => *bits,
            Expr::Cmp { .. } | Expr::CondOf { .. } => 1,
        }
    }
}

/// Target of a call.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum CallTarget {
    /// Direct call to an absolute address.
    Direct(u64),
    /// Call through a computed address expression.
    Indirect(Expr),
}

/// A statement in lifted form.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Stmt {
    /// Assign `src` to `dst`.
    Assign {
        /// Destination variable.
        dst: Var,
        /// Source expression.
        src: Expr,
    },
    /// Store `value` at `addr`.
    Store {
        /// Address expression.
        addr: Expr,
        /// Value expression.
        value: Expr,
        /// Store width in bits.
        bits: u16,
    },
    /// Call; args/ret/clobbers are empty from the lifter and filled by the ABI stage.
    Call {
        /// Call target.
        target: CallTarget,
        /// Argument expressions.
        args: Vec<Expr>,
        /// Variable receiving the return value, if any.
        ret: Option<Var>,
        /// Variables clobbered by the call.
        clobbers: Vec<Var>,
    },
    /// Unconditional branch to `target`.
    Branch {
        /// Target address.
        target: u64,
    },
    /// Conditional branch.
    CBranch {
        /// Condition expression.
        cond: Expr,
        /// Target address when the condition holds.
        taken: u64,
        /// Target address when it does not.
        fallthrough: u64,
    },
    /// Jump through a computed address.
    IndirectJump {
        /// Address expression.
        addr: Expr,
    },
    /// Return; value is None from the lifter and filled by SSA construction.
    Return {
        /// Return value expression, if any.
        value: Option<Expr>,
    },
    /// SSA phi merging `args` (predecessor address, variable) into `dst`.
    Phi {
        /// Destination version.
        dst: Var,
        /// One `(predecessor address, variable)` pair per predecessor.
        args: Vec<(u64, Var)>,
    },
    /// An instruction the lifter does not model.
    Unlifted {
        /// Mnemonic of the unlifted instruction.
        mnem: String,
    },
}

/// The statements lifted from one machine instruction.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct LiftedInsn {
    /// Address of the instruction.
    pub addr: u64,
    /// Encoded instruction size in bytes.
    pub size: u8,
    /// Lifted statements.
    pub stmts: Vec<Stmt>,
}

impl LiftedInsn {
    /// True if any statement is [`Stmt::Unlifted`].
    pub fn is_unlifted(&self) -> bool {
        self.stmts
            .iter()
            .any(|s| matches!(s, Stmt::Unlifted { .. }))
    }
}

impl fmt::Display for Var {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Var::Reg { name, .. } => write!(f, "{name}"),
            Var::Stack { off, bits } => write!(f, "stack[{off}]:{bits}"),
            Var::Temp { id, .. } => write!(f, "t{id}"),
            Var::Flags => write!(f, "flags"),
            Var::Ssa { base, version } => write!(f, "{base}_{version}"),
        }
    }
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Expr::Var(var) => write!(f, "{var}"),
            Expr::Const { value, bits } => write!(f, "{value:#x}:{bits}"),
            Expr::Load { addr, bits } => write!(f, "load.{bits}({addr})"),
            Expr::Un { op, a, bits } => write!(f, "{}.{}({a})", op.as_str(), bits),
            Expr::Bin { op, a, b, bits } => write!(f, "{}.{}({a}, {b})", op.as_str(), bits),
            Expr::Cmp { cc, a, b } => write!(f, "{}({a}, {b})", cc.as_str()),
            Expr::FlagsOf { kind, a, b, bits } => {
                write!(f, "flags.{}.{bits}({a}, {b})", kind.as_str())
            }
            Expr::CondOf { cc, flags } => write!(f, "cond.{}({flags})", cc.as_str()),
            Expr::Ext { signed, bits, a } => {
                let name = if *signed { "sext" } else { "zext" };
                write!(f, "{name}.{bits}({a})")
            }
            Expr::Trunc { bits, a } => write!(f, "trunc.{bits}({a})"),
            Expr::Select {
                cond,
                t,
                f: fexpr,
                bits,
            } => {
                write!(f, "select.{bits}({cond}, {t}, {fexpr})")
            }
            Expr::Intrinsic { name, args, .. } => {
                write!(f, "{name}(")?;
                for (i, arg) in args.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{arg}")?;
                }
                write!(f, ")")
            }
        }
    }
}

impl fmt::Display for Stmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Stmt::Assign { dst, src } => write!(f, "{dst} = {src}"),
            Stmt::Store { addr, value, bits } => write!(f, "store.{bits}({addr}) = {value}"),
            Stmt::Call {
                target, args, ret, ..
            } => {
                write!(f, "call ")?;
                match target {
                    CallTarget::Direct(addr) => write!(f, "{addr:#x}")?,
                    CallTarget::Indirect(expr) => write!(f, "*({expr})")?,
                }
                write!(f, "(")?;
                for (i, arg) in args.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{arg}")?;
                }
                write!(f, ")")?;
                if let Some(ret) = ret {
                    write!(f, " -> {ret}")?;
                }
                Ok(())
            }
            Stmt::Branch { target } => write!(f, "goto {target:#x}"),
            Stmt::CBranch {
                cond,
                taken,
                fallthrough,
            } => write!(f, "if {cond} goto {taken:#x} else {fallthrough:#x}"),
            Stmt::IndirectJump { addr } => write!(f, "jmp *({addr})"),
            Stmt::Return { value } => match value {
                Some(value) => write!(f, "return {value}"),
                None => write!(f, "return"),
            },
            Stmt::Phi { dst, args } => {
                write!(f, "{dst} = phi(")?;
                for (i, (addr, var)) in args.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{addr:#x}: {var}")?;
                }
                write!(f, ")")
            }
            Stmt::Unlifted { mnem } => write!(f, "unlifted {mnem}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rax() -> Expr {
        Expr::reg("rax", 64)
    }

    #[test]
    fn const_masks_to_bits() {
        assert_eq!(
            Expr::c(0x1ff, 8),
            Expr::Const {
                value: 0xff,
                bits: 8
            }
        );
        assert_eq!(
            Expr::c(u64::MAX, 64),
            Expr::Const {
                value: u64::MAX,
                bits: 64
            }
        );
    }

    #[test]
    fn bits_of_exprs() {
        let cmp = Expr::Cmp {
            cc: Cond::Slt,
            a: Box::new(rax()),
            b: Box::new(Expr::c(3, 64)),
        };
        assert_eq!(cmp.bits(), 1);
        let bin = Expr::Bin {
            op: BinOp::Add,
            a: Box::new(rax()),
            b: Box::new(Expr::c(3, 64)),
            bits: 32,
        };
        assert_eq!(bin.bits(), 32);
        let ssa = Expr::Var(Var::Ssa {
            base: Box::new(Var::reg("rax", 64)),
            version: 2,
        });
        assert_eq!(ssa.bits(), 64);
        assert_eq!(Var::Flags.bits(), 0);
    }

    #[test]
    fn cond_negate_pairs() {
        let all = [
            Cond::Eq,
            Cond::Ne,
            Cond::Ult,
            Cond::Ule,
            Cond::Ugt,
            Cond::Uge,
            Cond::Slt,
            Cond::Sle,
            Cond::Sgt,
            Cond::Sge,
            Cond::Neg,
            Cond::Pos,
            Cond::Ovf,
            Cond::NoOvf,
            Cond::Parity,
            Cond::NoParity,
        ];
        for cond in all {
            assert_eq!(cond.negate().negate(), cond);
        }
        assert_eq!(Cond::Eq.negate(), Cond::Ne);
        assert_eq!(Cond::Ne.negate(), Cond::Eq);
        assert_eq!(Cond::Ult.negate(), Cond::Uge);
        assert_eq!(Cond::Uge.negate(), Cond::Ult);
        assert_eq!(Cond::Ule.negate(), Cond::Ugt);
        assert_eq!(Cond::Ugt.negate(), Cond::Ule);
        assert_eq!(Cond::Slt.negate(), Cond::Sge);
        assert_eq!(Cond::Sge.negate(), Cond::Slt);
        assert_eq!(Cond::Sle.negate(), Cond::Sgt);
        assert_eq!(Cond::Sgt.negate(), Cond::Sle);
        assert_eq!(Cond::Neg.negate(), Cond::Pos);
        assert_eq!(Cond::Pos.negate(), Cond::Neg);
        assert_eq!(Cond::Ovf.negate(), Cond::NoOvf);
        assert_eq!(Cond::NoOvf.negate(), Cond::Ovf);
        assert_eq!(Cond::Parity.negate(), Cond::NoParity);
        assert_eq!(Cond::NoParity.negate(), Cond::Parity);
    }

    #[test]
    fn display_var() {
        assert_eq!(
            Var::Reg {
                name: "rax".to_owned(),
                bits: 64,
            }
            .to_string(),
            "rax"
        );
        assert_eq!(
            Var::Stack { off: -12, bits: 32 }.to_string(),
            "stack[-12]:32"
        );
        assert_eq!(
            Var::Ssa {
                base: Box::new(Var::reg("rax", 64)),
                version: 3,
            }
            .to_string(),
            "rax_3"
        );
        assert_eq!(Var::Flags.to_string(), "flags");
        assert_eq!(Var::Temp { id: 1, bits: 64 }.to_string(), "t1");
    }

    #[test]
    fn display_expr() {
        assert_eq!(Expr::c(3, 64).to_string(), "0x3:64");
        let add = Expr::Bin {
            op: BinOp::Add,
            a: Box::new(rax()),
            b: Box::new(Expr::c(3, 64)),
            bits: 64,
        };
        assert_eq!(add.to_string(), "add.64(rax, 0x3:64)");
        let neg = Expr::Un {
            op: UnOp::Neg,
            a: Box::new(rax()),
            bits: 64,
        };
        assert_eq!(neg.to_string(), "neg.64(rax)");
        let zext = Expr::Ext {
            signed: false,
            bits: 64,
            a: Box::new(Expr::reg("eax", 32)),
        };
        assert_eq!(zext.to_string(), "zext.64(eax)");
        let sext = Expr::Ext {
            signed: true,
            bits: 64,
            a: Box::new(Expr::reg("eax", 32)),
        };
        assert_eq!(sext.to_string(), "sext.64(eax)");
        let trunc = Expr::Trunc {
            bits: 32,
            a: Box::new(rax()),
        };
        assert_eq!(trunc.to_string(), "trunc.32(rax)");
        let cmp = Expr::Cmp {
            cc: Cond::Slt,
            a: Box::new(Expr::reg("a", 64)),
            b: Box::new(Expr::reg("b", 64)),
        };
        assert_eq!(cmp.to_string(), "slt(a, b)");
        let cond_of = Expr::CondOf {
            cc: Cond::Eq,
            flags: Box::new(Expr::Var(Var::Flags)),
        };
        assert_eq!(cond_of.to_string(), "cond.eq(flags)");
        let flags_of = Expr::FlagsOf {
            kind: FlagKind::Sub,
            a: Box::new(Expr::reg("a", 64)),
            b: Box::new(Expr::reg("b", 64)),
            bits: 64,
        };
        assert_eq!(flags_of.to_string(), "flags.sub.64(a, b)");
        let load = Expr::Load {
            addr: Box::new(Expr::reg("addr", 64)),
            bits: 32,
        };
        assert_eq!(load.to_string(), "load.32(addr)");
        let select = Expr::Select {
            cond: Box::new(Expr::reg("c", 1)),
            t: Box::new(Expr::reg("t", 64)),
            f: Box::new(Expr::reg("f", 64)),
            bits: 64,
        };
        assert_eq!(select.to_string(), "select.64(c, t, f)");
        let intrinsic = Expr::Intrinsic {
            name: "name".to_owned(),
            args: vec![Expr::reg("args", 64)],
            bits: 64,
        };
        assert_eq!(intrinsic.to_string(), "name(args)");
    }

    #[test]
    fn display_stmt() {
        let assign = Stmt::Assign {
            dst: Var::reg("rax", 64),
            src: Expr::Bin {
                op: BinOp::Add,
                a: Box::new(rax()),
                b: Box::new(Expr::c(3, 64)),
                bits: 64,
            },
        };
        assert_eq!(assign.to_string(), "rax = add.64(rax, 0x3:64)");
        let store = Stmt::Store {
            addr: Expr::reg("addr", 64),
            value: Expr::reg("v", 32),
            bits: 32,
        };
        assert_eq!(store.to_string(), "store.32(addr) = v");
        let call = Stmt::Call {
            target: CallTarget::Direct(0x1014),
            args: vec![Expr::reg("args", 64)],
            ret: Some(Var::reg("rax", 64)),
            clobbers: vec![],
        };
        assert_eq!(call.to_string(), "call 0x1014(args) -> rax");
        let branch = Stmt::Branch { target: 0x1004 };
        assert_eq!(branch.to_string(), "goto 0x1004");
        let cbranch = Stmt::CBranch {
            cond: Expr::Cmp {
                cc: Cond::Slt,
                a: Box::new(Expr::reg("a", 64)),
                b: Box::new(Expr::reg("b", 64)),
            },
            taken: 0x1004,
            fallthrough: 0x1002,
        };
        assert_eq!(cbranch.to_string(), "if slt(a, b) goto 0x1004 else 0x1002");
        let indirect = Stmt::IndirectJump {
            addr: Expr::reg("e", 64),
        };
        assert_eq!(indirect.to_string(), "jmp *(e)");
        assert_eq!(Stmt::Return { value: None }.to_string(), "return");
        assert_eq!(
            Stmt::Return {
                value: Some(Expr::reg("e", 64)),
            }
            .to_string(),
            "return e"
        );
        let phi = Stmt::Phi {
            dst: Var::Ssa {
                base: Box::new(Var::reg("rax", 64)),
                version: 3,
            },
            args: vec![
                (
                    0x1000,
                    Var::Ssa {
                        base: Box::new(Var::reg("rax", 64)),
                        version: 1,
                    },
                ),
                (
                    0x1008,
                    Var::Ssa {
                        base: Box::new(Var::reg("rax", 64)),
                        version: 2,
                    },
                ),
            ],
        };
        assert_eq!(phi.to_string(), "rax_3 = phi(0x1000: rax_1, 0x1008: rax_2)");
        assert_eq!(
            Stmt::Unlifted {
                mnem: "cpuid".to_owned(),
            }
            .to_string(),
            "unlifted cpuid"
        );
    }

    #[test]
    fn lifted_is_unlifted() {
        let unlifted = LiftedInsn {
            addr: 0x1000,
            size: 2,
            stmts: vec![Stmt::Unlifted {
                mnem: "cpuid".to_owned(),
            }],
        };
        assert!(unlifted.is_unlifted());
        let returned = LiftedInsn {
            addr: 0x1000,
            size: 1,
            stmts: vec![Stmt::Return { value: None }],
        };
        assert!(!returned.is_unlifted());
    }
}
