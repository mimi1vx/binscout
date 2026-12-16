//! SSA simplification: constant folding, flag fusion, propagation,
//! single-use inlining, dead-code elimination, call trimming, and
//! parameter / void-return discovery.

use std::collections::{BTreeMap, BTreeSet};

use crate::engine::decompile::ir::{BinOp, CallTarget, Cond, Expr, FlagKind, Stmt, UnOp, Var};
use crate::engine::decompile::protos::Proto;
use crate::engine::decompile::ssa::SsaFunc;
use crate::engine::decompile::types::CType;
use crate::engine::decompile::{Budget, BudgetExceeded, Resource, Stage};

fn is_ssa(var: &Var) -> bool {
    matches!(var, Var::Ssa { .. })
}

fn is_version0_ssa(var: &Var) -> bool {
    matches!(var, Var::Ssa { version: 0, .. })
}

/// Base variable of an SSA version, or the variable itself.
fn base_var(var: &Var) -> Var {
    match var {
        Var::Ssa { base, .. } => (**base).clone(),
        other => other.clone(),
    }
}

fn ssa_var(base: Var, version: u32) -> Var {
    Var::Ssa {
        base: Box::new(base),
        version,
    }
}

fn reg_version0(name: &str, bits: u16) -> Var {
    ssa_var(Var::reg(name, bits), 0)
}

fn const_of(expr: &Expr) -> Option<(u64, u16)> {
    match expr {
        Expr::Const { value, bits } => Some((*value, *bits)),
        _ => None,
    }
}

/// Value sign-extended from `bits` (at most 64) into an `i128`.
fn sign_extended(value: u64, bits: u16) -> i128 {
    let bits = bits.min(64);
    if bits == 0 {
        0
    } else if bits >= 64 {
        i128::from(value as i64)
    } else {
        let shift = 64 - bits;
        i128::from(((value << shift) as i64) >> shift)
    }
}

fn all_ones(bits: u16) -> u64 {
    match Expr::c(u64::MAX, bits) {
        Expr::Const { value, .. } => value,
        _ => 0,
    }
}

fn stmt_count(f: &SsaFunc) -> usize {
    f.blocks
        .values()
        .map(|block| {
            block.phis.len()
                + block
                    .insns
                    .iter()
                    .map(|insn| insn.stmts.len())
                    .sum::<usize>()
        })
        .sum()
}

fn take_expr(expr: &mut Expr) -> Expr {
    std::mem::replace(expr, Expr::c(0, 0))
}

/// Apply `f` to every expression field of `stmt` (phi args are vars, not exprs).
fn map_stmt_exprs<F: FnMut(Expr) -> Expr>(stmt: &mut Stmt, f: &mut F) {
    match stmt {
        Stmt::Assign { src, .. } => *src = f(take_expr(src)),
        Stmt::Store { addr, value, .. } => {
            *addr = f(take_expr(addr));
            *value = f(take_expr(value));
        }
        Stmt::Call { target, args, .. } => {
            if let CallTarget::Indirect(expr) = target {
                *expr = f(take_expr(expr));
            }
            for arg in args {
                *arg = f(take_expr(arg));
            }
        }
        Stmt::CBranch { cond, .. } => *cond = f(take_expr(cond)),
        Stmt::IndirectJump { addr } => *addr = f(take_expr(addr)),
        Stmt::Return { value: Some(expr) } => *expr = f(take_expr(expr)),
        _ => {}
    }
}

fn expr_any(expr: &Expr, pred: &dyn Fn(&Expr) -> bool) -> bool {
    if pred(expr) {
        return true;
    }
    match expr {
        Expr::Var(_) | Expr::Const { .. } => false,
        Expr::Load { addr, .. } => expr_any(addr, pred),
        Expr::Un { a, .. } | Expr::Ext { a, .. } | Expr::Trunc { a, .. } => expr_any(a, pred),
        Expr::Bin { a, b, .. } | Expr::Cmp { a, b, .. } | Expr::FlagsOf { a, b, .. } => {
            expr_any(a, pred) || expr_any(b, pred)
        }
        Expr::CondOf { flags, .. } => expr_any(flags, pred),
        Expr::Select { cond, t, f, .. } => {
            expr_any(cond, pred) || expr_any(t, pred) || expr_any(f, pred)
        }
        Expr::Intrinsic { args, .. } => args.iter().any(|arg| expr_any(arg, pred)),
    }
}

fn count_expr_uses(expr: &Expr, counts: &mut BTreeMap<Var, usize>) {
    match expr {
        Expr::Var(var) => *counts.entry(var.clone()).or_insert(0) += 1,
        Expr::Const { .. } => {}
        Expr::Load { addr, .. } => count_expr_uses(addr, counts),
        Expr::Un { a, .. } | Expr::Ext { a, .. } | Expr::Trunc { a, .. } => {
            count_expr_uses(a, counts)
        }
        Expr::Bin { a, b, .. } | Expr::Cmp { a, b, .. } | Expr::FlagsOf { a, b, .. } => {
            count_expr_uses(a, counts);
            count_expr_uses(b, counts);
        }
        Expr::CondOf { flags, .. } => count_expr_uses(flags, counts),
        Expr::Select { cond, t, f, .. } => {
            count_expr_uses(cond, counts);
            count_expr_uses(t, counts);
            count_expr_uses(f, counts);
        }
        Expr::Intrinsic { args, .. } => {
            for arg in args {
                count_expr_uses(arg, counts);
            }
        }
    }
}

fn count_stmt_uses(stmt: &Stmt, counts: &mut BTreeMap<Var, usize>) {
    match stmt {
        Stmt::Assign { src, .. } => count_expr_uses(src, counts),
        Stmt::Store { addr, value, .. } => {
            count_expr_uses(addr, counts);
            count_expr_uses(value, counts);
        }
        Stmt::Call { target, args, .. } => {
            if let CallTarget::Indirect(expr) = target {
                count_expr_uses(expr, counts);
            }
            for arg in args {
                count_expr_uses(arg, counts);
            }
        }
        Stmt::CBranch { cond, .. } => count_expr_uses(cond, counts),
        Stmt::IndirectJump { addr } => count_expr_uses(addr, counts),
        Stmt::Return { value: Some(value) } => count_expr_uses(value, counts),
        Stmt::Phi { args, .. } => {
            for (_, var) in args {
                *counts.entry(var.clone()).or_insert(0) += 1;
            }
        }
        _ => {}
    }
}

fn use_counts(f: &SsaFunc) -> BTreeMap<Var, usize> {
    let mut counts = BTreeMap::new();
    for block in f.blocks.values() {
        for stmt in &block.phis {
            count_stmt_uses(stmt, &mut counts);
        }
        for insn in &block.insns {
            for stmt in &insn.stmts {
                count_stmt_uses(stmt, &mut counts);
            }
        }
    }
    counts
}

// ---- Pass 1: constant folding ----

fn eval_bin(op: BinOp, av: u64, abits: u16, bv: u64, bbits: u16, bits: u16) -> Option<u64> {
    match op {
        BinOp::Add => Some(av.wrapping_add(bv)),
        BinOp::Sub => Some(av.wrapping_sub(bv)),
        BinOp::Mul => Some(av.wrapping_mul(bv)),
        BinOp::UDiv => av.checked_div(bv),
        BinOp::URem => av.checked_rem(bv),
        BinOp::SDiv => {
            let divisor = sign_extended(bv, bbits);
            if divisor == 0 {
                None
            } else {
                Some((sign_extended(av, abits) / divisor) as u64)
            }
        }
        BinOp::SRem => {
            let divisor = sign_extended(bv, bbits);
            if divisor == 0 {
                None
            } else {
                Some((sign_extended(av, abits) % divisor) as u64)
            }
        }
        BinOp::And => Some(av & bv),
        BinOp::Or => Some(av | bv),
        BinOp::Xor => Some(av ^ bv),
        BinOp::Shl => {
            if bv >= u64::from(bits) || bv >= 64 {
                None
            } else {
                Some(av << bv)
            }
        }
        BinOp::LShr => {
            if bv >= u64::from(bits) || bv >= 64 {
                None
            } else {
                Some(av >> bv)
            }
        }
        BinOp::AShr => {
            if bv >= u64::from(bits) || bv >= 64 {
                None
            } else {
                Some((sign_extended(av, abits) >> (bv as u32)) as u64)
            }
        }
        BinOp::LAnd => Some(u64::from(av != 0 && bv != 0)),
        BinOp::LOr => Some(u64::from(av != 0 || bv != 0)),
    }
}

fn const_identity(op: BinOp, a: &Expr, b: &Expr, bits: u16) -> Option<Expr> {
    let av = const_of(a).map(|(value, _)| value);
    let bv = const_of(b).map(|(value, _)| value);
    match op {
        BinOp::Add | BinOp::Or | BinOp::Xor => {
            if av == Some(0) {
                Some(b.clone())
            } else if bv == Some(0) {
                Some(a.clone())
            } else {
                None
            }
        }
        BinOp::Mul => {
            if av == Some(0) || bv == Some(0) {
                Some(Expr::c(0, bits))
            } else if av == Some(1) {
                Some(b.clone())
            } else if bv == Some(1) {
                Some(a.clone())
            } else {
                None
            }
        }
        BinOp::And => {
            if av == Some(0) || bv == Some(0) {
                Some(Expr::c(0, bits))
            } else if av == Some(all_ones(bits)) {
                Some(b.clone())
            } else if bv == Some(all_ones(bits)) {
                Some(a.clone())
            } else {
                None
            }
        }
        BinOp::Sub | BinOp::Shl | BinOp::LShr | BinOp::AShr => {
            if bv == Some(0) {
                Some(a.clone())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn fold_bin(op: BinOp, a: Expr, b: Expr, bits: u16) -> Expr {
    if let (Some((av, abits)), Some((bv, bbits))) = (const_of(&a), const_of(&b))
        && let Some(value) = eval_bin(op, av, abits, bv, bbits, bits)
    {
        return Expr::c(value, bits);
    }
    if matches!(op, BinOp::Xor | BinOp::Sub)
        && a == b
        && matches!(&a, Expr::Var(var) if is_ssa(var))
    {
        return Expr::c(0, bits);
    }
    if let Some(expr) = const_identity(op, &a, &b, bits) {
        return expr;
    }
    Expr::Bin {
        op,
        a: Box::new(a),
        b: Box::new(b),
        bits,
    }
}

fn eval_cmp(cc: Cond, a: (u64, u16), b: (u64, u16)) -> Option<bool> {
    let (av, abits) = a;
    let (bv, bbits) = b;
    Some(match cc {
        Cond::Eq => av == bv,
        Cond::Ne => av != bv,
        Cond::Ult => av < bv,
        Cond::Ule => av <= bv,
        Cond::Ugt => av > bv,
        Cond::Uge => av >= bv,
        Cond::Slt => sign_extended(av, abits) < sign_extended(bv, bbits),
        Cond::Sle => sign_extended(av, abits) <= sign_extended(bv, bbits),
        Cond::Sgt => sign_extended(av, abits) > sign_extended(bv, bbits),
        Cond::Sge => sign_extended(av, abits) >= sign_extended(bv, bbits),
        Cond::Neg => sign_extended(av, abits) < 0,
        Cond::Pos => sign_extended(av, abits) >= 0,
        Cond::Ovf | Cond::NoOvf | Cond::Parity | Cond::NoParity => return None,
    })
}

fn fold_expr(expr: Expr) -> Expr {
    match expr {
        Expr::Var(var) => Expr::Var(var),
        Expr::Const { value, bits } => Expr::Const { value, bits },
        Expr::Load { addr, bits } => Expr::Load {
            addr: Box::new(fold_expr(*addr)),
            bits,
        },
        Expr::Un { op, a, bits } => {
            let a = fold_expr(*a);
            if let Some((value, _)) = const_of(&a) {
                return Expr::c(
                    match op {
                        UnOp::Neg => value.wrapping_neg(),
                        UnOp::Not => !value,
                        UnOp::LNot => u64::from(value == 0),
                    },
                    bits,
                );
            }
            Expr::Un {
                op,
                a: Box::new(a),
                bits,
            }
        }
        Expr::Bin { op, a, b, bits } => fold_bin(op, fold_expr(*a), fold_expr(*b), bits),
        Expr::Cmp { cc, a, b } => {
            let a = fold_expr(*a);
            let b = fold_expr(*b);
            if let (Some(av), Some(bv)) = (const_of(&a), const_of(&b))
                && let Some(result) = eval_cmp(cc, av, bv)
            {
                return Expr::c(u64::from(result), 1);
            }
            Expr::Cmp {
                cc,
                a: Box::new(a),
                b: Box::new(b),
            }
        }
        Expr::FlagsOf { kind, a, b, bits } => Expr::FlagsOf {
            kind,
            a: Box::new(fold_expr(*a)),
            b: Box::new(fold_expr(*b)),
            bits,
        },
        Expr::CondOf { cc, flags } => Expr::CondOf {
            cc,
            flags: Box::new(fold_expr(*flags)),
        },
        Expr::Ext { signed, bits, a } => {
            let a = fold_expr(*a);
            if let Some((value, abits)) = const_of(&a) {
                let value = if signed {
                    sign_extended(value, abits) as u64
                } else {
                    value
                };
                return Expr::c(value, bits);
            }
            if a.bits() == bits {
                return a;
            }
            Expr::Ext {
                signed,
                bits,
                a: Box::new(a),
            }
        }
        Expr::Trunc { bits, a } => {
            let a = fold_expr(*a);
            if let Some((value, _)) = const_of(&a) {
                return Expr::c(value, bits);
            }
            if let Expr::Ext { a: inner, .. } = &a
                && inner.bits() == bits
            {
                return (**inner).clone();
            }
            if let Expr::Trunc {
                bits: inner_bits,
                a: inner,
            } = &a
            {
                return Expr::Trunc {
                    bits: bits.min(*inner_bits),
                    a: inner.clone(),
                };
            }
            Expr::Trunc {
                bits,
                a: Box::new(a),
            }
        }
        Expr::Select { cond, t, f, bits } => {
            let cond = fold_expr(*cond);
            let t = fold_expr(*t);
            let f = fold_expr(*f);
            if let Some((value, _)) = const_of(&cond) {
                let chosen = if value != 0 { t } else { f };
                return match chosen {
                    Expr::Const {
                        value: chosen_value,
                        ..
                    } => Expr::c(chosen_value, bits),
                    other => other,
                };
            }
            Expr::Select {
                cond: Box::new(cond),
                t: Box::new(t),
                f: Box::new(f),
                bits,
            }
        }
        Expr::Intrinsic { name, args, bits } => Expr::Intrinsic {
            name,
            args: args.into_iter().map(fold_expr).collect(),
            bits,
        },
    }
}

fn fold_pass(f: &mut SsaFunc) {
    for block in f.blocks.values_mut() {
        for insn in &mut block.insns {
            for stmt in &mut insn.stmts {
                map_stmt_exprs(stmt, &mut fold_expr);
            }
        }
    }
}

// ---- Pass 2: flag fusion ----

fn logic_fuse(result: Expr, cc: Cond, bits: u16) -> Option<Expr> {
    let zero = || Expr::c(0, bits);
    Some(match cc {
        Cond::Eq | Cond::Ne | Cond::Slt | Cond::Sle | Cond::Sgt | Cond::Sge => Expr::Cmp {
            cc,
            a: Box::new(result),
            b: Box::new(zero()),
        },
        Cond::Neg => Expr::Cmp {
            cc: Cond::Slt,
            a: Box::new(result),
            b: Box::new(zero()),
        },
        Cond::Pos => Expr::Cmp {
            cc: Cond::Sge,
            a: Box::new(result),
            b: Box::new(zero()),
        },
        Cond::Ult => Expr::c(0, 1),
        Cond::Uge => Expr::c(1, 1),
        Cond::Ule => Expr::Cmp {
            cc: Cond::Eq,
            a: Box::new(result),
            b: Box::new(zero()),
        },
        Cond::Ugt => Expr::Cmp {
            cc: Cond::Ne,
            a: Box::new(result),
            b: Box::new(zero()),
        },
        Cond::Ovf | Cond::NoOvf | Cond::Parity | Cond::NoParity => return None,
    })
}

fn try_fuse(kind: FlagKind, cc: Cond, a: Expr, b: Expr, bits: u16) -> Option<Expr> {
    match kind {
        FlagKind::Sub => match cc {
            Cond::Eq
            | Cond::Ne
            | Cond::Slt
            | Cond::Sle
            | Cond::Sgt
            | Cond::Sge
            | Cond::Ult
            | Cond::Ule
            | Cond::Ugt
            | Cond::Uge => Some(Expr::Cmp {
                cc,
                a: Box::new(a),
                b: Box::new(b),
            }),
            Cond::Neg => Some(Expr::Cmp {
                cc: Cond::Slt,
                a: Box::new(Expr::Bin {
                    op: BinOp::Sub,
                    a: Box::new(a),
                    b: Box::new(b),
                    bits,
                }),
                b: Box::new(Expr::c(0, bits)),
            }),
            Cond::Pos => Some(Expr::Cmp {
                cc: Cond::Sge,
                a: Box::new(Expr::Bin {
                    op: BinOp::Sub,
                    a: Box::new(a),
                    b: Box::new(b),
                    bits,
                }),
                b: Box::new(Expr::c(0, bits)),
            }),
            _ => None,
        },
        FlagKind::Logic => logic_fuse(a, cc, bits),
        FlagKind::And => {
            let result = if a == b {
                a
            } else {
                Expr::Bin {
                    op: BinOp::And,
                    a: Box::new(a),
                    b: Box::new(b),
                    bits,
                }
            };
            logic_fuse(result, cc, bits)
        }
        FlagKind::Add => match cc {
            Cond::Eq | Cond::Ne => Some(Expr::Cmp {
                cc,
                a: Box::new(Expr::Bin {
                    op: BinOp::Add,
                    a: Box::new(a),
                    b: Box::new(b),
                    bits,
                }),
                b: Box::new(Expr::c(0, bits)),
            }),
            Cond::Neg => Some(Expr::Cmp {
                cc: Cond::Slt,
                a: Box::new(Expr::Bin {
                    op: BinOp::Add,
                    a: Box::new(a),
                    b: Box::new(b),
                    bits,
                }),
                b: Box::new(Expr::c(0, bits)),
            }),
            Cond::Pos => Some(Expr::Cmp {
                cc: Cond::Sge,
                a: Box::new(Expr::Bin {
                    op: BinOp::Add,
                    a: Box::new(a),
                    b: Box::new(b),
                    bits,
                }),
                b: Box::new(Expr::c(0, bits)),
            }),
            _ => None,
        },
    }
}

fn fuse_expr(expr: Expr, defs: &BTreeMap<Var, Expr>) -> Expr {
    match expr {
        Expr::CondOf { cc, flags } => {
            let resolved = match &*flags {
                Expr::Var(var) => defs.get(var).cloned(),
                Expr::FlagsOf { .. } => Some((*flags).clone()),
                _ => None,
            };
            if let Some(Expr::FlagsOf { kind, a, b, bits }) = resolved {
                let a = fuse_expr(*a, defs);
                let b = fuse_expr(*b, defs);
                if let Some(fused) = try_fuse(kind, cc, a.clone(), b.clone(), bits) {
                    return fused;
                }
                return Expr::CondOf {
                    cc,
                    flags: Box::new(Expr::FlagsOf {
                        kind,
                        a: Box::new(a),
                        b: Box::new(b),
                        bits,
                    }),
                };
            }
            Expr::CondOf {
                cc,
                flags: Box::new(fuse_expr(*flags, defs)),
            }
        }
        Expr::Var(var) => Expr::Var(var),
        Expr::Const { value, bits } => Expr::Const { value, bits },
        Expr::Load { addr, bits } => Expr::Load {
            addr: Box::new(fuse_expr(*addr, defs)),
            bits,
        },
        Expr::Un { op, a, bits } => Expr::Un {
            op,
            a: Box::new(fuse_expr(*a, defs)),
            bits,
        },
        Expr::Bin { op, a, b, bits } => Expr::Bin {
            op,
            a: Box::new(fuse_expr(*a, defs)),
            b: Box::new(fuse_expr(*b, defs)),
            bits,
        },
        Expr::Cmp { cc, a, b } => Expr::Cmp {
            cc,
            a: Box::new(fuse_expr(*a, defs)),
            b: Box::new(fuse_expr(*b, defs)),
        },
        Expr::FlagsOf { kind, a, b, bits } => Expr::FlagsOf {
            kind,
            a: Box::new(fuse_expr(*a, defs)),
            b: Box::new(fuse_expr(*b, defs)),
            bits,
        },
        Expr::Ext { signed, bits, a } => Expr::Ext {
            signed,
            bits,
            a: Box::new(fuse_expr(*a, defs)),
        },
        Expr::Trunc { bits, a } => Expr::Trunc {
            bits,
            a: Box::new(fuse_expr(*a, defs)),
        },
        Expr::Select { cond, t, f, bits } => Expr::Select {
            cond: Box::new(fuse_expr(*cond, defs)),
            t: Box::new(fuse_expr(*t, defs)),
            f: Box::new(fuse_expr(*f, defs)),
            bits,
        },
        Expr::Intrinsic { name, args, bits } => Expr::Intrinsic {
            name,
            args: args.into_iter().map(|arg| fuse_expr(arg, defs)).collect(),
            bits,
        },
    }
}

fn fuse_pass(f: &mut SsaFunc) {
    // Flags versions are single-def in SSA, so one map lookup inlines each test.
    let mut defs: BTreeMap<Var, Expr> = BTreeMap::new();
    for block in f.blocks.values() {
        for insn in &block.insns {
            for stmt in &insn.stmts {
                if let Stmt::Assign { dst, src } = stmt
                    && matches!(src, Expr::FlagsOf { .. })
                    // Leave memory-dependent flags to the barrier-aware inline pass.
                    && !expr_any(src, &|e| matches!(e, Expr::Load { .. } | Expr::Intrinsic { .. }))
                {
                    defs.insert(dst.clone(), src.clone());
                }
            }
        }
    }
    for block in f.blocks.values_mut() {
        for insn in &mut block.insns {
            for stmt in &mut insn.stmts {
                map_stmt_exprs(stmt, &mut |expr| fuse_expr(expr, &defs));
            }
        }
    }
}

// ---- Pass 3: copy / constant propagation ----

fn resolve_replacement(
    expr: &Expr,
    replacements: &BTreeMap<Var, Expr>,
    visited: &mut BTreeSet<Var>,
) -> Expr {
    match expr {
        Expr::Var(var) if !visited.contains(var) => match replacements.get(var) {
            Some(replacement) => {
                visited.insert(var.clone());
                resolve_replacement(replacement, replacements, visited)
            }
            None => expr.clone(),
        },
        _ => expr.clone(),
    }
}

fn replace_map_vars(expr: Expr, replacements: &BTreeMap<Var, Expr>) -> Expr {
    match expr {
        Expr::Var(var) => replacements.get(&var).cloned().unwrap_or(Expr::Var(var)),
        Expr::Const { value, bits } => Expr::Const { value, bits },
        Expr::Load { addr, bits } => Expr::Load {
            addr: Box::new(replace_map_vars(*addr, replacements)),
            bits,
        },
        Expr::Un { op, a, bits } => Expr::Un {
            op,
            a: Box::new(replace_map_vars(*a, replacements)),
            bits,
        },
        Expr::Bin { op, a, b, bits } => Expr::Bin {
            op,
            a: Box::new(replace_map_vars(*a, replacements)),
            b: Box::new(replace_map_vars(*b, replacements)),
            bits,
        },
        Expr::Cmp { cc, a, b } => Expr::Cmp {
            cc,
            a: Box::new(replace_map_vars(*a, replacements)),
            b: Box::new(replace_map_vars(*b, replacements)),
        },
        Expr::FlagsOf { kind, a, b, bits } => Expr::FlagsOf {
            kind,
            a: Box::new(replace_map_vars(*a, replacements)),
            b: Box::new(replace_map_vars(*b, replacements)),
            bits,
        },
        Expr::CondOf { cc, flags } => Expr::CondOf {
            cc,
            flags: Box::new(replace_map_vars(*flags, replacements)),
        },
        Expr::Ext { signed, bits, a } => Expr::Ext {
            signed,
            bits,
            a: Box::new(replace_map_vars(*a, replacements)),
        },
        Expr::Trunc { bits, a } => Expr::Trunc {
            bits,
            a: Box::new(replace_map_vars(*a, replacements)),
        },
        Expr::Select { cond, t, f, bits } => Expr::Select {
            cond: Box::new(replace_map_vars(*cond, replacements)),
            t: Box::new(replace_map_vars(*t, replacements)),
            f: Box::new(replace_map_vars(*f, replacements)),
            bits,
        },
        Expr::Intrinsic { name, args, bits } => Expr::Intrinsic {
            name,
            args: args
                .into_iter()
                .map(|arg| replace_map_vars(arg, replacements))
                .collect(),
            bits,
        },
    }
}

fn copy_pass(f: &mut SsaFunc) {
    let mut replacements: BTreeMap<Var, Expr> = BTreeMap::new();
    for block in f.blocks.values() {
        for stmt in &block.phis {
            if let Stmt::Phi { dst, args } = stmt
                && is_ssa(dst)
            {
                // A self-referencing arg is the loop-carried unchanged case.
                let mut values = BTreeSet::new();
                for (_, var) in args {
                    if var != dst {
                        values.insert(var.clone());
                    }
                }
                if values.len() == 1 {
                    let value = values.iter().next().expect("one phi value").clone();
                    replacements.insert(dst.clone(), Expr::Var(value));
                }
            }
        }
        for insn in &block.insns {
            for stmt in &insn.stmts {
                if let Stmt::Assign { dst, src } = stmt
                    && is_ssa(dst)
                    && (matches!(src, Expr::Const { .. })
                        || matches!(src, Expr::Var(var) if is_ssa(var)))
                {
                    replacements.insert(dst.clone(), src.clone());
                }
            }
        }
    }
    let mut resolved: BTreeMap<Var, Expr> = BTreeMap::new();
    for (dst, src) in &replacements {
        resolved.insert(
            dst.clone(),
            resolve_replacement(src, &replacements, &mut BTreeSet::new()),
        );
    }
    for block in f.blocks.values_mut() {
        for stmt in &mut block.phis {
            if let Stmt::Phi { args, .. } = stmt {
                for (_, var) in args {
                    // Phi args hold vars, so a constant replacement stays a var use.
                    if let Some(Expr::Var(replacement)) = resolved.get(var) {
                        *var = replacement.clone();
                    }
                }
            }
        }
        for insn in &mut block.insns {
            for stmt in &mut insn.stmts {
                map_stmt_exprs(stmt, &mut |expr| replace_map_vars(expr, &resolved));
            }
        }
    }
}

// ---- Pass 4: single-use inlining ----

#[derive(Debug, Clone, Copy)]
struct UseLoc {
    block: u64,
    pos: usize,
    phi: bool,
}

#[derive(Debug, Clone, Copy)]
struct DefLoc {
    block: u64,
    pos: usize,
}

fn collect_expr_vars(expr: &Expr, vars: &mut Vec<Var>) {
    match expr {
        Expr::Var(var) => vars.push(var.clone()),
        Expr::Const { .. } => {}
        Expr::Load { addr, .. } => collect_expr_vars(addr, vars),
        Expr::Un { a, .. } | Expr::Ext { a, .. } | Expr::Trunc { a, .. } => {
            collect_expr_vars(a, vars)
        }
        Expr::Bin { a, b, .. } | Expr::Cmp { a, b, .. } | Expr::FlagsOf { a, b, .. } => {
            collect_expr_vars(a, vars);
            collect_expr_vars(b, vars);
        }
        Expr::CondOf { flags, .. } => collect_expr_vars(flags, vars),
        Expr::Select { cond, t, f, .. } => {
            collect_expr_vars(cond, vars);
            collect_expr_vars(t, vars);
            collect_expr_vars(f, vars);
        }
        Expr::Intrinsic { args, .. } => {
            for arg in args {
                collect_expr_vars(arg, vars);
            }
        }
    }
}

fn collect_stmt_vars(stmt: &Stmt, vars: &mut Vec<Var>) {
    match stmt {
        Stmt::Assign { src, .. } => collect_expr_vars(src, vars),
        Stmt::Store { addr, value, .. } => {
            collect_expr_vars(addr, vars);
            collect_expr_vars(value, vars);
        }
        Stmt::Call { target, args, .. } => {
            if let CallTarget::Indirect(expr) = target {
                collect_expr_vars(expr, vars);
            }
            for arg in args {
                collect_expr_vars(arg, vars);
            }
        }
        Stmt::CBranch { cond, .. } => collect_expr_vars(cond, vars),
        Stmt::IndirectJump { addr } => collect_expr_vars(addr, vars),
        Stmt::Return { value: Some(value) } => collect_expr_vars(value, vars),
        Stmt::Phi { args, .. } => {
            for (_, var) in args {
                vars.push(var.clone());
            }
        }
        _ => {}
    }
}

fn intervening_barrier(f: &SsaFunc, loc: DefLoc, use_loc: UseLoc) -> bool {
    let Some(block) = f.blocks.get(&loc.block) else {
        return true;
    };
    let mut pos = 0usize;
    for insn in &block.insns {
        for stmt in &insn.stmts {
            if pos > loc.pos && pos < use_loc.pos {
                match stmt {
                    Stmt::Store { .. } | Stmt::Call { .. } => return true,
                    Stmt::Assign { dst, .. } if matches!(base_var(dst), Var::Stack { .. }) => {
                        return true;
                    }
                    _ => {}
                }
            }
            pos += 1;
        }
    }
    false
}

fn find_assign_src(f: &SsaFunc, dst: &Var) -> Option<Expr> {
    for block in f.blocks.values() {
        for insn in &block.insns {
            for stmt in &insn.stmts {
                if let Stmt::Assign { dst: found, src } = stmt
                    && found == dst
                {
                    return Some(src.clone());
                }
            }
        }
    }
    None
}

fn replace_first_in_expr(expr: Expr, target: &Var, replacement: &Expr, found: &mut bool) -> Expr {
    if *found {
        return expr;
    }
    match expr {
        Expr::Var(var) => {
            if &var == target {
                *found = true;
                replacement.clone()
            } else {
                Expr::Var(var)
            }
        }
        Expr::Const { value, bits } => Expr::Const { value, bits },
        Expr::Load { addr, bits } => Expr::Load {
            addr: Box::new(replace_first_in_expr(*addr, target, replacement, found)),
            bits,
        },
        Expr::Un { op, a, bits } => Expr::Un {
            op,
            a: Box::new(replace_first_in_expr(*a, target, replacement, found)),
            bits,
        },
        Expr::Bin { op, a, b, bits } => {
            let a = replace_first_in_expr(*a, target, replacement, found);
            let b = replace_first_in_expr(*b, target, replacement, found);
            Expr::Bin {
                op,
                a: Box::new(a),
                b: Box::new(b),
                bits,
            }
        }
        Expr::Cmp { cc, a, b } => {
            let a = replace_first_in_expr(*a, target, replacement, found);
            let b = replace_first_in_expr(*b, target, replacement, found);
            Expr::Cmp {
                cc,
                a: Box::new(a),
                b: Box::new(b),
            }
        }
        Expr::FlagsOf { kind, a, b, bits } => {
            let a = replace_first_in_expr(*a, target, replacement, found);
            let b = replace_first_in_expr(*b, target, replacement, found);
            Expr::FlagsOf {
                kind,
                a: Box::new(a),
                b: Box::new(b),
                bits,
            }
        }
        Expr::CondOf { cc, flags } => Expr::CondOf {
            cc,
            flags: Box::new(replace_first_in_expr(*flags, target, replacement, found)),
        },
        Expr::Ext { signed, bits, a } => Expr::Ext {
            signed,
            bits,
            a: Box::new(replace_first_in_expr(*a, target, replacement, found)),
        },
        Expr::Trunc { bits, a } => Expr::Trunc {
            bits,
            a: Box::new(replace_first_in_expr(*a, target, replacement, found)),
        },
        Expr::Select { cond, t, f, bits } => {
            let cond = replace_first_in_expr(*cond, target, replacement, found);
            let t = replace_first_in_expr(*t, target, replacement, found);
            let f = replace_first_in_expr(*f, target, replacement, found);
            Expr::Select {
                cond: Box::new(cond),
                t: Box::new(t),
                f: Box::new(f),
                bits,
            }
        }
        Expr::Intrinsic { name, args, bits } => Expr::Intrinsic {
            name,
            args: args
                .into_iter()
                .map(|arg| replace_first_in_expr(arg, target, replacement, found))
                .collect(),
            bits,
        },
    }
}

fn inline_pass(f: &mut SsaFunc) {
    let mut uses: BTreeMap<Var, (usize, UseLoc)> = BTreeMap::new();
    let mut defs: Vec<(Var, DefLoc)> = Vec::new();
    for block in f.blocks.values() {
        for stmt in &block.phis {
            let mut vars = Vec::new();
            collect_stmt_vars(stmt, &mut vars);
            for var in vars {
                let entry = uses.entry(var).or_insert((
                    0,
                    UseLoc {
                        block: block.start,
                        pos: usize::MAX,
                        phi: true,
                    },
                ));
                entry.0 += 1;
            }
        }
        let mut pos = 0usize;
        for insn in &block.insns {
            for stmt in &insn.stmts {
                if let Stmt::Assign { dst, .. } = stmt
                    && is_ssa(dst)
                {
                    defs.push((
                        dst.clone(),
                        DefLoc {
                            block: block.start,
                            pos,
                        },
                    ));
                }
                let mut vars = Vec::new();
                collect_stmt_vars(stmt, &mut vars);
                for var in vars {
                    let entry = uses.entry(var).or_insert((
                        0,
                        UseLoc {
                            block: block.start,
                            pos,
                            phi: false,
                        },
                    ));
                    entry.0 += 1;
                }
                pos += 1;
            }
        }
    }

    // Forward order: inlining an earlier def updates a later def's src in
    // place, so the later def is inlined with its fresh src.
    for (dst, def_loc) in defs {
        let Some(&(count, use_loc)) = uses.get(&dst) else {
            continue;
        };
        if count != 1 || use_loc.phi {
            continue;
        }
        let Some(src) = find_assign_src(f, &dst) else {
            continue;
        };
        let has_load_or_intrinsic = expr_any(&src, &|expr| {
            matches!(expr, Expr::Load { .. } | Expr::Intrinsic { .. })
        });
        if has_load_or_intrinsic
            && !(use_loc.block == def_loc.block
                && use_loc.pos > def_loc.pos
                && !intervening_barrier(f, def_loc, use_loc))
        {
            continue;
        }
        let mut found = false;
        for block in f.blocks.values_mut() {
            for insn in &mut block.insns {
                for stmt in &mut insn.stmts {
                    map_stmt_exprs(stmt, &mut |expr| {
                        if found {
                            expr
                        } else {
                            replace_first_in_expr(expr, &dst, &src, &mut found)
                        }
                    });
                }
            }
        }
    }
}

// ---- Pass 5: dead code elimination ----

fn dce_pass(f: &mut SsaFunc) {
    let counts = use_counts(f);
    for block in f.blocks.values_mut() {
        block.phis.retain(|stmt| match stmt {
            Stmt::Phi { dst, .. } => !(is_ssa(dst) && counts.get(dst).copied().unwrap_or(0) == 0),
            _ => true,
        });
        for insn in &mut block.insns {
            insn.stmts.retain(|stmt| match stmt {
                Stmt::Assign { dst, src } => {
                    // `stack_overlap` guards are pure markers and may die;
                    // any other intrinsic assign keeps its side effect.
                    !(is_ssa(dst)
                        && counts.get(dst).copied().unwrap_or(0) == 0
                        && !expr_any(src, &|expr| {
                            matches!(expr, Expr::Intrinsic { name, .. } if name != "stack_overlap")
                        }))
                }
                _ => true,
            });
        }
    }
}

// ---- Passes 6-8 ----

fn trim_calls(f: &mut SsaFunc, protos: &BTreeMap<u64, Proto>) {
    for block in f.blocks.values_mut() {
        for insn in &mut block.insns {
            for stmt in &mut insn.stmts {
                if let Stmt::Call {
                    target, args, ret, ..
                } = stmt
                {
                    let before = args.clone();
                    while matches!(args.last(), Some(Expr::Var(var)) if is_version0_ssa(var) || f.clobbered.contains(var))
                    {
                        args.pop();
                    }
                    if let CallTarget::Direct(target) = target
                        && let Some(proto) = protos.get(target)
                    {
                        // A known prototype fixes the argument count; a
                        // variadic one keeps at least that many.
                        let count = if proto.variadic {
                            proto.params.len().max(args.len())
                        } else {
                            proto.params.len()
                        };
                        let count = count.min(before.len());
                        *args = before[..count].to_vec();
                        if proto.ret == CType::Void {
                            *ret = None;
                        }
                    }
                }
            }
        }
    }
    let counts = use_counts(f);
    for block in f.blocks.values_mut() {
        for insn in &mut block.insns {
            for stmt in &mut insn.stmts {
                if let Stmt::Call { ret, .. } = stmt
                    && let Some(ret_var) = ret
                    && is_ssa(ret_var)
                    && counts.get(ret_var).copied().unwrap_or(0) == 0
                {
                    *ret = None;
                }
            }
        }
    }
}

fn compute_params(f: &mut SsaFunc) {
    let used: BTreeSet<Var> = use_counts(f).into_keys().collect();
    let conv = f.conv;
    let bits = conv.reg_bits();
    let mut last_used: Option<usize> = None;
    for (index, name) in conv.int_params().iter().enumerate() {
        if used.contains(&reg_version0(name, bits)) {
            last_used = Some(index);
        }
    }
    let count = last_used.map_or(0, |index| index + 1);
    let mut params: Vec<Var> = conv.int_params()[..count]
        .iter()
        .map(|name| reg_version0(name, bits))
        .collect();

    // One param per stack offset, at the widest width it was used with.
    let mut stack_params: BTreeMap<i64, u16> = BTreeMap::new();
    for var in &used {
        if let Var::Ssa { base, version: 0 } = var
            && let Var::Stack { off, bits } = &**base
            && *off >= conv.stack_param_base()
        {
            let entry = stack_params.entry(*off).or_insert(*bits);
            *entry = (*entry).max(*bits);
        }
    }
    for (off, bits) in stack_params {
        params.push(ssa_var(Var::Stack { off, bits }, 0));
    }
    f.params = params;
}

fn void_return(f: &mut SsaFunc, protos: &BTreeMap<u64, Proto>) {
    if matches!(
        protos.get(&f.entry).map(|proto| &proto.ret),
        Some(CType::Void)
    ) {
        for block in f.blocks.values_mut() {
            for insn in &mut block.insns {
                for stmt in &mut insn.stmts {
                    if let Stmt::Return { value } = stmt {
                        *value = None;
                    }
                }
            }
        }
        return;
    }
    let ret_var = reg_version0(f.conv.ret_reg(), f.conv.reg_bits());
    let expected = Expr::Var(ret_var);
    let mut saw_return = false;
    let mut all_unset = true;
    for block in f.blocks.values() {
        for insn in &block.insns {
            for stmt in &insn.stmts {
                if let Stmt::Return { value } = stmt {
                    saw_return = true;
                    if value.as_ref() != Some(&expected) {
                        all_unset = false;
                    }
                }
            }
        }
    }
    if saw_return && all_unset {
        for block in f.blocks.values_mut() {
            for insn in &mut block.insns {
                for stmt in &mut insn.stmts {
                    if let Stmt::Return { value } = stmt {
                        *value = None;
                    }
                }
            }
        }
    }
}

/// Simplify `f` in place: fold, fuse flags, propagate, inline, and eliminate
/// dead code until stable (at most 16 rounds), then trim call arguments,
/// discover parameters, and clear a void return value.
///
/// # Errors
/// [`BudgetExceeded`] when a round's statement count exceeds the value budget.
pub fn simplify(
    f: &mut SsaFunc,
    budget: &mut Budget,
    protos: &BTreeMap<u64, Proto>,
) -> Result<(), BudgetExceeded> {
    for _round in 0..16 {
        budget.spend(Stage::Simplify, Resource::Values, stmt_count(f))?;
        let before = f.clone();
        fold_pass(f);
        fuse_pass(f);
        copy_pass(f);
        inline_pass(f);
        dce_pass(f);
        if *f == before {
            break;
        }
    }
    trim_calls(f, protos);
    compute_params(f);
    void_return(f, protos);
    Ok(())
}
