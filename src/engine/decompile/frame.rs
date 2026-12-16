//! Stack-frame recovery: track the stack pointer as `entry sp + constant`
//! and rewrite sp/fp-relative accesses into [`Var::Stack`] slots.

use std::collections::{BTreeMap, VecDeque};

use crate::arch::Arch;
use crate::engine::decompile::func::LiftedFunc;
use crate::engine::decompile::ir::{BinOp, CallTarget, Expr, Stmt, Var};
use crate::engine::decompile::{Budget, BudgetExceeded, Resource, Stage};

/// The recovered stack frame of a function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Stack pointer register name: `"rsp"`, `"esp"`, or `"sp"`.
    pub sp_reg: &'static str,
    /// Frame pointer register name: `"rbp"`, `"ebp"`, or `"x29"`.
    pub fp_reg: &'static str,
    /// Every rewritten slot: offset -> widest access bits seen.
    pub slots: BTreeMap<i64, u16>,
    /// False if sp could not be tracked somewhere (unknown write or merge disagreement).
    pub consistent: bool,
}

/// `sp`/`fp` as `entry_sp + sp` / `entry_sp + fp`; `None` = unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct State {
    sp: Option<i64>,
    fp: Option<i64>,
}

const UNKNOWN: State = State { sp: None, fp: None };

fn is_reg(var: &Var, name: &str) -> bool {
    matches!(var, Var::Reg { name: n, .. } if n == name)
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

/// Current offset if `expr` is the sp or fp register, else `None`.
fn reg_state(expr: &Expr, state: &State, sp_reg: &str, fp_reg: &str) -> Option<Option<i64>> {
    match expr {
        Expr::Var(var) if is_reg(var, sp_reg) => Some(state.sp),
        Expr::Var(var) if is_reg(var, fp_reg) => Some(state.fp),
        _ => None,
    }
}

/// Slot offset for an address expression based on sp or fp, if known.
fn slot_off(expr: &Expr, state: &State, sp_reg: &str, fp_reg: &str) -> Option<i64> {
    match expr {
        Expr::Var(_) => reg_state(expr, state, sp_reg, fp_reg).flatten(),
        Expr::Bin { op, a, b, .. } => match op {
            BinOp::Add => {
                if let (Some(base), Some(d)) = (reg_state(a, state, sp_reg, fp_reg), const_delta(b))
                {
                    base.and_then(|v| v.checked_add(d))
                } else if let (Some(base), Some(d)) =
                    (reg_state(b, state, sp_reg, fp_reg), const_delta(a))
                {
                    base.and_then(|v| v.checked_add(d))
                } else {
                    None
                }
            }
            BinOp::Sub => {
                if let (Some(base), Some(d)) = (reg_state(a, state, sp_reg, fp_reg), const_delta(b))
                {
                    base.and_then(|v| v.checked_sub(d))
                } else {
                    None
                }
            }
            _ => None,
        },
        _ => None,
    }
}

/// New sp for an sp assignment, if the source is a recognized form.
fn sp_assign(src: &Expr, state: &State, sp_reg: &str, fp_reg: &str) -> Option<Option<i64>> {
    if let Expr::Var(var) = src
        && is_reg(var, fp_reg)
    {
        return Some(state.fp);
    }
    let Expr::Bin { op, a, b, .. } = src else {
        return None;
    };
    match op {
        BinOp::Add => {
            if let (Some(base), Some(d)) = (reg_state(a, state, sp_reg, fp_reg), const_delta(b))
                && matches!(a.as_ref(), Expr::Var(var) if is_reg(var, sp_reg))
            {
                Some(base.and_then(|v| v.checked_add(d)))
            } else if let (Some(base), Some(d)) =
                (reg_state(b, state, sp_reg, fp_reg), const_delta(a))
                && matches!(b.as_ref(), Expr::Var(var) if is_reg(var, sp_reg))
            {
                Some(base.and_then(|v| v.checked_add(d)))
            } else {
                None
            }
        }
        BinOp::Sub => {
            if let (Some(base), Some(d)) = (reg_state(a, state, sp_reg, fp_reg), const_delta(b))
                && matches!(a.as_ref(), Expr::Var(var) if is_reg(var, sp_reg))
            {
                Some(base.and_then(|v| v.checked_sub(d)))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// New fp for an fp assignment (`fp = sp` / `fp = sp + c`), if recognized.
fn fp_assign(src: &Expr, state: &State, sp_reg: &str, fp_reg: &str) -> Option<Option<i64>> {
    if let Expr::Var(var) = src
        && is_reg(var, sp_reg)
    {
        return Some(state.sp);
    }
    let Expr::Bin {
        op: BinOp::Add,
        a,
        b,
        ..
    } = src
    else {
        return None;
    };
    if let (Some(base), Some(d)) = (reg_state(a, state, sp_reg, fp_reg), const_delta(b))
        && matches!(a.as_ref(), Expr::Var(var) if is_reg(var, sp_reg))
    {
        Some(base.and_then(|v| v.checked_add(d)))
    } else if let (Some(base), Some(d)) = (reg_state(b, state, sp_reg, fp_reg), const_delta(a))
        && matches!(b.as_ref(), Expr::Var(var) if is_reg(var, sp_reg))
    {
        Some(base.and_then(|v| v.checked_add(d)))
    } else {
        None
    }
}

fn transfer(
    state: &mut State,
    stmt: &Stmt,
    sp_reg: &str,
    fp_reg: &str,
    consistent: &mut bool,
    callee_pop: &dyn Fn(u64) -> Option<u16>,
) {
    match stmt {
        Stmt::Assign { dst, src } => {
            if is_reg(dst, sp_reg) {
                match sp_assign(src, state, sp_reg, fp_reg) {
                    Some(sp) => state.sp = sp,
                    None => {
                        state.sp = None;
                        *consistent = false;
                    }
                }
            } else if is_reg(dst, fp_reg) {
                state.fp = fp_assign(src, state, sp_reg, fp_reg).unwrap_or(None);
            }
        }
        // A callee that cleans its stack arguments (stdcall `ret N`) has
        // already raised sp by N when control returns here; the lifter's
        // own return-address pop follows as a separate statement.
        Stmt::Call {
            target: CallTarget::Direct(target),
            ..
        } => {
            if let Some(n) = callee_pop(*target) {
                state.sp = state.sp.and_then(|v| v.checked_add(i64::from(n)));
            }
        }
        _ => {}
    }
}

fn record_slot(slots: &mut BTreeMap<i64, u16>, off: i64, bits: u16) {
    let entry = slots.entry(off).or_insert(bits);
    *entry = (*entry).max(bits);
}

/// Guards keeping an overlapping wider/narrower slot from going stale.
fn overlap_guards(off: i64, bits: u16, slots: &BTreeMap<i64, u16>) -> Vec<Stmt> {
    let end = off.saturating_add(i64::from(bits) / 8);
    let mut guards = Vec::new();
    for (&o2, &b2) in slots {
        if (o2, b2) == (off, bits) {
            continue;
        }
        let end2 = o2.saturating_add(i64::from(b2) / 8);
        if off < end2 && o2 < end {
            guards.push(Stmt::Assign {
                dst: Var::Stack { off: o2, bits: b2 },
                src: Expr::Intrinsic {
                    name: "stack_overlap".to_owned(),
                    args: vec![
                        Expr::Var(Var::Stack { off: o2, bits: b2 }),
                        Expr::Var(Var::Stack { off, bits }),
                    ],
                    bits: b2,
                },
            });
        }
    }
    guards
}

fn rewrite_expr(
    expr: Expr,
    state: &State,
    sp_reg: &str,
    fp_reg: &str,
    slots: &mut BTreeMap<i64, u16>,
) -> Expr {
    match expr {
        Expr::Var(_) | Expr::Const { .. } => expr,
        Expr::Load { addr, bits } => {
            if let Some(off) = slot_off(&addr, state, sp_reg, fp_reg) {
                record_slot(slots, off, bits);
                Expr::Var(Var::Stack { off, bits })
            } else {
                Expr::Load {
                    addr: Box::new(rewrite_expr(*addr, state, sp_reg, fp_reg, slots)),
                    bits,
                }
            }
        }
        Expr::Un { op, a, bits } => Expr::Un {
            op,
            a: Box::new(rewrite_expr(*a, state, sp_reg, fp_reg, slots)),
            bits,
        },
        Expr::Bin { op, a, b, bits } => Expr::Bin {
            op,
            a: Box::new(rewrite_expr(*a, state, sp_reg, fp_reg, slots)),
            b: Box::new(rewrite_expr(*b, state, sp_reg, fp_reg, slots)),
            bits,
        },
        Expr::Cmp { cc, a, b } => Expr::Cmp {
            cc,
            a: Box::new(rewrite_expr(*a, state, sp_reg, fp_reg, slots)),
            b: Box::new(rewrite_expr(*b, state, sp_reg, fp_reg, slots)),
        },
        Expr::FlagsOf { kind, a, b, bits } => Expr::FlagsOf {
            kind,
            a: Box::new(rewrite_expr(*a, state, sp_reg, fp_reg, slots)),
            b: Box::new(rewrite_expr(*b, state, sp_reg, fp_reg, slots)),
            bits,
        },
        Expr::CondOf { cc, flags } => Expr::CondOf {
            cc,
            flags: Box::new(rewrite_expr(*flags, state, sp_reg, fp_reg, slots)),
        },
        Expr::Ext { signed, bits, a } => Expr::Ext {
            signed,
            bits,
            a: Box::new(rewrite_expr(*a, state, sp_reg, fp_reg, slots)),
        },
        Expr::Trunc { bits, a } => Expr::Trunc {
            bits,
            a: Box::new(rewrite_expr(*a, state, sp_reg, fp_reg, slots)),
        },
        Expr::Select { cond, t, f, bits } => Expr::Select {
            cond: Box::new(rewrite_expr(*cond, state, sp_reg, fp_reg, slots)),
            t: Box::new(rewrite_expr(*t, state, sp_reg, fp_reg, slots)),
            f: Box::new(rewrite_expr(*f, state, sp_reg, fp_reg, slots)),
            bits,
        },
        Expr::Intrinsic { name, args, bits } => Expr::Intrinsic {
            name,
            args: args
                .into_iter()
                .map(|arg| rewrite_expr(arg, state, sp_reg, fp_reg, slots))
                .collect(),
            bits,
        },
    }
}

/// Rewrite loads inside a statement that is neither an assign nor a store.
fn rewrite_stmt(
    stmt: Stmt,
    state: &State,
    sp_reg: &str,
    fp_reg: &str,
    slots: &mut BTreeMap<i64, u16>,
) -> Stmt {
    match stmt {
        Stmt::Call {
            target,
            args,
            ret,
            clobbers,
        } => {
            let target = match target {
                CallTarget::Indirect(expr) => {
                    CallTarget::Indirect(rewrite_expr(expr, state, sp_reg, fp_reg, slots))
                }
                other => other,
            };
            Stmt::Call {
                target,
                args: args
                    .into_iter()
                    .map(|arg| rewrite_expr(arg, state, sp_reg, fp_reg, slots))
                    .collect(),
                ret,
                clobbers,
            }
        }
        Stmt::CBranch {
            cond,
            taken,
            fallthrough,
        } => Stmt::CBranch {
            cond: rewrite_expr(cond, state, sp_reg, fp_reg, slots),
            taken,
            fallthrough,
        },
        Stmt::IndirectJump { addr } => Stmt::IndirectJump {
            addr: rewrite_expr(addr, state, sp_reg, fp_reg, slots),
        },
        Stmt::Return { value } => Stmt::Return {
            value: value.map(|v| rewrite_expr(v, state, sp_reg, fp_reg, slots)),
        },
        other => other,
    }
}

/// Recover the stack frame of `f`, rewriting sp/fp-relative accesses to slots.
///
/// `callee_pop(t)` is the stack bytes a direct callee at `t` cleans on
/// return (stdcall `ret N`), or `None` for an ordinary return.
///
/// # Errors
/// [`BudgetExceeded`] when the value budget is exceeded.
pub fn recover_frame(
    f: &mut LiftedFunc,
    budget: &mut Budget,
    callee_pop: &dyn Fn(u64) -> Option<u16>,
) -> Result<Frame, BudgetExceeded> {
    let (sp_reg, fp_reg) = match f.arch {
        Arch::X86_64 => ("rsp", "rbp"),
        Arch::X86_32 => ("esp", "ebp"),
        _ => ("sp", "x29"),
    };
    let mut consistent = true;

    // Propagate in-states; a merge disagreement collapses to unknown so the
    // rewrite pass never guesses a slot offset. Each block runs at most twice.
    let mut in_state: BTreeMap<u64, State> = BTreeMap::new();
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    let mut queue: VecDeque<u64> = VecDeque::new();
    if f.blocks.contains_key(&f.entry) {
        in_state.insert(
            f.entry,
            State {
                sp: Some(0),
                fp: None,
            },
        );
        queue.push_back(f.entry);
    }
    while let Some(start) = queue.pop_front() {
        let count = counts.entry(start).or_insert(0);
        if *count >= 2 {
            continue;
        }
        *count += 1;
        let Some(&in_st) = in_state.get(&start) else {
            continue;
        };
        let mut state = in_st;
        {
            let Some(block) = f.blocks.get(&start) else {
                continue;
            };
            for insn in &block.insns {
                for stmt in &insn.stmts {
                    transfer(
                        &mut state,
                        stmt,
                        sp_reg,
                        fp_reg,
                        &mut consistent,
                        callee_pop,
                    );
                }
            }
        }
        let succs = f.blocks[&start].succs.clone();
        for succ in succs {
            if !f.blocks.contains_key(&succ) {
                continue;
            }
            match in_state.get(&succ) {
                None => {
                    in_state.insert(succ, state);
                    queue.push_back(succ);
                }
                Some(&existing) if existing == state => {}
                Some(&existing) => {
                    if existing != UNKNOWN {
                        in_state.insert(succ, UNKNOWN);
                        consistent = false;
                        queue.push_back(succ);
                    }
                }
            }
        }
    }

    let mut slots: BTreeMap<i64, u16> = BTreeMap::new();
    for block in f.blocks.values_mut() {
        let mut state = in_state.get(&block.start).copied().unwrap_or(UNKNOWN);
        for insn in &mut block.insns {
            let mut stmts = Vec::new();
            for stmt in std::mem::take(&mut insn.stmts) {
                budget.spend(Stage::Frame, Resource::Values, 1)?;
                match stmt {
                    Stmt::Store { addr, value, bits } => {
                        if let Some(off) = slot_off(&addr, &state, sp_reg, fp_reg) {
                            let value = rewrite_expr(value, &state, sp_reg, fp_reg, &mut slots);
                            let guards = overlap_guards(off, bits, &slots);
                            record_slot(&mut slots, off, bits);
                            stmts.push(Stmt::Assign {
                                dst: Var::Stack { off, bits },
                                src: value,
                            });
                            stmts.extend(guards);
                        } else {
                            let addr = rewrite_expr(addr, &state, sp_reg, fp_reg, &mut slots);
                            let value = rewrite_expr(value, &state, sp_reg, fp_reg, &mut slots);
                            stmts.push(Stmt::Store { addr, value, bits });
                        }
                    }
                    Stmt::Assign { dst, src } => {
                        // Sources see the pre-statement sp; the transfer below
                        // then applies this statement's own sp/fp update.
                        let src = rewrite_expr(src, &state, sp_reg, fp_reg, &mut slots);
                        let stmt = Stmt::Assign { dst, src };
                        transfer(
                            &mut state,
                            &stmt,
                            sp_reg,
                            fp_reg,
                            &mut consistent,
                            callee_pop,
                        );
                        stmts.push(stmt);
                    }
                    other => {
                        let stmt = rewrite_stmt(other, &state, sp_reg, fp_reg, &mut slots);
                        transfer(
                            &mut state,
                            &stmt,
                            sp_reg,
                            fp_reg,
                            &mut consistent,
                            callee_pop,
                        );
                        stmts.push(stmt);
                    }
                }
            }
            insn.stmts = stmts;
        }
    }

    Ok(Frame {
        sp_reg,
        fp_reg,
        slots,
        consistent,
    })
}
