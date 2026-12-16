//! Small IR interpreter used as an evaluation aid for tests and agents.
//!
//! It runs lifted and SSA functions on concrete inputs so semantic
//! equivalence can be checked directly. It is not an emulator: memory is a
//! sparse byte map, missing values read as zero, and calls are unsupported.

use std::collections::BTreeMap;

use crate::engine::decompile::abi::default_conv;
use crate::engine::decompile::func::LiftedFunc;
use crate::engine::decompile::ir::{BinOp, Cond, Expr, FlagKind, Stmt, UnOp, Var};
use crate::engine::decompile::ssa::SsaFunc;
use crate::format::loader::BinaryFormat;

/// Concrete machine state for [`run_lifted`] and [`run_ssa`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Machine {
    /// Full register name to value; missing reads as 0.
    pub regs: BTreeMap<String, u64>,
    /// Sparse byte memory; missing reads as 0.
    pub mem: BTreeMap<u64, u8>,
    /// Stack slots by offset; missing reads as 0.
    pub stack: BTreeMap<i64, u64>,
}

/// Result of running a function under the interpreter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The function returned; the value is the full return value when known.
    Returned(Option<u64>),
    /// Execution reached something the interpreter does not model.
    Unsupported(String),
    /// Execution stopped after the step budget was exhausted.
    StepLimit,
}

#[derive(Debug, Clone, Copy)]
struct FlagsVal {
    kind: FlagKind,
    a: u64,
    b: u64,
    bits: u16,
}

impl Default for FlagsVal {
    fn default() -> Self {
        FlagsVal {
            kind: FlagKind::Logic,
            a: 0,
            b: 0,
            bits: 64,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Val {
    Num(u64),
    Fl(FlagsVal),
}

struct State {
    machine: Machine,
    temps: BTreeMap<u32, u64>,
    flags: FlagsVal,
    env: BTreeMap<Var, Val>,
}

enum Flow {
    Next,
    Goto(u64),
    Returned(Option<u64>),
}

fn mask(value: u64, bits: u16) -> u64 {
    if bits >= 64 {
        value
    } else {
        value & ((1u64 << bits) - 1)
    }
}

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

fn sign_bit(value: u64, bits: u16) -> bool {
    if bits == 0 {
        false
    } else if bits >= 64 {
        value >> 63 != 0
    } else {
        (value >> (bits - 1)) & 1 != 0
    }
}

fn parity_even(value: u64) -> bool {
    (value as u8).count_ones().is_multiple_of(2)
}

fn is_flags_var(var: &Var) -> bool {
    match var {
        Var::Flags => true,
        Var::Ssa { base, .. } => is_flags_var(base),
        _ => false,
    }
}

impl FlagsVal {
    fn result(self) -> u64 {
        let r = match self.kind {
            FlagKind::Sub => self.a.wrapping_sub(self.b),
            FlagKind::Add => self.a.wrapping_add(self.b),
            FlagKind::And => self.a & self.b,
            // Logic flags carry only their first operand: shifts store the
            // result there, and xor r,r stores zero there.
            FlagKind::Logic => self.a,
        };
        mask(r, self.bits)
    }

    fn cond(self, cc: Cond) -> bool {
        let r = self.result();
        let zf = r == 0;
        let sf = sign_bit(r, self.bits);
        let (cf, of) = match self.kind {
            FlagKind::Sub => (
                self.a < self.b,
                sign_bit(self.a, self.bits) != sign_bit(self.b, self.bits)
                    && sf != sign_bit(self.a, self.bits),
            ),
            FlagKind::Add => {
                let carry =
                    u128::from(self.a) + u128::from(self.b) >= (1u128 << self.bits.min(127));
                let of = sign_bit(self.a, self.bits) == sign_bit(self.b, self.bits)
                    && sf != sign_bit(self.a, self.bits);
                (carry, of)
            }
            FlagKind::Logic | FlagKind::And => (false, false),
        };
        let pf = parity_even(r);
        match cc {
            Cond::Eq => zf,
            Cond::Ne => !zf,
            Cond::Ult => cf,
            Cond::Uge => !cf,
            Cond::Ule => cf || zf,
            Cond::Ugt => !cf && !zf,
            Cond::Slt => sf != of,
            Cond::Sle => zf || sf != of,
            Cond::Sgt => !zf && sf == of,
            Cond::Sge => sf == of,
            Cond::Neg => sf,
            Cond::Pos => !sf,
            Cond::Ovf => of,
            Cond::NoOvf => !of,
            Cond::Parity => pf,
            Cond::NoParity => !pf,
        }
    }
}

fn cmp_cond(cc: Cond, av: u64, abits: u16, bv: u64, bbits: u16) -> bool {
    match cc {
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
        Cond::Ovf | Cond::NoOvf | Cond::Parity | Cond::NoParity => {
            // A bare comparison has no producing operation; read it as the
            // subtraction of its operands.
            let flags = FlagsVal {
                kind: FlagKind::Sub,
                a: mask(av, abits),
                b: mask(bv, abits),
                bits: abits,
            };
            flags.cond(cc)
        }
    }
}

fn as_num(val: Val) -> Result<u64, String> {
    match val {
        Val::Num(v) => Ok(v),
        Val::Fl(_) => Err("flags value used as number".to_owned()),
    }
}

impl State {
    fn new(machine: Machine) -> State {
        State {
            machine,
            temps: BTreeMap::new(),
            flags: FlagsVal::default(),
            env: BTreeMap::new(),
        }
    }

    fn read_var(&self, var: &Var) -> Val {
        if let Some(val) = self.env.get(var) {
            return *val;
        }
        match var {
            Var::Reg { name, bits } => Val::Num(mask(
                self.machine.regs.get(name).copied().unwrap_or(0),
                *bits,
            )),
            Var::Stack { off, bits } => Val::Num(mask(
                self.machine.stack.get(off).copied().unwrap_or(0),
                *bits,
            )),
            Var::Temp { id, bits } => {
                Val::Num(mask(self.temps.get(id).copied().unwrap_or(0), *bits))
            }
            Var::Flags => Val::Fl(self.flags),
            Var::Ssa { base, version } => {
                if *version == 0 {
                    self.read_var(base)
                } else if is_flags_var(base) {
                    Val::Fl(self.flags)
                } else {
                    Val::Num(0)
                }
            }
        }
    }

    fn write_var(&mut self, var: &Var, val: Val) -> Result<(), String> {
        match var {
            Var::Flags => match val {
                Val::Fl(flags) => {
                    self.flags = flags;
                    Ok(())
                }
                Val::Num(_) => Err("number assigned to flags".to_owned()),
            },
            Var::Ssa { .. } => {
                let val = match val {
                    Val::Num(v) => Val::Num(mask(v, var.bits())),
                    flags @ Val::Fl(_) => flags,
                };
                self.env.insert(var.clone(), val);
                Ok(())
            }
            Var::Reg { name, bits } => {
                let v = as_num(val)?;
                self.machine.regs.insert(name.clone(), mask(v, *bits));
                Ok(())
            }
            Var::Stack { off, bits } => {
                let v = as_num(val)?;
                self.machine.stack.insert(*off, mask(v, *bits));
                Ok(())
            }
            Var::Temp { id, bits } => {
                let v = as_num(val)?;
                self.temps.insert(*id, mask(v, *bits));
                Ok(())
            }
        }
    }

    fn load(&self, addr: u64, bits: u16) -> Result<u64, String> {
        let nbytes = usize::from(bits).div_ceil(8);
        if nbytes > 8 {
            return Err("load too wide".to_owned());
        }
        let mut value = 0u64;
        for i in 0..nbytes {
            let byte = self
                .machine
                .mem
                .get(&addr.wrapping_add(i as u64))
                .copied()
                .unwrap_or(0);
            value |= u64::from(byte) << (8 * i);
        }
        Ok(mask(value, bits))
    }

    fn store(&mut self, addr: u64, value: u64, bits: u16) {
        let nbytes = usize::from(bits).div_ceil(8);
        for i in 0..nbytes.min(8) {
            let byte = (value >> (8 * i)) as u8;
            self.machine.mem.insert(addr.wrapping_add(i as u64), byte);
        }
    }

    fn eval(&self, expr: &Expr) -> Result<Val, String> {
        match expr {
            Expr::Var(var) => Ok(self.read_var(var)),
            Expr::Const { value, bits } => Ok(Val::Num(mask(*value, *bits))),
            Expr::Load { addr, bits } => {
                let addr = as_num(self.eval(addr)?)?;
                Ok(Val::Num(self.load(addr, *bits)?))
            }
            Expr::Un { op, a, bits } => {
                let av = as_num(self.eval(a)?)?;
                let r = match op {
                    UnOp::Neg => av.wrapping_neg(),
                    UnOp::Not => !av,
                    UnOp::LNot => u64::from(av == 0),
                };
                Ok(Val::Num(mask(r, *bits)))
            }
            Expr::Bin { op, a, b, bits } => {
                let av = as_num(self.eval(a)?)?;
                let bv = as_num(self.eval(b)?)?;
                let r = match op {
                    BinOp::Add => av.wrapping_add(bv),
                    BinOp::Sub => av.wrapping_sub(bv),
                    BinOp::Mul => av.wrapping_mul(bv),
                    BinOp::UDiv => av
                        .checked_div(bv)
                        .ok_or_else(|| "division by zero".to_owned())?,
                    BinOp::URem => av
                        .checked_rem(bv)
                        .ok_or_else(|| "division by zero".to_owned())?,
                    BinOp::SDiv => {
                        let divisor = sign_extended(bv, b.bits());
                        if divisor == 0 {
                            return Err("division by zero".to_owned());
                        }
                        (sign_extended(av, a.bits()) / divisor) as u64
                    }
                    BinOp::SRem => {
                        let divisor = sign_extended(bv, b.bits());
                        if divisor == 0 {
                            return Err("division by zero".to_owned());
                        }
                        (sign_extended(av, a.bits()) % divisor) as u64
                    }
                    BinOp::And => av & bv,
                    BinOp::Or => av | bv,
                    BinOp::Xor => av ^ bv,
                    BinOp::Shl => {
                        if bv >= 64 {
                            0
                        } else {
                            av << bv
                        }
                    }
                    BinOp::LShr => {
                        if bv >= 64 {
                            0
                        } else {
                            av >> bv
                        }
                    }
                    BinOp::AShr => {
                        if bv >= 64 {
                            if sign_extended(av, a.bits()) < 0 {
                                u64::MAX
                            } else {
                                0
                            }
                        } else {
                            (sign_extended(av, a.bits()) >> (bv as u32)) as u64
                        }
                    }
                    BinOp::LAnd => u64::from(av != 0 && bv != 0),
                    BinOp::LOr => u64::from(av != 0 || bv != 0),
                };
                Ok(Val::Num(mask(r, *bits)))
            }
            Expr::Cmp { cc, a, b } => {
                let av = as_num(self.eval(a)?)?;
                let bv = as_num(self.eval(b)?)?;
                Ok(Val::Num(u64::from(cmp_cond(
                    *cc,
                    av,
                    a.bits(),
                    bv,
                    b.bits(),
                ))))
            }
            Expr::FlagsOf { kind, a, b, bits } => {
                let av = mask(as_num(self.eval(a)?)?, *bits);
                let bv = mask(as_num(self.eval(b)?)?, *bits);
                Ok(Val::Fl(FlagsVal {
                    kind: *kind,
                    a: av,
                    b: bv,
                    bits: *bits,
                }))
            }
            Expr::CondOf { cc, flags } => match self.eval(flags)? {
                Val::Fl(flags) => Ok(Val::Num(u64::from(flags.cond(*cc)))),
                Val::Num(_) => Err("condition tested on a number".to_owned()),
            },
            Expr::Ext { signed, bits, a } => {
                let av = as_num(self.eval(a)?)?;
                let r = if *signed {
                    sign_extended(av, a.bits()) as u64
                } else {
                    av
                };
                Ok(Val::Num(mask(r, *bits)))
            }
            Expr::Trunc { bits, a } => Ok(Val::Num(mask(as_num(self.eval(a)?)?, *bits))),
            Expr::Select { cond, t, f, bits } => {
                let cv = as_num(self.eval(cond)?)?;
                let chosen = if cv != 0 { t } else { f };
                Ok(Val::Num(mask(as_num(self.eval(chosen)?)?, *bits)))
            }
            Expr::Intrinsic { name, args, bits } => {
                // Overlap guards refresh the wider slot from the narrower
                // write; the first argument holds that slot's current value.
                if name == "stack_overlap" {
                    let first = args
                        .first()
                        .ok_or_else(|| "stack_overlap without args".to_owned())?;
                    Ok(Val::Num(mask(as_num(self.eval(first)?)?, *bits)))
                } else {
                    Err(name.clone())
                }
            }
        }
    }
}

fn exec_stmt(state: &mut State, stmt: &Stmt, ret_reg: Option<&str>) -> Result<Flow, String> {
    match stmt {
        Stmt::Assign { dst, src } => {
            let val = state.eval(src)?;
            state.write_var(dst, val)?;
            Ok(Flow::Next)
        }
        Stmt::Store { addr, value, bits } => {
            let addr = as_num(state.eval(addr)?)?;
            let value = mask(as_num(state.eval(value)?)?, *bits);
            state.store(addr, value, *bits);
            Ok(Flow::Next)
        }
        Stmt::Call { .. } => Err("call".to_owned()),
        Stmt::Branch { target } => Ok(Flow::Goto(*target)),
        Stmt::CBranch {
            cond,
            taken,
            fallthrough,
        } => {
            let cv = as_num(state.eval(cond)?)?;
            Ok(Flow::Goto(if cv != 0 { *taken } else { *fallthrough }))
        }
        Stmt::IndirectJump { .. } => Err("indirect jump".to_owned()),
        Stmt::Return { value } => match ret_reg {
            Some(reg) => Ok(Flow::Returned(Some(
                state.machine.regs.get(reg).copied().unwrap_or(0),
            ))),
            None => match value {
                Some(expr) => Ok(Flow::Returned(Some(as_num(state.eval(expr)?)?))),
                None => Ok(Flow::Returned(None)),
            },
        },
        Stmt::Phi { .. } => Err("phi".to_owned()),
        Stmt::Unlifted { mnem } => Err(format!("unlifted {mnem}")),
    }
}

fn fallthrough(succs: &[u64]) -> Result<u64, String> {
    match succs {
        [only] => Ok(*only),
        _ => Err("unterminated block".to_owned()),
    }
}

/// Run a lifted function on `m`, executing at most `max_steps` statements.
///
/// The return value is the calling convention's return register, selected
/// from `f.arch` with the ELF convention table.
pub fn run_lifted(f: &LiftedFunc, m: Machine, max_steps: usize) -> Outcome {
    let ret_reg = default_conv(f.arch, BinaryFormat::Elf).ret_reg();
    let mut state = State::new(m);
    let mut current = f.entry;
    let mut steps = 0usize;
    loop {
        let Some(block) = f.blocks.get(&current) else {
            return Outcome::Unsupported(format!("missing block {current:#x}"));
        };
        let mut next: Option<u64> = None;
        'block: for insn in &block.insns {
            for stmt in &insn.stmts {
                if steps >= max_steps {
                    return Outcome::StepLimit;
                }
                steps += 1;
                match exec_stmt(&mut state, stmt, Some(ret_reg)) {
                    Ok(Flow::Next) => {}
                    Ok(Flow::Returned(v)) => return Outcome::Returned(v),
                    Ok(Flow::Goto(target)) => {
                        next = Some(target);
                        break 'block;
                    }
                    Err(e) => return Outcome::Unsupported(e),
                }
            }
        }
        match next {
            Some(target) => current = target,
            None => match fallthrough(&block.succs) {
                Ok(target) => current = target,
                Err(e) => return Outcome::Unsupported(e),
            },
        }
    }
}

/// Run an SSA function on `m`, executing at most `max_steps` statements.
///
/// Version-0 variables read from `m`; on entering a block, its phis are
/// evaluated simultaneously from the predecessor the execution came from.
pub fn run_ssa(f: &SsaFunc, m: Machine, max_steps: usize) -> Outcome {
    let mut state = State::new(m);
    let mut current = f.entry;
    let mut prev: Option<u64> = None;
    let mut steps = 0usize;
    loop {
        let Some(block) = f.blocks.get(&current) else {
            return Outcome::Unsupported(format!("missing block {current:#x}"));
        };
        // Phis read the predecessor's values, so collect every update before
        // writing any: a phi may read another phi's destination.
        let mut updates: Vec<(Var, Val)> = Vec::new();
        for stmt in &block.phis {
            if steps >= max_steps {
                return Outcome::StepLimit;
            }
            steps += 1;
            let Stmt::Phi { dst, args } = stmt else {
                return Outcome::Unsupported("phi".to_owned());
            };
            let Some(pred) = prev else {
                return Outcome::Unsupported("phi at entry".to_owned());
            };
            let Some((_, arg_var)) = args.iter().find(|(p, _)| *p == pred) else {
                return Outcome::Unsupported("phi predecessor".to_owned());
            };
            updates.push((dst.clone(), state.read_var(arg_var)));
        }
        for (dst, val) in updates {
            if let Err(e) = state.write_var(&dst, val) {
                return Outcome::Unsupported(e);
            }
        }
        let mut next: Option<u64> = None;
        'block: for insn in &block.insns {
            for stmt in &insn.stmts {
                if steps >= max_steps {
                    return Outcome::StepLimit;
                }
                steps += 1;
                match exec_stmt(&mut state, stmt, None) {
                    Ok(Flow::Next) => {}
                    Ok(Flow::Returned(v)) => return Outcome::Returned(v),
                    Ok(Flow::Goto(target)) => {
                        next = Some(target);
                        break 'block;
                    }
                    Err(e) => return Outcome::Unsupported(e),
                }
            }
        }
        let target = match next {
            Some(target) => target,
            None => match fallthrough(&block.succs) {
                Ok(target) => target,
                Err(e) => return Outcome::Unsupported(e),
            },
        };
        prev = Some(current);
        current = target;
    }
}
