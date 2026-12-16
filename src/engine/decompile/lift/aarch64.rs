//! AArch64 instruction lifting via a second yaxpeax-arm decode of the raw bytes.

use yaxpeax_arch::Decoder as ArmDecoder;
use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand, ShiftStyle, SizeCode};

use crate::decode::disasm::Insn;
use crate::engine::decompile::ir::{
    BinOp, CallTarget, Cond, Expr, FlagKind, LiftedInsn, Stmt, UnOp, Var,
};

/// Lift one AArch64 instruction into semantic-IR statements.
pub(crate) fn lift_a64(insn: &Insn) -> LiftedInsn {
    let unlifted = || LiftedInsn {
        addr: insn.addr,
        size: insn.size,
        stmts: vec![Stmt::Unlifted {
            mnem: insn.mnem.clone(),
        }],
    };
    if insn.bytes.len() < 4 {
        return unlifted();
    }
    let mut reader = <&[u8] as yaxpeax_arch::ReaderBuilder<u64, u8>>::read_from(&insn.bytes[..4]);
    let decoder = InstDecoder::default();
    let inst = match ArmDecoder::decode(&decoder, &mut reader) {
        Ok(inst) => inst,
        Err(_) => return unlifted(),
    };
    match lift_instr(&inst, insn) {
        Some(stmts) => LiftedInsn {
            addr: insn.addr,
            size: insn.size,
            stmts,
        },
        None => unlifted(),
    }
}

fn size_bits(size: SizeCode) -> u16 {
    match size {
        SizeCode::X => 64,
        SizeCode::W => 32,
    }
}

fn x_var(n: u16) -> Var {
    Var::reg(&format!("x{n}"), 64)
}

fn sp_var() -> Var {
    Var::reg("sp", 64)
}

/// Read of a plain register: register 31 is the zero register.
fn read_reg(size: SizeCode, n: u16) -> Expr {
    let bits = size_bits(size);
    if n == 31 {
        return Expr::c(0, bits);
    }
    let full = Expr::Var(x_var(n));
    if bits == 64 {
        full
    } else {
        Expr::Trunc {
            bits,
            a: Box::new(full),
        }
    }
}

/// Read of a register-or-sp operand: register 31 is the stack pointer.
fn read_reg_sp(size: SizeCode, n: u16) -> Expr {
    let bits = size_bits(size);
    if n == 31 {
        let full = Expr::Var(sp_var());
        return if bits == 64 {
            full
        } else {
            Expr::Trunc {
                bits,
                a: Box::new(full),
            }
        };
    }
    read_reg(size, n)
}

fn adjust_bits(expr: Expr, bits: u16) -> Expr {
    match expr.bits().cmp(&bits) {
        std::cmp::Ordering::Equal => expr,
        std::cmp::Ordering::Less => Expr::Ext {
            signed: false,
            bits,
            a: Box::new(expr),
        },
        std::cmp::Ordering::Greater => Expr::Trunc {
            bits,
            a: Box::new(expr),
        },
    }
}

fn bin(op: BinOp, a: Expr, b: Expr, bits: u16) -> Expr {
    Expr::Bin {
        op,
        a: Box::new(a),
        b: Box::new(b),
        bits,
    }
}

/// Value of a shifted/extended register operand at `bits` width.
fn shifted_reg(style: ShiftStyle, amt: u8, size: SizeCode, n: u16, bits: u16) -> Option<Expr> {
    let base = read_reg(size, n);
    let amt = u32::from(amt);
    let at_bits = adjust_bits(base.clone(), bits);
    let amount = || Expr::c(u64::from(amt), bits);
    Some(match style {
        ShiftStyle::LSL => {
            if amt == 0 {
                at_bits
            } else {
                bin(BinOp::Shl, at_bits, amount(), bits)
            }
        }
        ShiftStyle::LSR => bin(BinOp::LShr, at_bits, amount(), bits),
        ShiftStyle::ASR => bin(BinOp::AShr, at_bits, amount(), bits),
        ShiftStyle::ROR => {
            if amt == 0 {
                at_bits
            } else if amt < u32::from(bits) {
                let left = bin(BinOp::Shl, at_bits.clone(), amount(), bits);
                let right = bin(
                    BinOp::LShr,
                    at_bits,
                    Expr::c(u64::from(u32::from(bits) - amt), bits),
                    bits,
                );
                bin(BinOp::Or, left, right, bits)
            } else {
                return None;
            }
        }
        ShiftStyle::UXTB
        | ShiftStyle::UXTH
        | ShiftStyle::UXTW
        | ShiftStyle::SXTB
        | ShiftStyle::SXTH
        | ShiftStyle::SXTW => {
            let from = match style {
                ShiftStyle::UXTB | ShiftStyle::SXTB => 8,
                ShiftStyle::UXTH | ShiftStyle::SXTH => 16,
                _ => 32,
            };
            let inner = if base.bits() > from {
                Expr::Trunc {
                    bits: from,
                    a: Box::new(base),
                }
            } else {
                base
            };
            let extended = Expr::Ext {
                signed: matches!(
                    style,
                    ShiftStyle::SXTB | ShiftStyle::SXTH | ShiftStyle::SXTW
                ),
                bits,
                a: Box::new(inner),
            };
            if amt == 0 {
                extended
            } else {
                bin(BinOp::Shl, extended, amount(), bits)
            }
        }
        ShiftStyle::UXTX | ShiftStyle::SXTX => {
            if amt == 0 {
                at_bits
            } else {
                bin(BinOp::Shl, at_bits, amount(), bits)
            }
        }
    })
}

fn read_operand(op: &Operand, bits: u16) -> Option<Expr> {
    Some(match op {
        Operand::Register(size, n) => read_reg(*size, *n),
        Operand::RegisterOrSP(size, n) => read_reg_sp(*size, *n),
        Operand::RegShift(style, amt, size, n) => shifted_reg(*style, *amt, *size, *n, bits)?,
        Operand::Immediate(value) => Expr::c(u64::from(*value), bits),
        Operand::Imm64(value) => Expr::c(*value, bits),
        Operand::Imm16(value) => Expr::c(u64::from(*value), bits),
        Operand::ImmShift(value, shift) => Expr::c(u64::from(*value) << u32::from(*shift), bits),
        _ => return None,
    })
}

fn dst_bits(op: &Operand) -> Option<u16> {
    match op {
        Operand::Register(size, _) | Operand::RegisterOrSP(size, _) => Some(size_bits(*size)),
        _ => None,
    }
}

/// Assignment into a destination register; empty when the destination is zr.
fn write_dest(op: &Operand, value: Expr) -> Option<Vec<Stmt>> {
    let (size, n, is_sp) = match op {
        Operand::Register(size, n) => (*size, *n, false),
        Operand::RegisterOrSP(size, n) => (*size, *n, true),
        _ => return None,
    };
    if n == 31 && !is_sp {
        return Some(Vec::new());
    }
    let bits = size_bits(size);
    let dst = if n == 31 { sp_var() } else { x_var(n) };
    let src = if bits == 64 {
        value
    } else {
        Expr::Ext {
            signed: false,
            bits: 64,
            a: Box::new(adjust_bits(value, bits)),
        }
    };
    Some(vec![Stmt::Assign { dst, src }])
}

fn flags_stmt(kind: FlagKind, a: Expr, b: Expr, bits: u16) -> Stmt {
    Stmt::Assign {
        dst: Var::Flags,
        src: Expr::FlagsOf {
            kind,
            a: Box::new(a),
            b: Box::new(b),
            bits,
        },
    }
}

fn cond_of_code(cc: u8) -> Option<Cond> {
    // ARM carry is inverted versus x86: hs (C=1, no borrow) is Uge here too,
    // because the fused comparison reads Cmp::Uge directly.
    Some(match cc {
        0 => Cond::Eq,
        1 => Cond::Ne,
        2 => Cond::Uge,
        3 => Cond::Ult,
        4 => Cond::Neg,
        5 => Cond::Pos,
        6 => Cond::Ovf,
        7 => Cond::NoOvf,
        8 => Cond::Ugt,
        9 => Cond::Ule,
        10 => Cond::Sge,
        11 => Cond::Slt,
        12 => Cond::Sgt,
        13 => Cond::Sle,
        _ => return None,
    })
}

fn cond_expr(cc: u8) -> Option<Expr> {
    cond_of_code(cc).map(|cc| Expr::CondOf {
        cc,
        flags: Box::new(Expr::Var(Var::Flags)),
    })
}

fn pc_target(op: &Operand, addr: u64) -> Option<u64> {
    match op {
        Operand::PCOffset(off) => Some(addr.wrapping_add_signed(*off)),
        _ => None,
    }
}

fn add_off(expr: Expr, off: i64) -> Expr {
    if off == 0 {
        expr
    } else {
        bin(BinOp::Add, expr, Expr::c(off as u64, 64), 64)
    }
}

fn base_var(n: u16) -> Var {
    if n == 31 { sp_var() } else { x_var(n) }
}

struct MemAccess {
    addr: Expr,
    pre: Vec<Stmt>,
    post: Vec<Stmt>,
}

/// Effective address of a memory operand, with writeback statements split
/// around the access: pre-index writes the base first, then accesses it.
fn mem_access(op: &Operand, insn_addr: u64) -> Option<MemAccess> {
    let base_expr = |n: u16| Expr::Var(base_var(n));
    Some(match op {
        Operand::RegPreIndex(n, off, writeback) => {
            let off = i64::from(*off);
            if *writeback {
                let new_base = add_off(base_expr(*n), off);
                MemAccess {
                    addr: base_expr(*n),
                    pre: vec![Stmt::Assign {
                        dst: base_var(*n),
                        src: new_base,
                    }],
                    post: Vec::new(),
                }
            } else {
                MemAccess {
                    addr: add_off(base_expr(*n), off),
                    pre: Vec::new(),
                    post: Vec::new(),
                }
            }
        }
        Operand::RegPostIndex(n, off) => MemAccess {
            addr: base_expr(*n),
            pre: Vec::new(),
            post: vec![Stmt::Assign {
                dst: base_var(*n),
                src: add_off(base_expr(*n), i64::from(*off)),
            }],
        },
        Operand::RegPostIndexReg(n, m) => MemAccess {
            addr: base_expr(*n),
            pre: Vec::new(),
            post: vec![Stmt::Assign {
                dst: base_var(*n),
                src: bin(BinOp::Add, base_expr(*n), read_reg(SizeCode::X, *m), 64),
            }],
        },
        Operand::RegRegOffset(base, off_reg, size, style, amt) => {
            let offset = shifted_reg(*style, *amt, *size, *off_reg, 64)?;
            MemAccess {
                addr: bin(BinOp::Add, base_expr(*base), offset, 64),
                pre: Vec::new(),
                post: Vec::new(),
            }
        }
        Operand::PCOffset(off) => MemAccess {
            addr: Expr::c(insn_addr.wrapping_add_signed(*off), 64),
            pre: Vec::new(),
            post: Vec::new(),
        },
        _ => return None,
    })
}

/// `(load bits, sign-extend)` for a load opcode at destination width `bits`.
fn load_shape(opcode: Opcode, bits: u16) -> Option<(u16, bool)> {
    Some(match opcode {
        Opcode::LDRB | Opcode::LDURB | Opcode::LDTRB => (8, false),
        Opcode::LDRH | Opcode::LDURH | Opcode::LDTRH => (16, false),
        Opcode::LDRSB | Opcode::LDURSB | Opcode::LDTRSB => (8, true),
        Opcode::LDRSH | Opcode::LDURSH | Opcode::LDTRSH => (16, true),
        Opcode::LDRSW | Opcode::LDURSW | Opcode::LDTRSW => (32, true),
        Opcode::LDR | Opcode::LDUR | Opcode::LDTR => (bits, false),
        _ => return None,
    })
}

fn load_value(opcode: Opcode, dst: &Operand, addr: Expr) -> Option<Expr> {
    let bits = dst_bits(dst)?;
    let (load_bits, signed) = load_shape(opcode, bits)?;
    let load = Expr::Load {
        addr: Box::new(addr),
        bits: load_bits,
    };
    Some(if load_bits == bits {
        load
    } else {
        Expr::Ext {
            signed,
            bits,
            a: Box::new(load),
        }
    })
}

fn store_bits(opcode: Opcode, src_bits: u16) -> Option<u16> {
    Some(match opcode {
        Opcode::STRB | Opcode::STURB | Opcode::STTRB => 8,
        Opcode::STRH | Opcode::STURH | Opcode::STTRH => 16,
        Opcode::STR | Opcode::STUR | Opcode::STTR => src_bits,
        _ => return None,
    })
}

fn lift_load(
    opcode: Opcode,
    inst: &yaxpeax_arm::armv8::a64::Instruction,
    addr: u64,
) -> Option<Vec<Stmt>> {
    let access = mem_access(&inst.operands[1], addr)?;
    let value = load_value(opcode, &inst.operands[0], access.addr)?;
    let mut stmts = access.pre;
    stmts.extend(write_dest(&inst.operands[0], value)?);
    stmts.extend(access.post);
    Some(stmts)
}

fn lift_store(
    opcode: Opcode,
    inst: &yaxpeax_arm::armv8::a64::Instruction,
    addr: u64,
) -> Option<Vec<Stmt>> {
    let src_bits = dst_bits(&inst.operands[0])?;
    let bits = store_bits(opcode, src_bits)?;
    let access = mem_access(&inst.operands[1], addr)?;
    let value = read_operand(&inst.operands[0], bits)?;
    let mut stmts = access.pre;
    stmts.push(Stmt::Store {
        addr: access.addr,
        value,
        bits,
    });
    stmts.extend(access.post);
    Some(stmts)
}

fn lift_pair(
    opcode: Opcode,
    inst: &yaxpeax_arm::armv8::a64::Instruction,
    addr: u64,
) -> Option<Vec<Stmt>> {
    let bits = dst_bits(&inst.operands[0])?;
    let access = mem_access(&inst.operands[2], addr)?;
    let element_bits = if opcode == Opcode::LDPSW { 32 } else { bits };
    let second = add_off(access.addr.clone(), i64::from(element_bits / 8));
    let mut stmts = access.pre;
    match opcode {
        Opcode::LDP | Opcode::LDNP | Opcode::LDPSW => {
            for (dst, at) in [
                (&inst.operands[0], access.addr.clone()),
                (&inst.operands[1], second),
            ] {
                let value = if opcode == Opcode::LDPSW {
                    Expr::Ext {
                        signed: true,
                        bits: 64,
                        a: Box::new(Expr::Load {
                            addr: Box::new(at),
                            bits: 32,
                        }),
                    }
                } else {
                    load_value(Opcode::LDR, dst, at)?
                };
                stmts.extend(write_dest(dst, value)?);
            }
        }
        Opcode::STP | Opcode::STNP => {
            for (src, at) in [
                (&inst.operands[0], access.addr.clone()),
                (&inst.operands[1], second),
            ] {
                stmts.push(Stmt::Store {
                    addr: at,
                    value: read_operand(src, bits)?,
                    bits,
                });
            }
        }
        _ => return None,
    }
    stmts.extend(access.post);
    Some(stmts)
}

fn lift_arith(
    inst: &yaxpeax_arm::armv8::a64::Instruction,
    op: BinOp,
    invert_b: bool,
    flag_kind: Option<FlagKind>,
) -> Option<Vec<Stmt>> {
    let bits = dst_bits(&inst.operands[0])?;
    let a = read_operand(&inst.operands[1], bits)?;
    let b_read = read_operand(&inst.operands[2], bits)?;
    let b = if invert_b {
        Expr::Un {
            op: UnOp::Not,
            a: Box::new(b_read),
            bits,
        }
    } else {
        b_read
    };
    let result = bin(op, a.clone(), b.clone(), bits);
    let mut stmts = Vec::new();
    if let Some(kind) = flag_kind {
        // Logic flags carry the result itself: their first operand is the
        // value whose zero/sign bits the condition tests read.
        let (fa, fb) = if kind == FlagKind::Logic {
            (result.clone(), Expr::c(0, bits))
        } else {
            (a, b)
        };
        stmts.push(flags_stmt(kind, fa, fb, bits));
    }
    stmts.extend(write_dest(&inst.operands[0], result)?);
    Some(stmts)
}

fn lift_instr(inst: &yaxpeax_arm::armv8::a64::Instruction, insn: &Insn) -> Option<Vec<Stmt>> {
    let addr = insn.addr;
    let next = addr.wrapping_add(4);
    let ops = &inst.operands;
    match inst.opcode {
        Opcode::ADD => lift_arith(inst, BinOp::Add, false, None),
        Opcode::ADDS => lift_arith(inst, BinOp::Add, false, Some(FlagKind::Add)),
        Opcode::SUB => lift_arith(inst, BinOp::Sub, false, None),
        Opcode::SUBS => lift_arith(inst, BinOp::Sub, false, Some(FlagKind::Sub)),
        Opcode::AND => lift_arith(inst, BinOp::And, false, None),
        Opcode::ANDS => lift_arith(inst, BinOp::And, false, Some(FlagKind::Logic)),
        Opcode::ORR => lift_arith(inst, BinOp::Or, false, None),
        Opcode::EOR => lift_arith(inst, BinOp::Xor, false, None),
        Opcode::BIC => lift_arith(inst, BinOp::And, true, None),
        Opcode::ORN => lift_arith(inst, BinOp::Or, true, None),
        Opcode::EON => lift_arith(inst, BinOp::Xor, true, None),
        Opcode::BICS => lift_arith(inst, BinOp::And, true, Some(FlagKind::Logic)),
        Opcode::MOVZ | Opcode::MOVK | Opcode::MOVN => {
            let bits = dst_bits(&ops[0])?;
            let Operand::ImmShift(imm, shift) = ops[1] else {
                return None;
            };
            let shifted = u64::from(imm) << u32::from(shift);
            let value = match inst.opcode {
                Opcode::MOVZ => Expr::c(shifted, bits),
                Opcode::MOVN => Expr::c(!shifted, bits),
                _ => {
                    let old = read_operand(&ops[0], bits)?;
                    let kept = bin(
                        BinOp::And,
                        old,
                        Expr::c(!(0xffffu64 << u32::from(shift)), bits),
                        bits,
                    );
                    bin(BinOp::Or, kept, Expr::c(shifted, bits), bits)
                }
            };
            write_dest(&ops[0], value)
        }
        Opcode::MADD | Opcode::MSUB => {
            let bits = dst_bits(&ops[0])?;
            let a = read_operand(&ops[1], bits)?;
            let b = read_operand(&ops[2], bits)?;
            let c = read_operand(&ops[3], bits)?;
            let product = bin(BinOp::Mul, a, b, bits);
            let op = if inst.opcode == Opcode::MADD {
                BinOp::Add
            } else {
                BinOp::Sub
            };
            write_dest(&ops[0], bin(op, c, product, bits))
        }
        Opcode::SDIV | Opcode::UDIV => {
            let bits = dst_bits(&ops[0])?;
            let a = read_operand(&ops[1], bits)?;
            let b = read_operand(&ops[2], bits)?;
            let op = if inst.opcode == Opcode::SDIV {
                BinOp::SDiv
            } else {
                BinOp::UDiv
            };
            write_dest(&ops[0], bin(op, a, b, bits))
        }
        Opcode::LSLV | Opcode::LSRV | Opcode::ASRV => {
            let bits = dst_bits(&ops[0])?;
            let a = read_operand(&ops[1], bits)?;
            let amount = read_operand(&ops[2], bits)?;
            let op = match inst.opcode {
                Opcode::LSLV => BinOp::Shl,
                Opcode::LSRV => BinOp::LShr,
                _ => BinOp::AShr,
            };
            write_dest(&ops[0], bin(op, a, amount, bits))
        }
        Opcode::UBFM | Opcode::SBFM => {
            let bits = dst_bits(&ops[0])?;
            let width = u32::from(bits);
            let (Operand::Immediate(immr), Operand::Immediate(imms)) = (ops[2], ops[3]) else {
                return None;
            };
            if immr >= width || imms >= width {
                return None;
            }
            let a = read_operand(&ops[1], bits)?;
            let shift = Expr::c(u64::from(immr), bits);
            // Only the pure shift aliases lift; other field extractions stay unlifted.
            let value = match inst.opcode {
                Opcode::UBFM if imms == width - 1 => bin(BinOp::LShr, a, shift, bits),
                Opcode::SBFM if imms == width - 1 => bin(BinOp::AShr, a, shift, bits),
                Opcode::UBFM if immr == imms + 1 && immr > 0 => {
                    let by = Expr::c(u64::from(width - immr), bits);
                    bin(BinOp::Shl, a, by, bits)
                }
                _ => return None,
            };
            write_dest(&ops[0], value)
        }
        Opcode::ADR => {
            let value = Expr::c(pc_target(&ops[1], addr)?, 64);
            write_dest(&ops[0], value)
        }
        Opcode::ADRP => {
            let Operand::PCOffset(off) = ops[1] else {
                return None;
            };
            let page = (addr & !0xfff).wrapping_add_signed(off);
            write_dest(&ops[0], Expr::c(page, 64))
        }
        Opcode::LDR
        | Opcode::LDRB
        | Opcode::LDRH
        | Opcode::LDRSW
        | Opcode::LDRSB
        | Opcode::LDRSH
        | Opcode::LDUR
        | Opcode::LDURB
        | Opcode::LDURH
        | Opcode::LDURSB
        | Opcode::LDURSW
        | Opcode::LDURSH
        | Opcode::LDTR
        | Opcode::LDTRB
        | Opcode::LDTRH
        | Opcode::LDTRSB
        | Opcode::LDTRSW
        | Opcode::LDTRSH => lift_load(inst.opcode, inst, addr),
        Opcode::STR
        | Opcode::STRB
        | Opcode::STRH
        | Opcode::STUR
        | Opcode::STURB
        | Opcode::STURH
        | Opcode::STTR
        | Opcode::STTRB
        | Opcode::STTRH => lift_store(inst.opcode, inst, addr),
        Opcode::LDP | Opcode::LDNP | Opcode::LDPSW | Opcode::STP | Opcode::STNP => {
            lift_pair(inst.opcode, inst, addr)
        }
        Opcode::B => Some(vec![Stmt::Branch {
            target: pc_target(&ops[0], addr)?,
        }]),
        Opcode::Bcc(cc) | Opcode::BCcc(cc) => {
            let target = pc_target(&ops[0], addr)?;
            Some(match cond_expr(cc) {
                Some(cond) => vec![Stmt::CBranch {
                    cond,
                    taken: target,
                    fallthrough: next,
                }],
                None => vec![Stmt::Branch { target }],
            })
        }
        Opcode::CBZ | Opcode::CBNZ => {
            let bits = dst_bits(&ops[0])?;
            let reg = read_operand(&ops[0], bits)?;
            let cc = if inst.opcode == Opcode::CBZ {
                Cond::Eq
            } else {
                Cond::Ne
            };
            Some(vec![Stmt::CBranch {
                cond: Expr::Cmp {
                    cc,
                    a: Box::new(reg),
                    b: Box::new(Expr::c(0, bits)),
                },
                taken: pc_target(&ops[1], addr)?,
                fallthrough: next,
            }])
        }
        Opcode::TBZ | Opcode::TBNZ => {
            let bits = dst_bits(&ops[0])?;
            let Operand::Imm16(bit) = ops[1] else {
                return None;
            };
            let mask = 1u64.checked_shl(u32::from(bit))?;
            let reg = read_operand(&ops[0], bits)?;
            let tested = bin(BinOp::And, reg, Expr::c(mask, bits), bits);
            let cc = if inst.opcode == Opcode::TBZ {
                Cond::Eq
            } else {
                Cond::Ne
            };
            Some(vec![Stmt::CBranch {
                cond: Expr::Cmp {
                    cc,
                    a: Box::new(tested),
                    b: Box::new(Expr::c(0, bits)),
                },
                taken: pc_target(&ops[2], addr)?,
                fallthrough: next,
            }])
        }
        Opcode::BL => {
            let mut stmts = vec![Stmt::Assign {
                dst: x_var(30),
                src: Expr::c(next, 64),
            }];
            stmts.push(Stmt::Call {
                target: CallTarget::Direct(pc_target(&ops[0], addr)?),
                args: Vec::new(),
                ret: None,
                clobbers: Vec::new(),
            });
            Some(stmts)
        }
        Opcode::BLR => {
            let reg = read_operand(&ops[0], 64)?;
            Some(vec![
                Stmt::Assign {
                    dst: x_var(30),
                    src: Expr::c(next, 64),
                },
                Stmt::Call {
                    target: CallTarget::Indirect(reg),
                    args: Vec::new(),
                    ret: None,
                    clobbers: Vec::new(),
                },
            ])
        }
        Opcode::BR => read_operand(&ops[0], 64).map(|reg| vec![Stmt::IndirectJump { addr: reg }]),
        Opcode::RET => Some(vec![Stmt::Return { value: None }]),
        Opcode::CSEL | Opcode::CSINC | Opcode::CSNEG | Opcode::CSINV => {
            let bits = dst_bits(&ops[0])?;
            let Operand::ConditionCode(cc) = ops[3] else {
                return None;
            };
            let t = read_operand(&ops[1], bits)?;
            let f_read = read_operand(&ops[2], bits)?;
            let f = match inst.opcode {
                Opcode::CSEL => f_read,
                Opcode::CSINC => bin(BinOp::Add, f_read, Expr::c(1, bits), bits),
                Opcode::CSNEG => Expr::Un {
                    op: UnOp::Neg,
                    a: Box::new(f_read),
                    bits,
                },
                _ => Expr::Un {
                    op: UnOp::Not,
                    a: Box::new(f_read),
                    bits,
                },
            };
            let value = match cond_expr(cc) {
                Some(cond) => Expr::Select {
                    cond: Box::new(cond),
                    t: Box::new(t),
                    f: Box::new(f),
                    bits,
                },
                None => t,
            };
            write_dest(&ops[0], value)
        }
        // `nop` and `bti` decode as HINT here.
        Opcode::HINT | Opcode::PACIASP | Opcode::AUTIASP => Some(Vec::new()),
        _ => None,
    }
}
