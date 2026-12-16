//! x86 instruction lifting via a second iced-x86 decode of the raw bytes.

use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};

use crate::decode::disasm::Insn;
use crate::engine::decompile::ir::{
    BinOp, CallTarget, Cond, Expr, FlagKind, LiftedInsn, Stmt, UnOp, Var,
};

/// Lift one x86 instruction (`bitness` 64) into semantic-IR statements.
pub(crate) fn lift_x86(bitness: u32, insn: &Insn) -> LiftedInsn {
    let unlifted = || LiftedInsn {
        addr: insn.addr,
        size: insn.size,
        stmts: vec![Stmt::Unlifted {
            mnem: insn.mnem.clone(),
        }],
    };
    let mut decoder = Decoder::with_ip(bitness, &insn.bytes, insn.addr, DecoderOptions::NONE);
    let instr = decoder.decode();
    if instr.is_invalid() || instr.mnemonic() == Mnemonic::INVALID {
        return unlifted();
    }
    match lift_instr(&instr, insn) {
        Some(stmts) => LiftedInsn {
            addr: insn.addr,
            size: insn.size,
            stmts,
        },
        None => unlifted(),
    }
}

fn full_var(reg: Register) -> Var {
    Var::Reg {
        name: format!("{:?}", reg.full_register()).to_lowercase(),
        bits: 64,
    }
}

fn full_expr(reg: Register) -> Expr {
    Expr::Var(full_var(reg))
}

fn reg_bits(reg: Register) -> u16 {
    u32::try_from(reg.size()).unwrap_or(0).saturating_mul(8) as u16
}

fn is_high_byte(reg: Register) -> bool {
    matches!(
        reg,
        Register::AH | Register::BH | Register::CH | Register::DH
    )
}

fn read_register(reg: Register) -> Option<Expr> {
    let full = full_expr(reg);
    match reg_bits(reg) {
        64 => Some(full),
        32 | 16 => Some(Expr::Trunc {
            bits: reg_bits(reg),
            a: Box::new(full),
        }),
        8 if is_high_byte(reg) => Some(Expr::Trunc {
            bits: 8,
            a: Box::new(Expr::Bin {
                op: BinOp::LShr,
                a: Box::new(full),
                b: Box::new(Expr::c(8, 64)),
                bits: 64,
            }),
        }),
        8 => Some(Expr::Trunc {
            bits: 8,
            a: Box::new(full),
        }),
        _ => None,
    }
}

/// Partial-register write of `value` (at `bits` width) into the 64-bit `full`.
fn partial_write(full: Var, bits: u16, high: bool, value: Expr) -> Stmt {
    let full_expr = Expr::Var(full.clone());
    let src = match bits {
        64 => value,
        32 => Expr::Ext {
            signed: false,
            bits: 64,
            a: Box::new(value),
        },
        16 => {
            let masked = Expr::Bin {
                op: BinOp::And,
                a: Box::new(full_expr),
                b: Box::new(Expr::c(!0xffff_u64, 64)),
                bits: 64,
            };
            let ext = Expr::Ext {
                signed: false,
                bits: 64,
                a: Box::new(value),
            };
            Expr::Bin {
                op: BinOp::Or,
                a: Box::new(masked),
                b: Box::new(ext),
                bits: 64,
            }
        }
        8 if high => {
            let masked = Expr::Bin {
                op: BinOp::And,
                a: Box::new(full_expr),
                b: Box::new(Expr::c(!0xff00_u64, 64)),
                bits: 64,
            };
            let shifted = Expr::Bin {
                op: BinOp::Shl,
                a: Box::new(Expr::Ext {
                    signed: false,
                    bits: 64,
                    a: Box::new(value),
                }),
                b: Box::new(Expr::c(8, 64)),
                bits: 64,
            };
            Expr::Bin {
                op: BinOp::Or,
                a: Box::new(masked),
                b: Box::new(shifted),
                bits: 64,
            }
        }
        _ => {
            let masked = Expr::Bin {
                op: BinOp::And,
                a: Box::new(full_expr),
                b: Box::new(Expr::c(!0xff_u64, 64)),
                bits: 64,
            };
            let ext = Expr::Ext {
                signed: false,
                bits: 64,
                a: Box::new(value),
            };
            Expr::Bin {
                op: BinOp::Or,
                a: Box::new(masked),
                b: Box::new(ext),
                bits: 64,
            }
        }
    };
    Stmt::Assign { dst: full, src }
}

fn write_register(reg: Register, value: Expr) -> Option<Stmt> {
    let bits = reg_bits(reg);
    if !matches!(bits, 8 | 16 | 32 | 64) {
        return None;
    }
    Some(partial_write(full_var(reg), bits, is_high_byte(reg), value))
}

fn mem_bits(instr: &Instruction) -> u16 {
    u32::try_from(instr.memory_size().size())
        .unwrap_or(0)
        .saturating_mul(8) as u16
}

/// Signed memory displacement, sign-extended per its encoded size.
fn signed_disp(instr: &Instruction) -> i64 {
    let base = instr.memory_base();
    let index = instr.memory_index();
    if base == Register::None && index == Register::None {
        return instr.memory_displacement64() as i64;
    }
    match instr.memory_displ_size() {
        0 => 0,
        1 => i64::from(instr.memory_displacement64() as u8 as i8),
        2 => i64::from(instr.memory_displacement64() as u16 as i16),
        4 => i64::from(instr.memory_displacement32() as i32),
        _ => instr.memory_displacement64() as i64,
    }
}

fn addr_expr(instr: &Instruction) -> Expr {
    if instr.is_ip_rel_memory_operand() {
        return Expr::c(instr.ip_rel_memory_address(), 64);
    }
    let mut acc: Option<Expr> = None;
    let base = instr.memory_base();
    if base != Register::None {
        acc = Some(full_expr(base));
    }
    let index = instr.memory_index();
    if index != Register::None {
        let idx = full_expr(index);
        let scale = instr.memory_index_scale();
        let term = if scale > 1 {
            Expr::Bin {
                op: BinOp::Mul,
                a: Box::new(idx),
                b: Box::new(Expr::c(u64::from(scale), 64)),
                bits: 64,
            }
        } else {
            idx
        };
        acc = Some(match acc {
            None => term,
            Some(a) => Expr::Bin {
                op: BinOp::Add,
                a: Box::new(a),
                b: Box::new(term),
                bits: 64,
            },
        });
    }
    let disp = signed_disp(instr);
    if disp != 0 || acc.is_none() {
        if disp < 0 {
            acc = Some(match acc {
                None => Expr::c(disp as u64, 64),
                Some(a) => Expr::Bin {
                    op: BinOp::Sub,
                    a: Box::new(a),
                    b: Box::new(Expr::c(disp.unsigned_abs(), 64)),
                    bits: 64,
                },
            });
        } else {
            let term = Expr::c(disp as u64, 64);
            acc = Some(match acc {
                None => term,
                Some(a) => Expr::Bin {
                    op: BinOp::Add,
                    a: Box::new(a),
                    b: Box::new(term),
                    bits: 64,
                },
            });
        }
    }
    acc.unwrap_or_else(|| Expr::c(0, 64))
}

fn op_width(instr: &Instruction, op: u32) -> u16 {
    match instr.op_kind(op) {
        OpKind::Register => reg_bits(instr.op_register(op)),
        OpKind::Memory => {
            let bits = mem_bits(instr);
            if bits == 0 { 64 } else { bits }
        }
        _ => 64,
    }
}

fn read_op(instr: &Instruction, op: u32, width: u16) -> Option<Expr> {
    match instr.op_kind(op) {
        OpKind::Register => read_register(instr.op_register(op)),
        OpKind::Memory => {
            let bits = mem_bits(instr);
            let bits = if bits == 0 { width } else { bits };
            Some(Expr::Load {
                addr: Box::new(addr_expr(instr)),
                bits,
            })
        }
        OpKind::Immediate8
        | OpKind::Immediate8_2nd
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Some(Expr::c(instr.immediate(op), width)),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Some(Expr::c(instr.near_branch_target(), 64))
        }
        _ => None,
    }
}

fn write_op(instr: &Instruction, op: u32, value: Expr) -> Option<Stmt> {
    match instr.op_kind(op) {
        OpKind::Register => write_register(instr.op_register(op), value),
        OpKind::Memory => {
            let bits = mem_bits(instr);
            let bits = if bits == 0 { value.bits() } else { bits };
            Some(Stmt::Store {
                addr: addr_expr(instr),
                value,
                bits,
            })
        }
        _ => None,
    }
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

fn rsp_var() -> Var {
    Var::reg("rsp", 64)
}

fn rsp_expr() -> Expr {
    Expr::reg("rsp", 64)
}

fn rsp_add(k: u64) -> Stmt {
    Stmt::Assign {
        dst: rsp_var(),
        src: Expr::Bin {
            op: BinOp::Add,
            a: Box::new(rsp_expr()),
            b: Box::new(Expr::c(k, 64)),
            bits: 64,
        },
    }
}

fn rsp_sub(k: u64) -> Stmt {
    Stmt::Assign {
        dst: rsp_var(),
        src: Expr::Bin {
            op: BinOp::Sub,
            a: Box::new(rsp_expr()),
            b: Box::new(Expr::c(k, 64)),
            bits: 64,
        },
    }
}

fn cond_of(instr: &Instruction) -> Option<Expr> {
    let cc = match instr.condition_code() {
        ConditionCode::e => Cond::Eq,
        ConditionCode::ne => Cond::Ne,
        ConditionCode::b => Cond::Ult,
        ConditionCode::ae => Cond::Uge,
        ConditionCode::be => Cond::Ule,
        ConditionCode::a => Cond::Ugt,
        ConditionCode::s => Cond::Neg,
        ConditionCode::ns => Cond::Pos,
        ConditionCode::p => Cond::Parity,
        ConditionCode::np => Cond::NoParity,
        ConditionCode::l => Cond::Slt,
        ConditionCode::ge => Cond::Sge,
        ConditionCode::le => Cond::Sle,
        ConditionCode::g => Cond::Sgt,
        ConditionCode::o => Cond::Ovf,
        ConditionCode::no => Cond::NoOvf,
        ConditionCode::None => return None,
    };
    Some(Expr::CondOf {
        cc,
        flags: Box::new(Expr::Var(Var::Flags)),
    })
}

fn bin(op: BinOp, a: Expr, b: Expr, bits: u16) -> Expr {
    Expr::Bin {
        op,
        a: Box::new(a),
        b: Box::new(b),
        bits,
    }
}

fn same_register(instr: &Instruction) -> bool {
    instr.op_count() >= 2
        && instr.op_kind(0) == OpKind::Register
        && instr.op_kind(1) == OpKind::Register
        && instr.op_register(0) == instr.op_register(1)
}

fn arith(instr: &Instruction, op: BinOp, kind: FlagKind) -> Option<Vec<Stmt>> {
    let width = op_width(instr, 0);
    let dst_old = read_op(instr, 0, width)?;
    let src = read_op(instr, 1, width)?;
    // Keep xor r,r as an explicit zero so the idiom stays visible downstream.
    if op == BinOp::Xor && same_register(instr) {
        let zero = Expr::c(0, width);
        return Some(vec![
            flags_stmt(FlagKind::Logic, Expr::c(0, width), Expr::c(0, width), width),
            write_op(instr, 0, zero)?,
        ]);
    }
    let flags = flags_stmt(kind, dst_old.clone(), src.clone(), width);
    let result = bin(op, dst_old, src, width);
    Some(vec![flags, write_op(instr, 0, result)?])
}

fn lift_instr(instr: &Instruction, insn: &Insn) -> Option<Vec<Stmt>> {
    if instr.flow_control() == FlowControl::ConditionalBranch {
        return Some(vec![Stmt::CBranch {
            cond: cond_of(instr)?,
            taken: instr.near_branch_target(),
            fallthrough: insn.addr.wrapping_add(u64::from(insn.size)),
        }]);
    }
    match instr.mnemonic() {
        Mnemonic::Mov => {
            let width = op_width(instr, 0);
            let src = read_op(instr, 1, width)?;
            Some(vec![write_op(instr, 0, src)?])
        }
        Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
            let signed = instr.mnemonic() != Mnemonic::Movzx;
            let dst_bits = op_width(instr, 0);
            let src = read_op(instr, 1, op_width(instr, 1))?;
            let value = Expr::Ext {
                signed,
                bits: dst_bits,
                a: Box::new(src),
            };
            Some(vec![write_op(instr, 0, value)?])
        }
        Mnemonic::Lea => {
            if instr.op_kind(0) != OpKind::Register || instr.op_kind(1) != OpKind::Memory {
                return None;
            }
            let dst_bits = reg_bits(instr.op_register(0));
            if !matches!(dst_bits, 16 | 32 | 64) {
                return None;
            }
            let addr = addr_expr(instr);
            let value = if dst_bits == 64 {
                addr
            } else {
                Expr::Trunc {
                    bits: dst_bits,
                    a: Box::new(addr),
                }
            };
            Some(vec![write_op(instr, 0, value)?])
        }
        Mnemonic::Add => arith(instr, BinOp::Add, FlagKind::Add),
        Mnemonic::Sub => arith(instr, BinOp::Sub, FlagKind::Sub),
        Mnemonic::And => arith(instr, BinOp::And, FlagKind::Logic),
        Mnemonic::Or => arith(instr, BinOp::Or, FlagKind::Logic),
        Mnemonic::Xor => arith(instr, BinOp::Xor, FlagKind::Logic),
        Mnemonic::Cmp => {
            let width = op_width(instr, 0);
            let a = read_op(instr, 0, width)?;
            let b = read_op(instr, 1, width)?;
            Some(vec![flags_stmt(FlagKind::Sub, a, b, width)])
        }
        Mnemonic::Test => {
            let width = op_width(instr, 0);
            let a = read_op(instr, 0, width)?;
            let b = read_op(instr, 1, width)?;
            Some(vec![flags_stmt(FlagKind::And, a, b, width)])
        }
        Mnemonic::Inc | Mnemonic::Dec => {
            // CF preservation is not modelled.
            let (op, kind) = if instr.mnemonic() == Mnemonic::Inc {
                (BinOp::Add, FlagKind::Add)
            } else {
                (BinOp::Sub, FlagKind::Sub)
            };
            let width = op_width(instr, 0);
            let a = read_op(instr, 0, width)?;
            let one = Expr::c(1, width);
            let flags = flags_stmt(kind, a.clone(), one.clone(), width);
            let result = bin(op, a, one, width);
            Some(vec![flags, write_op(instr, 0, result)?])
        }
        Mnemonic::Neg => {
            let width = op_width(instr, 0);
            let a = read_op(instr, 0, width)?;
            let flags = flags_stmt(FlagKind::Sub, Expr::c(0, width), a.clone(), width);
            let value = Expr::Un {
                op: UnOp::Neg,
                a: Box::new(a),
                bits: width,
            };
            Some(vec![flags, write_op(instr, 0, value)?])
        }
        Mnemonic::Not => {
            let width = op_width(instr, 0);
            let a = read_op(instr, 0, width)?;
            let value = Expr::Un {
                op: UnOp::Not,
                a: Box::new(a),
                bits: width,
            };
            Some(vec![write_op(instr, 0, value)?])
        }
        Mnemonic::Imul => {
            let width = op_width(instr, 0);
            let (a, b) = match instr.op_count() {
                2 => (read_op(instr, 0, width)?, read_op(instr, 1, width)?),
                3 => (read_op(instr, 1, width)?, read_op(instr, 2, width)?),
                _ => return None,
            };
            let value = bin(BinOp::Mul, a, b, width);
            Some(vec![write_op(instr, 0, value)?])
        }
        Mnemonic::Div | Mnemonic::Idiv => {
            if instr.op_count() != 1 {
                return None;
            }
            let signed = instr.mnemonic() == Mnemonic::Idiv;
            let width = op_width(instr, 0);
            let src = read_op(instr, 0, width)?;
            let temp = Var::Temp { id: 0, bits: width };
            let rax_read = match width {
                64 => full_expr(Register::RAX),
                32 | 16 | 8 => read_register(match width {
                    32 => Register::EAX,
                    16 => Register::AX,
                    _ => Register::AL,
                })?,
                _ => return None,
            };
            let temp_expr = Expr::Var(temp.clone());
            let (div_op, rem_op) = if signed {
                (BinOp::SDiv, BinOp::SRem)
            } else {
                (BinOp::UDiv, BinOp::URem)
            };
            Some(vec![
                Stmt::Assign {
                    dst: temp,
                    src: rax_read,
                },
                partial_write(
                    Var::reg("rax", 64),
                    width,
                    false,
                    bin(div_op, temp_expr.clone(), src.clone(), width),
                ),
                partial_write(
                    Var::reg("rdx", 64),
                    width,
                    false,
                    bin(rem_op, temp_expr, src, width),
                ),
            ])
        }
        Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar => {
            if instr.op_count() != 2 {
                return None;
            }
            let shift = match instr.mnemonic() {
                Mnemonic::Shl => BinOp::Shl,
                Mnemonic::Shr => BinOp::LShr,
                _ => BinOp::AShr,
            };
            let width = op_width(instr, 0);
            let dst_old = read_op(instr, 0, width)?;
            let count = match instr.op_kind(1) {
                OpKind::Register => read_op(instr, 1, 8)?,
                OpKind::Immediate8 => Expr::c(instr.immediate(1), 8),
                _ => return None,
            };
            let result = bin(shift, dst_old, count, width);
            let write = write_op(instr, 0, result.clone())?;
            let flags = flags_stmt(FlagKind::Logic, result, Expr::c(0, width), width);
            Some(vec![write, flags])
        }
        Mnemonic::Seto
        | Mnemonic::Setno
        | Mnemonic::Setb
        | Mnemonic::Setae
        | Mnemonic::Sete
        | Mnemonic::Setne
        | Mnemonic::Setbe
        | Mnemonic::Seta
        | Mnemonic::Sets
        | Mnemonic::Setns
        | Mnemonic::Setp
        | Mnemonic::Setnp
        | Mnemonic::Setl
        | Mnemonic::Setge
        | Mnemonic::Setle
        | Mnemonic::Setg => {
            let value = Expr::Ext {
                signed: false,
                bits: 8,
                a: Box::new(cond_of(instr)?),
            };
            Some(vec![write_op(instr, 0, value)?])
        }
        Mnemonic::Cmovo
        | Mnemonic::Cmovno
        | Mnemonic::Cmovb
        | Mnemonic::Cmovae
        | Mnemonic::Cmove
        | Mnemonic::Cmovne
        | Mnemonic::Cmovbe
        | Mnemonic::Cmova
        | Mnemonic::Cmovs
        | Mnemonic::Cmovns
        | Mnemonic::Cmovp
        | Mnemonic::Cmovnp
        | Mnemonic::Cmovl
        | Mnemonic::Cmovge
        | Mnemonic::Cmovle
        | Mnemonic::Cmovg => {
            let width = op_width(instr, 0);
            let dst_old = read_op(instr, 0, width)?;
            let src = read_op(instr, 1, width)?;
            let value = Expr::Select {
                cond: Box::new(cond_of(instr)?),
                t: Box::new(src),
                f: Box::new(dst_old),
                bits: width,
            };
            Some(vec![write_op(instr, 0, value)?])
        }
        Mnemonic::Push => {
            let value = read_op(instr, 0, 64)?;
            let value = if value.bits() == 64 {
                value
            } else {
                Expr::Ext {
                    signed: false,
                    bits: 64,
                    a: Box::new(value),
                }
            };
            Some(vec![
                rsp_sub(8),
                Stmt::Store {
                    addr: rsp_expr(),
                    value,
                    bits: 64,
                },
            ])
        }
        Mnemonic::Pop => {
            let width = op_width(instr, 0);
            let load = Expr::Load {
                addr: Box::new(rsp_expr()),
                bits: 64,
            };
            let value = if width == 64 {
                load
            } else {
                Expr::Trunc {
                    bits: width,
                    a: Box::new(load),
                }
            };
            Some(vec![write_op(instr, 0, value)?, rsp_add(8)])
        }
        Mnemonic::Call => {
            let target = match instr.op_kind(0) {
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                    CallTarget::Direct(instr.near_branch_target())
                }
                _ => CallTarget::Indirect(read_op(instr, 0, 64)?),
            };
            // Push then pop back so rsp stays balanced across the call.
            Some(vec![
                rsp_sub(8),
                Stmt::Store {
                    addr: rsp_expr(),
                    value: Expr::c(insn.addr.wrapping_add(u64::from(insn.size)), 64),
                    bits: 64,
                },
                Stmt::Call {
                    target,
                    args: vec![],
                    ret: None,
                    clobbers: vec![],
                },
                rsp_add(8),
            ])
        }
        Mnemonic::Jmp => match instr.op_kind(0) {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                Some(vec![Stmt::Branch {
                    target: instr.near_branch_target(),
                }])
            }
            _ => Some(vec![Stmt::IndirectJump {
                addr: read_op(instr, 0, 64)?,
            }]),
        },
        Mnemonic::Ret => {
            let extra = if instr.op_count() == 0 {
                0
            } else {
                instr.immediate(0)
            };
            Some(vec![rsp_add(8 + extra), Stmt::Return { value: None }])
        }
        Mnemonic::Leave => Some(vec![
            Stmt::Assign {
                dst: rsp_var(),
                src: Expr::reg("rbp", 64),
            },
            Stmt::Assign {
                dst: Var::reg("rbp", 64),
                src: Expr::Load {
                    addr: Box::new(rsp_expr()),
                    bits: 64,
                },
            },
            rsp_add(8),
        ]),
        Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Int3 => Some(vec![]),
        _ => None,
    }
}
