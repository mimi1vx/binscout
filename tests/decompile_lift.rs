use binscout::decode::disasm::{Arch, disasm_range};
use binscout::engine::decompile::ir::{
    BinOp, CallTarget, Cond, Expr, FlagKind, LiftedInsn, Stmt, Var,
};
use binscout::engine::decompile::lift::lift_insn;

fn bytes_of(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn one(hex: &str) -> LiftedInsn {
    let bytes = bytes_of(hex);
    let insns = disasm_range(Arch::X86_64, &bytes, 0x1000, 1).expect("decodes");
    lift_insn(Arch::X86_64, &insns[0]).expect("x86_64 lifts")
}

fn reg(name: &str) -> Expr {
    Expr::reg(name, 64)
}

fn var(name: &str) -> Var {
    Var::reg(name, 64)
}

fn c(value: u64, bits: u16) -> Expr {
    Expr::c(value, bits)
}

fn trunc(bits: u16, a: Expr) -> Expr {
    Expr::Trunc {
        bits,
        a: Box::new(a),
    }
}

fn ext(signed: bool, bits: u16, a: Expr) -> Expr {
    Expr::Ext {
        signed,
        bits,
        a: Box::new(a),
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

fn assign(dst: &str, src: Expr) -> Stmt {
    Stmt::Assign { dst: var(dst), src }
}

fn flags_of(kind: FlagKind, a: Expr, b: Expr, bits: u16) -> Stmt {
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

fn cond_of(cc: Cond) -> Expr {
    Expr::CondOf {
        cc,
        flags: Box::new(Expr::Var(Var::Flags)),
    }
}

fn rsp_add(k: u64) -> Stmt {
    assign("rsp", bin(BinOp::Add, reg("rsp"), c(k, 64), 64))
}

fn rsp_sub(k: u64) -> Stmt {
    assign("rsp", bin(BinOp::Sub, reg("rsp"), c(k, 64), 64))
}

#[test]
fn mov_reg64() {
    // 4889d8: mov rax,rbx
    assert_eq!(one("4889d8").stmts, vec![assign("rax", reg("rbx"))]);
}

#[test]
fn mov_reg32_zero_extends() {
    // 89d8: mov eax,ebx (32-bit write zero-extends into rax)
    assert_eq!(
        one("89d8").stmts,
        vec![assign("rax", ext(false, 64, trunc(32, reg("rbx"))))]
    );
}

#[test]
fn mov_low_byte() {
    // 88d8: mov al,bl (8-bit write keeps the top 56 bits of rax)
    let value = bin(
        BinOp::Or,
        bin(BinOp::And, reg("rax"), c(!0xff_u64, 64), 64),
        ext(false, 64, trunc(8, reg("rbx"))),
        64,
    );
    assert_eq!(one("88d8").stmts, vec![assign("rax", value)]);
}

#[test]
fn mov_high_byte() {
    // 88dc: mov ah,bl (bits 8-15 of rax replaced)
    let value = bin(
        BinOp::Or,
        bin(BinOp::And, reg("rax"), c(!0xff00_u64, 64), 64),
        bin(
            BinOp::Shl,
            ext(false, 64, trunc(8, reg("rbx"))),
            c(8, 64),
            64,
        ),
        64,
    );
    assert_eq!(one("88dc").stmts, vec![assign("rax", value)]);
}

#[test]
fn mov_word() {
    // 6689d8: mov ax,bx (16-bit write keeps the top 48 bits of rax)
    let value = bin(
        BinOp::Or,
        bin(BinOp::And, reg("rax"), c(!0xffff_u64, 64), 64),
        ext(false, 64, trunc(16, reg("rbx"))),
        64,
    );
    assert_eq!(one("6689d8").stmts, vec![assign("rax", value)]);
}

#[test]
fn add_imm() {
    // 4883c003: add rax,3
    assert_eq!(
        one("4883c003").stmts,
        vec![
            flags_of(FlagKind::Add, reg("rax"), c(3, 64), 64),
            assign("rax", bin(BinOp::Add, reg("rax"), c(3, 64), 64)),
        ]
    );
}

#[test]
fn xor_same_register() {
    // 31c0: xor eax,eax. Zero form kept explicit (not folded to 0:64):
    // a 32-bit zero result zero-extended into rax.
    assert_eq!(
        one("31c0").stmts,
        vec![
            flags_of(FlagKind::Logic, c(0, 32), c(0, 32), 32),
            assign("rax", ext(false, 64, c(0, 32))),
        ]
    );
}

#[test]
fn cmp_regs() {
    // 4839d8: cmp rax,rbx
    assert_eq!(
        one("4839d8").stmts,
        vec![flags_of(FlagKind::Sub, reg("rax"), reg("rbx"), 64)]
    );
}

#[test]
fn jl_cbbranch() {
    // 7c02 at 0x1000: jl 0x1004, fallthrough 0x1002
    assert_eq!(
        one("7c02").stmts,
        vec![Stmt::CBranch {
            cond: cond_of(Cond::Slt),
            taken: 0x1004,
            fallthrough: 0x1002,
        }]
    );
}

#[test]
fn setl_al() {
    // 0f9cc0: setl al (8-bit write of the slt condition into al)
    let value = bin(
        BinOp::Or,
        bin(BinOp::And, reg("rax"), c(!0xff_u64, 64), 64),
        ext(false, 64, ext(false, 8, cond_of(Cond::Slt))),
        64,
    );
    assert_eq!(one("0f9cc0").stmts, vec![assign("rax", value)]);
}

#[test]
fn cmovl_rax_rbx() {
    // 480f4cc3: cmovl rax,rbx
    let value = Expr::Select {
        cond: Box::new(cond_of(Cond::Slt)),
        t: Box::new(reg("rbx")),
        f: Box::new(reg("rax")),
        bits: 64,
    };
    assert_eq!(one("480f4cc3").stmts, vec![assign("rax", value)]);
}

#[test]
fn lea_rsp_disp8() {
    // 488d442408: lea rax,[rsp+8]
    assert_eq!(
        one("488d442408").stmts,
        vec![assign("rax", bin(BinOp::Add, reg("rsp"), c(8, 64), 64))]
    );
}

#[test]
fn mov_load_rbp_neg8() {
    // 488b45f8: mov rax,[rbp-8]
    let addr = bin(BinOp::Sub, reg("rbp"), c(8, 64), 64);
    assert_eq!(
        one("488b45f8").stmts,
        vec![assign(
            "rax",
            Expr::Load {
                addr: Box::new(addr),
                bits: 64
            }
        )]
    );
}

#[test]
fn mov_store_rbp_neg8() {
    // 488945f8: mov [rbp-8],rax
    let addr = bin(BinOp::Sub, reg("rbp"), c(8, 64), 64);
    assert_eq!(
        one("488945f8").stmts,
        vec![Stmt::Store {
            addr,
            value: reg("rax"),
            bits: 64,
        }]
    );
}

#[test]
fn push_rax() {
    // 50: push rax
    assert_eq!(
        one("50").stmts,
        vec![
            rsp_sub(8),
            Stmt::Store {
                addr: reg("rsp"),
                value: reg("rax"),
                bits: 64,
            },
        ]
    );
}

#[test]
fn pop_rax() {
    // 58: pop rax
    assert_eq!(
        one("58").stmts,
        vec![
            assign(
                "rax",
                Expr::Load {
                    addr: Box::new(reg("rsp")),
                    bits: 64
                }
            ),
            rsp_add(8),
        ]
    );
}

#[test]
fn call_rel32() {
    // e800000000 at 0x1000: call 0x1005, pushed return address 0x1005
    assert_eq!(
        one("e800000000").stmts,
        vec![
            rsp_sub(8),
            Stmt::Store {
                addr: reg("rsp"),
                value: c(0x1005, 64),
                bits: 64,
            },
            Stmt::Call {
                target: CallTarget::Direct(0x1005),
                args: vec![],
                ret: None,
                clobbers: vec![],
            },
            rsp_add(8),
        ]
    );
}

#[test]
fn ret_plain() {
    // c3: ret
    assert_eq!(
        one("c3").stmts,
        vec![rsp_add(8), Stmt::Return { value: None }]
    );
}

#[test]
fn ret_imm16() {
    // c20800: ret 8 (8 bytes return address + 8 bytes argument cleanup)
    assert_eq!(
        one("c20800").stmts,
        vec![rsp_add(16), Stmt::Return { value: None }]
    );
}

#[test]
fn leave_insn() {
    // c9: leave (mov rsp,rbp; pop rbp)
    assert_eq!(
        one("c9").stmts,
        vec![
            assign("rsp", reg("rbp")),
            assign(
                "rbp",
                Expr::Load {
                    addr: Box::new(reg("rsp")),
                    bits: 64
                }
            ),
            rsp_add(8),
        ]
    );
}

#[test]
fn movsx_rax_bl() {
    // 480fbec3: movsx rax,bl
    assert_eq!(
        one("480fbec3").stmts,
        vec![assign("rax", ext(true, 64, trunc(8, reg("rbx"))))]
    );
}

#[test]
fn movzx_rax_bl() {
    // 480fb6c3: movzx rax,bl
    assert_eq!(
        one("480fb6c3").stmts,
        vec![assign("rax", ext(false, 64, trunc(8, reg("rbx"))))]
    );
}

#[test]
fn idiv_rbx() {
    // 48f7fb: idiv rbx (t0 = rax; rax = t0/rbx; rdx = t0%rbx)
    let temp = Expr::Var(Var::Temp { id: 0, bits: 64 });
    assert_eq!(
        one("48f7fb").stmts,
        vec![
            Stmt::Assign {
                dst: Var::Temp { id: 0, bits: 64 },
                src: reg("rax"),
            },
            assign("rax", bin(BinOp::SDiv, temp.clone(), reg("rbx"), 64)),
            assign("rdx", bin(BinOp::SRem, temp, reg("rbx"), 64)),
        ]
    );
}

#[test]
fn shl_rax_imm() {
    // 48c1e004: shl rax,4
    let shifted = bin(BinOp::Shl, reg("rax"), c(4, 8), 64);
    assert_eq!(
        one("48c1e004").stmts,
        vec![
            flags_of(FlagKind::Logic, shifted.clone(), c(0, 64), 64),
            assign("rax", shifted),
        ]
    );
}

#[test]
fn sar_rax_one() {
    // 48d1f8: sar rax,1
    let shifted = bin(BinOp::AShr, reg("rax"), c(1, 8), 64);
    assert_eq!(
        one("48d1f8").stmts,
        vec![
            flags_of(FlagKind::Logic, shifted.clone(), c(0, 64), 64),
            assign("rax", shifted),
        ]
    );
}

#[test]
fn cpuid_unlifted() {
    // 0fa2: cpuid
    let lifted = one("0fa2");
    assert!(lifted.is_unlifted());
    assert_eq!(
        lifted.stmts,
        vec![Stmt::Unlifted {
            mnem: "cpuid".to_owned()
        }]
    );
}

#[test]
fn arm32_not_lifted() {
    // 1e ff 2f e1: bx lr (ARM32)
    let insns = disasm_range(Arch::Arm32, &[0x1e, 0xff, 0x2f, 0xe1], 0, 1).expect("decodes");
    assert!(lift_insn(Arch::Arm32, &insns[0]).is_none());
}
