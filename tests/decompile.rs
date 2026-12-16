mod common;

use binscout::decode::disasm::Arch;
use binscout::engine::analysis::analyze_raw;
use binscout::engine::decompile::abi::{CallConv, annotate_calls, default_conv};
use binscout::engine::decompile::emit::Decompiled;
use binscout::engine::decompile::frame::{Frame, recover_frame};
use binscout::engine::decompile::func::{LiftedFunc, lift_function};
use binscout::engine::decompile::ir::{CallTarget, Cond, Expr, LiftedInsn, Stmt, Var};
use binscout::engine::decompile::protos::{Proto, builtin, normalize, parse_proto};
use binscout::engine::decompile::simplify::simplify;
use binscout::engine::decompile::ssa::{SsaFunc, build_ssa};
use binscout::engine::decompile::types::CType;
use binscout::engine::decompile::{
    Budget, BudgetExceeded, DecompileStatus, Limits, Resource, Stage, decompile_function,
};
use binscout::format::loader::BinaryFormat;
use std::collections::{BTreeMap, BTreeSet};

fn bytes_of(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn lifted(hex: &str, base: u64) -> LiftedFunc {
    let bytes = bytes_of(hex);
    let analysis = analyze_raw(&bytes, base, Arch::X86_64, Some(base)).expect("analyzes");
    let func = analysis.functions.get(&base).expect("entry function");
    let mut budget = Budget::new(Limits::default());
    lift_function(Arch::X86_64, func, &mut budget)
        .expect("within budget")
        .expect("x86_64 lifts")
}

fn lifted_frame(hex: &str, base: u64) -> (LiftedFunc, Frame) {
    let mut func = lifted(hex, base);
    let mut budget = Budget::new(Limits::default());
    let frame = recover_frame(&mut func, &mut budget, &|_| None).expect("within budget");
    (func, frame)
}

fn insn_at(func: &LiftedFunc, addr: u64) -> &LiftedInsn {
    func.blocks
        .values()
        .flat_map(|block| &block.insns)
        .find(|insn| insn.addr == addr)
        .expect("instruction present")
}

const FRAME_HEX: &str = "554889e54883ec20c745fc050000008b45fcc9c3";

#[test]
fn frame_prologue_locals() {
    let (func, frame) = lifted_frame(FRAME_HEX, 0x1000);
    assert!(frame.consistent);
    // push rbp lands at entry-8; sub rsp,0x20 then [rbp-4] is entry-12.
    assert_eq!(frame.slots[&-8], 64);
    assert_eq!(frame.slots[&-12], 32);
    assert_eq!(
        insn_at(&func, 0x1008).stmts,
        [Stmt::Assign {
            dst: Var::Stack { off: -12, bits: 32 },
            src: Expr::Const { value: 5, bits: 32 },
        }]
    );
    assert_eq!(
        insn_at(&func, 0x100f).stmts,
        [Stmt::Assign {
            dst: Var::reg("rax", 64),
            src: Expr::Ext {
                signed: false,
                bits: 64,
                a: Box::new(Expr::Var(Var::Stack { off: -12, bits: 32 })),
            },
        }]
    );
}

#[test]
fn frame_unknown_sp_write() {
    let (_func, frame) = lifted_frame("4889c4c3", 0x1000);
    assert!(!frame.consistent);
    assert!(frame.slots.is_empty());
}

#[test]
fn frame_overlap_guard() {
    let (func, frame) = lifted_frame("50894c24048b44240459c3", 0x1000);
    // push rax at -8 (64-bit) covers the later [rsp+4] 32-bit slot at -4.
    assert_eq!(frame.slots[&-8], 64);
    assert_eq!(frame.slots[&-4], 32);
    let store = &insn_at(&func, 0x1001).stmts;
    assert_eq!(store.len(), 2);
    assert_eq!(
        store[1],
        Stmt::Assign {
            dst: Var::Stack { off: -8, bits: 64 },
            src: Expr::Intrinsic {
                name: "stack_overlap".to_owned(),
                args: vec![
                    Expr::Var(Var::Stack { off: -8, bits: 64 }),
                    Expr::Var(Var::Stack { off: -4, bits: 32 }),
                ],
                bits: 64,
            },
        }
    );
    assert_eq!(
        insn_at(&func, 0x1005).stmts,
        [Stmt::Assign {
            dst: Var::reg("rax", 64),
            src: Expr::Ext {
                signed: false,
                bits: 64,
                a: Box::new(Expr::Var(Var::Stack { off: -4, bits: 32 })),
            },
        }]
    );
}

#[test]
fn lift_unsupported_arch() {
    let analysis =
        analyze_raw(&[0x1e, 0xff, 0x2f, 0xe1], 0, Arch::Arm32, Some(0)).expect("analyzes");
    let func = analysis.functions.get(&0).expect("entry function");
    let mut budget = Budget::new(Limits::default());
    assert_eq!(lift_function(Arch::Arm32, func, &mut budget), Ok(None));
}

#[test]
fn lift_budget() {
    let bytes = bytes_of(FRAME_HEX);
    let analysis = analyze_raw(&bytes, 0x1000, Arch::X86_64, Some(0x1000)).expect("analyzes");
    let func = analysis.functions.get(&0x1000).expect("entry function");
    let limits = Limits {
        max_insns: 2,
        ..Limits::default()
    };
    let mut budget = Budget::new(limits);
    assert_eq!(
        lift_function(Arch::X86_64, func, &mut budget),
        Err(BudgetExceeded {
            stage: Stage::Lift,
            resource: Resource::Insns,
            limit: 2,
        })
    );
}

const CALL_HEX: &str = "bf01000000be02000000e805000000c3cccccccc31c0c3";

fn annotated_call(conv: CallConv) -> LiftedFunc {
    let (mut func, _frame) = lifted_frame(CALL_HEX, 0x1000);
    annotate_calls(&mut func, conv, &|_| None);
    func
}

fn call_stmts(func: &LiftedFunc) -> Vec<&Stmt> {
    func.blocks
        .values()
        .flat_map(|block| &block.insns)
        .flat_map(|insn| &insn.stmts)
        .filter(|stmt| matches!(stmt, Stmt::Call { .. }))
        .collect()
}

#[test]
fn default_conv_table() {
    assert_eq!(
        default_conv(Arch::X86_64, BinaryFormat::Pe),
        CallConv::Win64
    );
    assert_eq!(
        default_conv(Arch::X86_64, BinaryFormat::Elf),
        CallConv::SysV64
    );
    assert_eq!(
        default_conv(Arch::X86_64, BinaryFormat::MachO),
        CallConv::SysV64
    );
    assert_eq!(
        default_conv(Arch::X86_32, BinaryFormat::Pe),
        CallConv::Cdecl32
    );
    assert_eq!(
        default_conv(Arch::Aarch64, BinaryFormat::MachO),
        CallConv::Aapcs64
    );
}

#[test]
fn annotate_sysv_call() {
    let func = annotated_call(CallConv::SysV64);
    let calls = call_stmts(&func);
    assert_eq!(calls.len(), 1);
    let Stmt::Call {
        target,
        args,
        ret,
        clobbers,
    } = calls[0]
    else {
        panic!("single call");
    };
    assert_eq!(*target, CallTarget::Direct(0x1014));
    assert_eq!(args.len(), 6);
    assert_eq!(args[0], Expr::Var(Var::reg("rdi", 64)));
    assert_eq!(args[1], Expr::Var(Var::reg("rsi", 64)));
    assert_eq!(*ret, Some(Var::reg("rax", 64)));
    assert!(!clobbers.contains(&Var::reg("rax", 64)));
    assert!(clobbers.contains(&Var::reg("r11", 64)));
    assert!(clobbers.contains(&Var::Flags));
}

#[test]
fn annotate_win64_call() {
    let func = annotated_call(CallConv::Win64);
    let calls = call_stmts(&func);
    assert_eq!(calls.len(), 1);
    let Stmt::Call { args, .. } = calls[0] else {
        panic!("single call");
    };
    assert_eq!(
        *args,
        [
            Expr::Var(Var::reg("rcx", 64)),
            Expr::Var(Var::reg("rdx", 64)),
            Expr::Var(Var::reg("r8", 64)),
            Expr::Var(Var::reg("r9", 64)),
        ]
    );
}

#[test]
fn lift_unlifted_listed() {
    let func = lifted("0fa2c3", 0x1000);
    assert_eq!(func.unlifted, [(0x1000, "cpuid".to_owned())]);
}

fn ssa_of(hex: &str, base: u64) -> SsaFunc {
    let (mut func, _frame) = lifted_frame(hex, base);
    annotate_calls(&mut func, CallConv::SysV64, &|_| None);
    let mut budget = Budget::new(Limits::default());
    build_ssa(func, CallConv::SysV64, &mut budget).expect("within budget")
}

/// Base of a phi dst, unwrapping its SSA version.
fn phi_base(stmt: &Stmt) -> Var {
    let Stmt::Phi { dst, .. } = stmt else {
        panic!("phi statement");
    };
    match dst {
        Var::Ssa { base, .. } => (**base).clone(),
        other => other.clone(),
    }
}

const DIAMOND_HEX: &str = "31c083ff007407b801000000eb05b802000000c3";
const LOOP_HEX: &str = "31c0ffc083f8037cf9c3";

#[test]
fn ssa_diamond_single_phi() {
    // xor eax,eax; cmp edi,0; je +7 -> mov eax,2; mov eax,1; jmp -> ret.
    let func = ssa_of(DIAMOND_HEX, 0x2000);
    let starts: BTreeSet<u64> = func.blocks.keys().copied().collect();
    assert_eq!(starts, BTreeSet::from([0x2000, 0x2007, 0x200e, 0x2013]));
    assert_eq!(func.idom[&0x2013], 0x2000);
    assert!(!func.idom.contains_key(&0x2000));

    let join = &func.blocks[&0x2013];
    assert_eq!(join.phis.len(), 1);
    assert_eq!(phi_base(&join.phis[0]), Var::reg("rax", 64));
    let Stmt::Phi { args, .. } = &join.phis[0] else {
        panic!("phi statement");
    };
    let arg_preds: BTreeSet<u64> = args.iter().map(|(pred, _)| *pred).collect();
    assert_eq!(arg_preds, BTreeSet::from([0x2007, 0x200e]));
    for (_, var) in args {
        let Var::Ssa { base, .. } = var else {
            panic!("SSA phi arg, got {var:?}");
        };
        assert_eq!(**base, Var::reg("rax", 64));
    }
    for (start, block) in &func.blocks {
        if *start != 0x2013 {
            assert!(block.phis.is_empty(), "phis in {start:#x}");
        }
    }
}

#[test]
fn ssa_loop_phis() {
    // xor eax,eax; inc eax; cmp eax,3; jl back to inc; ret.
    let func = ssa_of(LOOP_HEX, 0x1000);
    let bases: BTreeSet<Var> = func.blocks[&0x1002].phis.iter().map(phi_base).collect();
    assert_eq!(bases, BTreeSet::from([Var::reg("rax", 64), Var::Flags]));
    assert!(!bases.contains(&Var::reg("rsp", 64)));
    assert!(func.blocks[&0x1000].phis.is_empty());
    assert!(func.blocks[&0x1009].phis.is_empty());
}

fn expr_uses(expr: &Expr, uses: &mut Vec<Var>) {
    match expr {
        Expr::Var(var) => uses.push(var.clone()),
        Expr::Const { .. } => {}
        Expr::Load { addr, .. } => expr_uses(addr, uses),
        Expr::Un { a, .. } | Expr::Ext { a, .. } | Expr::Trunc { a, .. } => expr_uses(a, uses),
        Expr::Bin { a, b, .. } | Expr::Cmp { a, b, .. } | Expr::FlagsOf { a, b, .. } => {
            expr_uses(a, uses);
            expr_uses(b, uses);
        }
        Expr::CondOf { flags, .. } => expr_uses(flags, uses),
        Expr::Select { cond, t, f, .. } => {
            expr_uses(cond, uses);
            expr_uses(t, uses);
            expr_uses(f, uses);
        }
        Expr::Intrinsic { args, .. } => {
            for arg in args {
                expr_uses(arg, uses);
            }
        }
    }
}

fn assert_uses_defined(func: &SsaFunc) {
    let mut defined: BTreeMap<Var, usize> = BTreeMap::new();
    let mut uses: Vec<Var> = Vec::new();
    let record = |var: &Var, defined: &mut BTreeMap<Var, usize>| {
        *defined.entry(var.clone()).or_insert(0) += 1;
    };
    for block in func.blocks.values() {
        for stmt in &block.phis {
            let Stmt::Phi { dst, args } = stmt else {
                panic!("phis hold only phis");
            };
            record(dst, &mut defined);
            for (_, var) in args {
                uses.push(var.clone());
            }
        }
        for insn in &block.insns {
            for stmt in &insn.stmts {
                match stmt {
                    Stmt::Assign { dst, src } => {
                        record(dst, &mut defined);
                        expr_uses(src, &mut uses);
                    }
                    Stmt::Store { addr, value, .. } => {
                        expr_uses(addr, &mut uses);
                        expr_uses(value, &mut uses);
                    }
                    Stmt::Call {
                        target,
                        args,
                        ret,
                        clobbers,
                    } => {
                        if let CallTarget::Indirect(expr) = target {
                            expr_uses(expr, &mut uses);
                        }
                        for arg in args {
                            expr_uses(arg, &mut uses);
                        }
                        if let Some(ret) = ret {
                            record(ret, &mut defined);
                        }
                        for clobber in clobbers {
                            record(clobber, &mut defined);
                        }
                    }
                    Stmt::CBranch { cond, .. } => expr_uses(cond, &mut uses),
                    Stmt::IndirectJump { addr } => expr_uses(addr, &mut uses),
                    Stmt::Return { value } => {
                        if let Some(value) = value {
                            expr_uses(value, &mut uses);
                        }
                    }
                    Stmt::Branch { .. } | Stmt::Phi { .. } | Stmt::Unlifted { .. } => {}
                }
            }
        }
    }
    for var in &uses {
        let Var::Ssa { version, .. } = var else {
            panic!("use is not SSA-versioned: {var:?}");
        };
        if *version != 0 {
            assert_eq!(
                defined.get(var),
                Some(&1),
                "use {var:?} defined exactly once",
            );
        }
    }
}

#[test]
fn ssa_uses_are_defined() {
    // Diamond merges rax from both arms; loop merges rax/flags on the
    // back edge; the call's ret/clobbers define most caller-saved regs.
    assert_uses_defined(&ssa_of(DIAMOND_HEX, 0x2000));
    assert_uses_defined(&ssa_of(LOOP_HEX, 0x1000));
    assert_uses_defined(&ssa_of(CALL_HEX, 0x1000));
}

#[test]
fn ssa_return_value() {
    // The join phi is the only rax reaching ret in the diamond.
    let func = ssa_of(DIAMOND_HEX, 0x2000);
    let join = &func.blocks[&0x2013];
    let Stmt::Phi { dst, .. } = &join.phis[0] else {
        panic!("phi statement");
    };
    let returns: Vec<&Stmt> = join
        .insns
        .iter()
        .flat_map(|insn| &insn.stmts)
        .filter(|stmt| matches!(stmt, Stmt::Return { .. }))
        .collect();
    assert_eq!(returns.len(), 1);
    let Stmt::Return { value } = returns[0] else {
        panic!("return statement");
    };
    assert_eq!(*value, Some(Expr::Var(dst.clone())));
}

fn simplified(hex: &str, base: u64) -> SsaFunc {
    let mut func = ssa_of(hex, base);
    let mut budget = Budget::new(Limits::default());
    simplify(&mut func, &mut budget, &BTreeMap::new()).expect("within budget");
    func
}

fn ssa_reg(name: &str, bits: u16, version: u32) -> Var {
    Var::Ssa {
        base: Box::new(Var::reg(name, bits)),
        version,
    }
}

fn base_of(var: &Var) -> Var {
    match var {
        Var::Ssa { base, .. } => (**base).clone(),
        other => other.clone(),
    }
}

fn all_stmts(func: &SsaFunc) -> Vec<&Stmt> {
    func.blocks
        .values()
        .flat_map(|block| {
            block
                .phis
                .iter()
                .chain(block.insns.iter().flat_map(|insn| &insn.stmts))
        })
        .collect()
}

fn cbranch_cond(func: &SsaFunc) -> Expr {
    let conds: Vec<&Expr> = all_stmts(func)
        .iter()
        .filter_map(|stmt| match stmt {
            Stmt::CBranch { cond, .. } => Some(cond),
            _ => None,
        })
        .collect();
    assert_eq!(conds.len(), 1);
    conds[0].clone()
}

fn has_flags_assign(func: &SsaFunc) -> bool {
    all_stmts(func)
        .iter()
        .any(|stmt| matches!(stmt, Stmt::Assign { dst, .. } if base_of(dst) == Var::Flags))
}

#[test]
fn simplify_straight_return_3() {
    // mov eax,1; add eax,2; ret — the 32-bit add of 1 and 2 folds to 3.
    let func = simplified("b80100000083c002c3", 0x1000);
    let non_rsp: Vec<&Stmt> = all_stmts(&func)
        .into_iter()
        .filter(
            |stmt| !matches!(stmt, Stmt::Assign { dst, .. } if base_of(dst) == Var::reg("rsp", 64)),
        )
        .collect();
    assert_eq!(
        non_rsp,
        vec![&Stmt::Return {
            value: Some(Expr::c(3, 64))
        }]
    );
    assert!(func.params.is_empty());
}

#[test]
fn simplify_diamond_cond() {
    // cmp edi,0 is a 32-bit sub-flags test, so je becomes an equality on trunc(rdi_0).
    let func = simplified(DIAMOND_HEX, 0x2000);
    assert_eq!(
        cbranch_cond(&func),
        Expr::Cmp {
            cc: Cond::Eq,
            a: Box::new(Expr::Trunc {
                bits: 32,
                a: Box::new(Expr::Var(ssa_reg("rdi", 64, 0))),
            }),
            b: Box::new(Expr::c(0, 32)),
        }
    );
    assert_eq!(func.params, vec![ssa_reg("rdi", 64, 0)]);
    assert!(!has_flags_assign(&func));
}

#[test]
fn simplify_loop_cond() {
    // cmp eax,3 after inc: rax_3 (the incremented phi value) is compared < 3.
    let func = simplified(LOOP_HEX, 0x1000);
    assert_eq!(
        cbranch_cond(&func),
        Expr::Cmp {
            cc: Cond::Slt,
            a: Box::new(Expr::Trunc {
                bits: 32,
                a: Box::new(Expr::Var(ssa_reg("rax", 64, 3))),
            }),
            b: Box::new(Expr::c(3, 32)),
        }
    );
    assert!(!has_flags_assign(&func));
}

#[test]
fn simplify_call_args() {
    // mov edi,1; mov esi,2; call — trailing unset register args trim to the two constants.
    let func = simplified(CALL_HEX, 0x1000);
    let calls: Vec<&Stmt> = all_stmts(&func)
        .into_iter()
        .filter(|stmt| matches!(stmt, Stmt::Call { .. }))
        .collect();
    assert_eq!(calls.len(), 1);
    let Stmt::Call { args, ret, .. } = calls[0] else {
        panic!("single call");
    };
    assert_eq!(*args, vec![Expr::c(1, 64), Expr::c(2, 64)]);
    let Some(ret_var) = ret else {
        panic!("call return kept");
    };
    let returns: Vec<&Stmt> = all_stmts(&func)
        .into_iter()
        .filter(|stmt| matches!(stmt, Stmt::Return { .. }))
        .collect();
    assert_eq!(returns.len(), 1);
    let Stmt::Return { value } = returns[0] else {
        panic!("single return");
    };
    assert_eq!(*value, Some(Expr::Var(ret_var.clone())));
}

#[test]
fn simplify_void() {
    // ret with rax never set is a void return.
    let func = simplified("c3", 0x1000);
    let returns: Vec<&Stmt> = all_stmts(&func)
        .into_iter()
        .filter(|stmt| matches!(stmt, Stmt::Return { .. }))
        .collect();
    assert_eq!(returns, vec![&Stmt::Return { value: None }]);
}

#[test]
fn simplify_idempotent() {
    let mut func = simplified(LOOP_HEX, 0x1000);
    let before = format!("{func:?}");
    let mut budget = Budget::new(Limits::default());
    simplify(&mut func, &mut budget, &BTreeMap::new()).expect("within budget");
    assert_eq!(before, format!("{func:?}"));
}

fn decomp(hex: &str, base: u64) -> Decompiled {
    let bytes = bytes_of(hex);
    let a = analyze_raw(&bytes, base, Arch::X86_64, Some(base)).expect("analyzes");
    let mut d = decompile_function(
        Arch::X86_64,
        BinaryFormat::Elf,
        &a,
        base,
        Limits::default(),
        &|_| None,
    )
    .expect("function exists");
    d.resolve_names(&|_| None);
    d
}

#[test]
fn emit_straight() {
    // mov eax,1; add eax,2; ret folds to returning the constant 3; the
    // 32-bit eax operations type the return as uint32_t.
    let d = decomp("b80100000083c002c3", 0x1000);
    assert_eq!(d.status, DecompileStatus::Complete);
    assert_eq!(d.text(), "uint32_t sub_1000(void)\n{\n    return 3;\n}");
}

#[test]
fn emit_diamond() {
    // xor eax,eax; cmp edi,0; je +7 -> mov eax,2; mov eax,1; jmp -> ret.
    // The taken arm (2) is at 0x100e, the fallthrough arm (1) at 0x1007,
    // and both arms assign the single phi web rax_2 before the join return.
    let d = decomp(DIAMOND_HEX, 0x1000);
    assert_eq!(d.status, DecompileStatus::Complete);
    assert_eq!(
        d.text(),
        "uint32_t sub_1000(uint32_t a1)\n{\n    uint32_t rax_2;\n    if (a1 == 0) {\n        rax_2 = 2;\n    } else {\n        rax_2 = 1;\n    }\n    return rax_2;\n}"
    );
}

#[test]
fn emit_loop() {
    // xor eax,eax; inc eax; cmp eax,3; jl back to 0x1002; ret.
    // The loop-carried web is rax_1 (lowest version); the back edge is a
    // signed 32-bit compare of the incremented value against 3, taken
    // after the increment, so the loop is a do-while.
    let d = decomp(LOOP_HEX, 0x1000);
    assert_eq!(d.status, DecompileStatus::Complete);
    assert_eq!(
        d.text(),
        "int32_t sub_1000(void)\n{\n    int32_t rax_1;\n    rax_1 = 0;\n    do {\n        rax_1 = rax_1 + 1;\n    } while (rax_1 < 3);\n    return rax_1;\n}"
    );
}

#[test]
fn struct_diamond_if_else() {
    let d = decomp(DIAMOND_HEX, 0x1000);
    let text = d.text();
    assert!(text.contains("if ("), "{text}");
    assert!(text.contains("} else {"), "{text}");
    assert!(!text.contains("goto"), "{text}");
    assert!(!text.contains("L_"), "{text}");
    assert_eq!(text.matches("return").count(), 1, "{text}");
}

#[test]
fn struct_loop_do_while() {
    let d = decomp(LOOP_HEX, 0x1000);
    let text = d.text();
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("} while ("), "{text}");
    assert!(!text.contains("goto"), "{text}");
}

#[test]
fn struct_while_header_store_precedes_exit_test() {
    // xor eax,eax; [rdi]=eax; cmp eax,10; jge exit; inc eax; jmp store; ret
    let text = decomp("31c0890783f80a7d04ffc0ebf5c3", 0x3000).text();
    let (header, _) = text.split_once("0xa").unwrap_or_else(|| panic!("{text}"));
    assert!(
        header.contains("*a1 = ") && text.contains("break;"),
        "{text}"
    );
}

#[test]
fn struct_while() {
    // xor eax,eax; cmp eax,10; jge exit; inc eax; jmp back to cmp; ret.
    let d = decomp("31c083f80a7d04ffc0ebf7c3", 0x3000);
    let text = d.text();
    assert!(text.contains("while ("), "{text}");
    assert!(!text.contains("do {"), "{text}");
    assert!(!text.contains("goto"), "{text}");
    // Hand-checked: eax=0; while ((int32)eax < 10) eax++ (32-bit inc); ret eax.
    assert_eq!(
        text,
        "int32_t sub_3000(void)\n{\n    int32_t rax_1;\n    rax_1 = 0;\n    while (rax_1 < 0xa) {\n        rax_1 = rax_1 + 1;\n    }\n    return rax_1;\n}"
    );
}

#[test]
fn struct_andand() {
    // test edi,edi; jle -> zero; test esi,esi; jle -> zero; mov eax,1; ret.
    let d = decomp("85ff7e0a85f67e06b801000000c331c0c3", 0x4000);
    let text = d.text();
    assert_eq!(text.matches("if (").count(), 1, "{text}");
    // The merged form is `||`: either test failing takes the zero arm.
    assert!(text.contains("||"), "{text}");
    assert!(!text.contains("goto"), "{text}");
    // Hand-checked: either signed test <= 0 takes the xor eax,eax arm
    // (return 0); both positive fall through to mov eax,1; ret.
    assert_eq!(
        text,
        "uint32_t sub_4000(int32_t a1, int32_t a2)\n{\n    if ((a1 <= 0) || (a2 <= 0)) {\n        return 0;\n    } else {\n        return 1;\n    }\n}"
    );
}

#[test]
fn struct_irreducible() {
    // test edi,edi; je 0x6006; inc eax; dec eax; cmp eax,5; jne 0x6004; ret.
    // The block at 0x6004 is entered from 0x6000 and from the back edge at
    // 0x600b, so the second entry stays a goto.
    let d = decomp("85ff7402ffc0ffc883f80575f7c3", 0x6000);
    let text = d.text();
    assert!(text.contains("goto"), "{text}");
    assert!(
        d.warnings.iter().any(|w| w.contains("goto emitted")),
        "{:?}",
        d.warnings
    );
    assert_eq!(d.status, DecompileStatus::Complete);
    // Hand-checked: je skips the inc; dec; cmp eax,5 jne jumps back into
    // the inc block, labelled where that second entry lands.
    assert_eq!(
        text,
        "uint32_t sub_6000(uint32_t a1)\n{\n    uint32_t rax_0;\n    if (a1 != 0) {\nL_6004:\n        rax_0 = rax_0 + 1;\n    }\n    rax_0 = rax_0 - 1;\n    if (rax_0 != 5) {\n        goto L_6004;\n    }\n    return rax_0;\n}"
    );
}

#[test]
fn struct_budget_fallback() {
    let bytes = bytes_of(DIAMOND_HEX);
    let a = analyze_raw(&bytes, 0x1000, Arch::X86_64, Some(0x1000)).expect("analyzes");
    let limits = Limits {
        max_struct_iters: 0,
        ..Limits::default()
    };
    let mut d = decompile_function(Arch::X86_64, BinaryFormat::Elf, &a, 0x1000, limits, &|_| {
        None
    })
    .expect("function exists");
    d.resolve_names(&|_| None);
    assert_eq!(d.status, DecompileStatus::Partial);
    assert!(d.text().contains("goto"), "{}", d.text());
}

#[test]
fn emit_call() {
    // mov edi,1; mov esi,2; call +5 (0x1014); ret returns the call result.
    let d = decomp(CALL_HEX, 0x1000);
    assert_eq!(d.status, DecompileStatus::Complete);
    assert_eq!(
        d.text(),
        "uint64_t sub_1000(void)\n{\n    uint64_t rax_1;\n    rax_1 = sub_1014(1, 2);\n    return rax_1;\n}"
    );
}

#[test]
fn emit_names_resolve() {
    let bytes = bytes_of(CALL_HEX);
    let a = analyze_raw(&bytes, 0x1000, Arch::X86_64, Some(0x1000)).expect("analyzes");
    let mut d = decompile_function(
        Arch::X86_64,
        BinaryFormat::Elf,
        &a,
        0x1000,
        Limits::default(),
        &|_| None,
    )
    .expect("function exists");
    d.resolve_names(&|addr| (addr == 0x1014).then(|| "helper".to_owned()));
    let text = d.text();
    assert!(text.contains("helper(1, 2)"), "{text}");
    assert!(!text.contains("sub_1014"), "{text}");
}

#[test]
fn emit_unsupported() {
    // bx lr on arm32: the lifter has no arm32 support.
    let a = analyze_raw(&[0x1e, 0xff, 0x2f, 0xe1], 0, Arch::Arm32, Some(0)).expect("analyzes");
    let d = decompile_function(
        Arch::Arm32,
        BinaryFormat::Elf,
        &a,
        0,
        Limits::default(),
        &|_| None,
    )
    .expect("function exists");
    assert_eq!(d.status, DecompileStatus::Unsupported);
    assert_eq!(d.conv, None);
    assert!(d.lines.is_empty());
    assert_eq!(d.warnings, ["unsupported arch: arm32"]);
}

#[test]
fn emit_partial_unlifted() {
    // cpuid; ret — cpuid is unlifted, the return has no value set.
    let d = decomp("0fa2c3", 0x1000);
    assert_eq!(d.status, DecompileStatus::Partial);
    assert!(
        d.warnings.iter().any(|w| w == "unlifted 'cpuid' at 0x1000"),
        "{:?}",
        d.warnings
    );
    assert_eq!(
        d.text(),
        "void sub_1000(void)\n{\n    __asm__(\"cpuid\");\n    return;\n}"
    );
}

#[test]
fn emit_budget_fallback() {
    let bytes = bytes_of(LOOP_HEX);
    let a = analyze_raw(&bytes, 0x1000, Arch::X86_64, Some(0x1000)).expect("analyzes");
    let limits = Limits {
        max_values: 1,
        ..Limits::default()
    };
    let d = decompile_function(Arch::X86_64, BinaryFormat::Elf, &a, 0x1000, limits, &|_| {
        None
    })
    .expect("function exists");
    assert_eq!(d.status, DecompileStatus::Partial);
    assert!(
        d.warnings.iter().any(|w| w.contains("budget")),
        "{:?}",
        d.warnings
    );
    assert!(!d.lines.is_empty());
}

#[test]
fn line_addr_hex_serializes() {
    let d = decomp(DIAMOND_HEX, 0x1000);
    let first = serde_json::to_value(&d.lines[0]).expect("json");
    assert_eq!(first["addr_hex"], "0x1000");
    let decl = d
        .lines
        .iter()
        .find(|line| line.text.ends_with(" rax_2;"))
        .expect("declaration line");
    let v = serde_json::to_value(decl).expect("json");
    assert!(v["addr"].is_null(), "{v}");
    assert!(v["addr_hex"].is_null(), "{v}");
}

#[test]
fn types_straight_u32() {
    // mov eax,1; add eax,2; ret — 32-bit eax ops type the return uint32_t.
    let d = decomp("b80100000083c002c3", 0x1000);
    assert_eq!(d.signature, "uint32_t sub_1000(void)");
    assert_eq!(d.text(), "uint32_t sub_1000(void)\n{\n    return 3;\n}");
}

#[test]
fn types_signed_param() {
    // cmp edi,0; jl -> xor eax,eax; mov eax,1; ret — edi is compared as a
    // signed 32-bit value, so a1 is int32_t with no cast in the compare.
    let d = decomp("83ff007c06b801000000c331c0c3", 0x1000);
    assert_eq!(d.signature, "uint32_t sub_1000(int32_t a1)");
    assert_eq!(
        d.text(),
        "uint32_t sub_1000(int32_t a1)\n{\n    if (a1 < 0) {\n        return 0;\n    } else {\n        return 1;\n    }\n}"
    );
}

#[test]
fn types_pointer_param() {
    // mov eax,[rdi]; ret — rdi is dereferenced at 32 bits, so a1 is a
    // uint32_t pointer and the load renders as *a1.
    let d = decomp("8b07c3", 0x1000);
    assert_eq!(d.signature, "uint32_t sub_1000(uint32_t *a1)");
    assert_eq!(
        d.text(),
        "uint32_t sub_1000(uint32_t *a1)\n{\n    return *a1;\n}"
    );
}

#[test]
fn types_diamond() {
    // cmp edi,0 with je (equality): a1 narrows to 32 bits by its trunc
    // uses, and equality gives no signedness evidence.
    let d = decomp(DIAMOND_HEX, 0x2000);
    assert_eq!(d.signature, "uint32_t sub_2000(uint32_t a1)");
}

#[test]
fn types_bool() {
    // xor eax,eax; cmp edi,5; setl al; ret — the stored signed-less-than
    // condition is the returned bool, and edi is a signed 32-bit compare.
    let d = decomp("31c083ff050f9cc0c3", 0x1000);
    assert_eq!(d.signature, "bool sub_1000(int32_t a1)");
    assert_eq!(
        d.text(),
        "bool sub_1000(int32_t a1)\n{\n    return a1 < 5;\n}"
    );
}

#[test]
fn types_win64_helper() {
    let dir = common::tmpdir("decompile-types-pdb-mini");
    // Checked-in fixture bytes, not a builder output.
    let bin = common::write_bin(
        &dir,
        "pdb-mini.exe",
        include_bytes!("fixtures/pdb-mini.exe"),
    );
    let db = common::temp_db(&dir, "pdb-mini");
    let p = binscout::Project::open_with_db(&bin, &db).expect("fixture must open");
    let v = p
        .query()
        .decompile_of(0x140001000)
        .expect("helper decompiles");
    // Hand-checked: mov eax,[rsp+4] spill of ecx; shl eax,1; add eax,1 —
    // 32-bit ops on the Win64 first argument, so uint32_t throughout.
    assert_eq!(v["decompile"]["signature"], "uint32_t helper(uint32_t a1)");
    assert_eq!(
        v["decompile"]["text"],
        "uint32_t helper(uint32_t a1)\n{\n    return (a1 << 1) + 1;\n}"
    );
    common::cleanup(&dir);
}

#[test]
fn normalize_names() {
    // Hand-checked: each decorated spelling strips to the bare C name.
    assert_eq!(normalize("_strlen"), "strlen");
    assert_eq!(normalize("strlen@plt"), "strlen");
    assert_eq!(normalize("__imp_CloseHandle"), "CloseHandle");
    assert_eq!(normalize("_Sleep@4"), "Sleep");
}

#[test]
fn builtin_strlen() {
    // Hand-checked: strlen is size_t(char *), unsigned 64-bit on SysV64.
    assert_eq!(
        builtin("strlen", CallConv::SysV64),
        Some(Proto {
            ret: CType::Int {
                bits: 64,
                signed: Some(false)
            },
            params: vec![CType::Ptr(Box::new(CType::Int {
                bits: 8,
                signed: Some(true)
            }))],
            variadic: false,
        })
    );
    assert_eq!(builtin("nope", CallConv::SysV64), None);
}

#[test]
fn parse_proto_ok() {
    // Hand-checked: int32_t return, one char* parameter, then ellipsis.
    assert_eq!(
        parse_proto("int32_t f(char *s, ...)").expect("parses"),
        Proto {
            ret: CType::Int {
                bits: 32,
                signed: Some(true)
            },
            params: vec![CType::Ptr(Box::new(CType::Int {
                bits: 8,
                signed: Some(true)
            }))],
            variadic: true,
        }
    );
    // Hand-checked: a lone void parameter list means no parameters.
    assert_eq!(
        parse_proto("void g(void)").expect("parses"),
        Proto {
            ret: CType::Void,
            params: vec![],
            variadic: false,
        }
    );
}

#[test]
fn parse_proto_err() {
    // Hand-checked: float is outside the grammar's base types.
    let error = parse_proto("int f(float x)").expect_err("float rejected");
    assert!(error.contains("float"), "{error}");
}

#[test]
fn call_strlen_trims_and_types() {
    // Hand-checked: mov edi,1; mov esi,2; call 0x1014; ret — the strlen
    // prototype trims the call to one argument and types its size_t
    // result as the uint64_t rax_1 declaration.
    let bytes = bytes_of(CALL_HEX);
    let a = analyze_raw(&bytes, 0x1000, Arch::X86_64, Some(0x1000)).expect("analyzes");
    let protos = |addr: u64| -> Option<Result<Proto, String>> {
        (addr == 0x1014).then(|| Ok(builtin("strlen", CallConv::SysV64).expect("builtin strlen")))
    };
    let mut d = decompile_function(
        Arch::X86_64,
        BinaryFormat::Elf,
        &a,
        0x1000,
        Limits::default(),
        &protos,
    )
    .expect("function exists");
    d.resolve_names(&|addr| (addr == 0x1014).then(|| "strlen".to_owned()));
    let text = d.text();
    assert!(text.contains("strlen(1)"), "{text}");
    assert_eq!(
        text,
        "uint64_t sub_1000(void)\n{\n    uint64_t rax_1;\n    rax_1 = strlen(1);\n    return rax_1;\n}"
    );
}

const SIGNED_HEX: &str = "83ff007c06b801000000c331c0c3";

fn signed_project(tag: &str) -> (std::path::PathBuf, binscout::Project) {
    let dir = common::tmpdir(tag);
    let bin = common::write_bin(&dir, "signed.bin", &bytes_of(SIGNED_HEX));
    let db = common::temp_db(&dir, "signed");
    let project = binscout::Project::open_raw(
        &bin,
        &db,
        binscout::format::loader::RawOptions {
            base: 0x1000,
            arch: Arch::X86_64,
            entry: Some(0x1000),
        },
    )
    .expect("signed blob opens");
    (dir, project)
}

#[test]
fn proto_comment_overrides() {
    // Hand-checked: cmp edi,0; jl -> return 0, else return 1 — the proto
    // comment retypes the inferred int32_t parameter and return as int64_t.
    let (dir, mut p) = signed_project("proto-comment-overrides");
    p.annotate()
        .set_comment(0x1000, "proto: int64_t f(int64_t x)")
        .expect("comment stored");
    let v = p.query().decompile_of(0x1000).expect("decompiles");
    assert_eq!(v["decompile"]["signature"], "int64_t sub_1000(int64_t a1)");
    common::cleanup(&dir);
}

#[test]
fn proto_comment_invalid_warns() {
    // Hand-checked: `banana` is not a grammar type, so the inferred
    // signature and complete status stand and only a warning is added.
    let (dir, mut p) = signed_project("proto-comment-invalid");
    p.annotate()
        .set_comment(0x1000, "proto: banana")
        .expect("comment stored");
    let v = p.query().decompile_of(0x1000).expect("decompiles");
    assert_eq!(v["decompile"]["status"], "complete");
    let warnings: Vec<&str> = v["decompile"]["warnings"]
        .as_array()
        .expect("warnings array")
        .iter()
        .filter_map(|w| w.as_str())
        .collect();
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("invalid proto comment at 0x1000")),
        "{warnings:?}"
    );
    common::cleanup(&dir);
}
