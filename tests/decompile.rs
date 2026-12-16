use binscout::decode::disasm::Arch;
use binscout::engine::analysis::analyze_raw;
use binscout::engine::decompile::frame::{Frame, recover_frame};
use binscout::engine::decompile::func::{LiftedFunc, lift_function};
use binscout::engine::decompile::ir::{Expr, LiftedInsn, Stmt, Var};
use binscout::engine::decompile::{Budget, BudgetExceeded, Limits, Resource, Stage};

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
    let frame = recover_frame(&mut func, &mut budget).expect("within budget");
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

#[test]
fn lift_unlifted_listed() {
    let func = lifted("0fa2c3", 0x1000);
    assert_eq!(func.unlifted, [(0x1000, "cpuid".to_owned())]);
}
