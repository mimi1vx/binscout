use binscout::decode::disasm::Arch;
use binscout::engine::analysis::analyze_raw;
use binscout::engine::decompile::abi::{CallConv, annotate_calls};
use binscout::engine::decompile::frame::recover_frame;
use binscout::engine::decompile::func::{LiftedFunc, lift_function};
use binscout::engine::decompile::interp::{Machine, Outcome, run_lifted, run_ssa};
use binscout::engine::decompile::ir::{Expr, Stmt};
use binscout::engine::decompile::simplify::simplify;
use binscout::engine::decompile::ssa::{SsaFunc, build_ssa};
use binscout::engine::decompile::{Budget, Limits};
use std::collections::BTreeMap;

const MAX_STEPS: usize = 10_000;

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

/// Run the lifted and simplified SSA forms of one fixture on the same inputs.
fn both(hex: &str, base: u64, inputs: &[(&str, u64)]) -> (Outcome, Outcome) {
    let machine = || {
        let mut regs: BTreeMap<String, u64> = inputs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), *value))
            .collect();
        regs.insert("rsp".to_owned(), 0x7fff_0000);
        Machine {
            regs,
            mem: BTreeMap::new(),
            stack: BTreeMap::new(),
        }
    };

    let mut lifted_run = lifted(hex, base);
    let mut budget = Budget::new(Limits::default());
    recover_frame(&mut lifted_run, &mut budget, &|_| None).expect("within budget");
    annotate_calls(&mut lifted_run, CallConv::SysV64, &|_| None);
    let lifted_outcome = run_lifted(&lifted_run, machine(), MAX_STEPS);

    let mut ssa_run = lifted(hex, base);
    let mut budget = Budget::new(Limits::default());
    recover_frame(&mut ssa_run, &mut budget, &|_| None).expect("within budget");
    annotate_calls(&mut ssa_run, CallConv::SysV64, &|_| None);
    let mut budget = Budget::new(Limits::default());
    let mut ssa = build_ssa(ssa_run, CallConv::SysV64, &mut budget).expect("within budget");
    let mut budget = Budget::new(Limits::default());
    simplify(&mut ssa, &mut budget, &BTreeMap::new()).expect("within budget");
    let ssa_outcome = run_ssa(&ssa, machine(), MAX_STEPS);

    (lifted_outcome, ssa_outcome)
}

fn assert_both(hex: &str, base: u64, inputs: &[(&str, u64)], expected: u64) {
    let (lifted_outcome, ssa_outcome) = both(hex, base, inputs);
    assert_eq!(
        lifted_outcome, ssa_outcome,
        "lifted vs SSA for {hex} {inputs:?}"
    );
    assert_eq!(
        lifted_outcome,
        Outcome::Returned(Some(expected)),
        "expected value for {hex} {inputs:?}"
    );
}

#[test]
fn oracle_logic_flags_use_result() {
    // Each operation produces zero iff the following setz should return one.
    for (op, input, expected) in [("83e001", 2, 1), ("83c801", 0, 0), ("83f001", 1, 1)] {
        assert_both(
            &format!("{op}0f94c00fb6c0c3"),
            0x1000,
            &[("rax", input)],
            expected,
        );
    }
}

#[test]
fn oracle_shift_flags_use_single_shift() {
    assert_both("d1e00f94c00fb6c0c3", 0x1000, &[("rax", 0x4000_0000)], 0);
}

#[test]
fn oracle_compare_before_store() {
    // cmp dword [rdi],0; mov dword [rdi],1; setz al; movzx eax,al; ret
    assert_both(
        "833f00c707010000000f94c00fb6c0c3",
        0x1000,
        &[("rdi", 0x2000)],
        1,
    );
}

#[test]
fn oracle_entry_loop() {
    // sub edi,1; jne entry; mov eax,edi; ret
    assert_both("83ef0175fb89f8c3", 0x1000, &[("rdi", 3)], 0);
}

#[test]
fn oracle_straight() {
    // mov eax,1; add eax,2; ret — the full rax result is 3.
    assert_both("b80100000083c002c3", 0x1000, &[], 3);
}

#[test]
fn oracle_diamond() {
    // xor eax,eax; cmp edi,0; je -> mov eax,2; fallthrough mov eax,1; ret.
    let hex = "31c083ff007407b801000000eb05b802000000c3";
    assert_both(hex, 0x2000, &[("rdi", 0)], 2);
    assert_both(hex, 0x2000, &[("rdi", 1)], 1);
    assert_both(hex, 0x2000, &[("rdi", 0xffff_ffff)], 1);
    // Only the low 32 bits (edi) are compared, and they are zero here.
    assert_both(hex, 0x2000, &[("rdi", 0x1_0000_0000)], 2);
}

#[test]
fn oracle_loop() {
    // xor eax,eax; inc eax; cmp eax,3; jl back to inc; ret — rdi is unused.
    let hex = "31c0ffc083f8037cf9c3";
    assert_both(hex, 0x1000, &[("rdi", 0)], 3);
    assert_both(hex, 0x1000, &[("rdi", 5)], 3);
}

#[test]
fn oracle_while() {
    // xor eax,eax; cmp eax,10; jge exit; inc eax; jmp cmp; ret.
    assert_both("31c083f80a7d04ffc0ebf7c3", 0x3000, &[], 10);
}

#[test]
fn oracle_andand() {
    // test edi,edi; jle -> xor eax,eax; test esi,esi; jle -> xor; mov eax,1; ret.
    let hex = "85ff7e0a85f67e06b801000000c331c0c3";
    assert_both(hex, 0x4000, &[("rdi", 1), ("rsi", 1)], 1);
    assert_both(hex, 0x4000, &[("rdi", 0), ("rsi", 1)], 0);
    assert_both(hex, 0x4000, &[("rdi", 1), ("rsi", 0)], 0);
    // 0xffff_ffff is -1 as a 32-bit value, so the signed jle is taken.
    assert_both(hex, 0x4000, &[("rdi", 0xffff_ffff), ("rsi", 1)], 0);
}

#[test]
fn oracle_signed() {
    // cmp edi,0; jl -> xor eax,eax; mov eax,1; ret.
    let hex = "83ff007c06b801000000c331c0c3";
    assert_both(hex, 0x1000, &[("rdi", 5)], 1);
    assert_both(hex, 0x1000, &[("rdi", 0x8000_0000)], 0);
}

#[test]
fn oracle_frame() {
    // push rbp; mov rbp,rsp; sub rsp,0x20; mov [rbp-4],5; mov eax,[rbp-4];
    // leave; ret.
    assert_both("554889e54883ec20c745fc050000008b45fcc9c3", 0x1000, &[], 5);
}

fn simplified_straight() -> SsaFunc {
    let mut func = lifted("b80100000083c002c3", 0x1000);
    let mut budget = Budget::new(Limits::default());
    recover_frame(&mut func, &mut budget, &|_| None).expect("within budget");
    annotate_calls(&mut func, CallConv::SysV64, &|_| None);
    let mut budget = Budget::new(Limits::default());
    let mut ssa = build_ssa(func, CallConv::SysV64, &mut budget).expect("within budget");
    let mut budget = Budget::new(Limits::default());
    simplify(&mut ssa, &mut budget, &BTreeMap::new()).expect("within budget");
    ssa
}

#[test]
fn oracle_detects_a_wrong_fold() {
    // The simplified straight-line function folds to returning constant 3;
    // replacing that constant with 4 must change the SSA run's result.
    let mut ssa = simplified_straight();
    let mut machine = Machine::default();
    machine.regs.insert("rsp".to_owned(), 0x7fff_0000);
    assert_eq!(
        run_ssa(&ssa, machine.clone(), MAX_STEPS),
        Outcome::Returned(Some(3))
    );

    let mut found = false;
    for block in ssa.blocks.values_mut() {
        for insn in &mut block.insns {
            for stmt in &mut insn.stmts {
                if let Stmt::Return {
                    value: Some(Expr::Const { value, .. }),
                } = stmt
                    && *value == 3
                {
                    *value = 4;
                    found = true;
                }
            }
        }
    }
    assert!(found, "straight-line return constant present");
    assert_eq!(
        run_ssa(&ssa, machine, MAX_STEPS),
        Outcome::Returned(Some(4))
    );

    let (lifted_outcome, _) = both("b80100000083c002c3", 0x1000, &[]);
    assert_eq!(lifted_outcome, Outcome::Returned(Some(3)));
    assert_ne!(lifted_outcome, Outcome::Returned(Some(4)));
}
