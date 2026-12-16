use binscout::decode::disasm::Arch;
use binscout::engine::analysis::analyze_raw;
use binscout::engine::decompile::abi::{CallConv, annotate_calls};
use binscout::engine::decompile::emit::Decompiled;
use binscout::engine::decompile::frame::recover_frame;
use binscout::engine::decompile::func::{LiftedFunc, lift_function};
use binscout::engine::decompile::interp::{Machine, Outcome, run_lifted, run_ssa};
use binscout::engine::decompile::simplify::simplify;
use binscout::engine::decompile::ssa::{SsaFunc, build_ssa};
use binscout::engine::decompile::{Budget, DecompileStatus, Limits, decompile_function};
use binscout::format::loader::BinaryFormat;
use std::collections::BTreeMap;

const BASE: u64 = 0x10000;
// mov w0,#1; add w0,w0,#2; ret
const STRAIGHT: &[u32] = &[0x5280_0020, 0x1100_0800, 0xd65f_03c0];
// cmp w0,#0; b.eq 0x10010; mov w0,#1; ret; mov w0,#2; ret
const DIAMOND: &[u32] = &[
    0x7100_001f,
    0x5400_0060,
    0x5280_0020,
    0xd65f_03c0,
    0x5280_0040,
    0xd65f_03c0,
];
// mov w0,#0; add w0,w0,#1; cmp w0,#3; b.lt 0x10004; ret
const LOOP: &[u32] = &[
    0x5280_0000,
    0x1100_0400,
    0x7100_0c1f,
    0x54ff_ffcb,
    0xd65f_03c0,
];
// stp x29,x30,[sp,#-16]!; mov x29,sp; mov w0,#1; mov w1,#2; bl 0x10020;
// ldp x29,x30,[sp],#16; ret; nop; add w0,w0,w1; ret
const CALL: &[u32] = &[
    0xa9bf_7bfd,
    0x9100_03fd,
    0x5280_0020,
    0x5280_0041,
    0x9400_0004,
    0xa8c1_7bfd,
    0xd65f_03c0,
    0xd503_201f,
    0x0b01_0000,
    0xd65f_03c0,
];
// adrp x0,0x10000; add x0,x0,#0x10; ret
const ADRP: &[u32] = &[0x9000_0000, 0x9100_4000, 0xd65f_03c0];

fn bytes_of(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn decomp(words: &[u32], entry: u64) -> Decompiled {
    let bytes = bytes_of(words);
    let analysis = analyze_raw(&bytes, BASE, Arch::Aarch64, Some(BASE)).expect("analyzes");
    let mut d = decompile_function(
        Arch::Aarch64,
        BinaryFormat::Elf,
        &analysis,
        entry,
        Limits::default(),
        &|_| None,
    )
    .expect("function exists");
    d.resolve_names(&|_| None);
    d
}

#[test]
fn straight() {
    // 32-bit mov+add folds to the constant 3 returned as uint32_t.
    let d = decomp(STRAIGHT, BASE);
    assert_eq!(d.status, DecompileStatus::Complete, "{:?}", d.warnings);
    assert_eq!(d.conv, Some(CallConv::Aapcs64));
    assert_eq!(d.signature, "uint32_t sub_10000(void)");
    assert_eq!(d.text(), "uint32_t sub_10000(void)\n{\n    return 3;\n}");
}

#[test]
fn diamond() {
    // cmp w0,#0; b.eq takes the mov #2 arm, otherwise mov #1; one phi web.
    let d = decomp(DIAMOND, BASE);
    assert_eq!(d.status, DecompileStatus::Complete, "{:?}", d.warnings);
    assert_eq!(d.signature, "uint32_t sub_10000(uint32_t a1)");
    // Hand-checked: b.eq arm returns 2, fallthrough returns 1, one if.
    assert_eq!(
        d.text(),
        "uint32_t sub_10000(uint32_t a1)\n{\n    if (a1 == 0) {\n        return 2;\n    } else {\n        return 1;\n    }\n}"
    );
}

#[test]
fn loop_do_while() {
    // w0 counts 0,1,2,3; the increment-then-signed-compare is a do-while.
    let d = decomp(LOOP, BASE);
    assert_eq!(d.status, DecompileStatus::Complete, "{:?}", d.warnings);
    // Hand-checked: x0_1 starts 0, increments until the signed cmp reaches 3.
    assert_eq!(
        d.text(),
        "int32_t sub_10000(void)\n{\n    int32_t x0_1;\n    x0_1 = 0;\n    do {\n        x0_1 = x0_1 + 1;\n    } while (x0_1 < 3);\n    return x0_1;\n}"
    );
}

#[test]
fn call_and_callee() {
    // Caller saves x29/x30, passes 1 and 2, and returns the call result;
    // the callee at 0x10020 is add w0,w0,w1; ret.
    let caller = decomp(CALL, BASE);
    assert_eq!(
        caller.status,
        DecompileStatus::Complete,
        "{:?}",
        caller.warnings
    );
    assert!(
        !caller
            .warnings
            .iter()
            .any(|w| w.contains("stack pointer not tracked")),
        "{:?}",
        caller.warnings
    );
    // Hand-checked: arguments 1 and 2 are passed, the result is returned whole.
    assert_eq!(
        caller.text(),
        "uint64_t sub_10000(void)\n{\n    uint64_t x0_2;\n    x0_2 = sub_10020(1, 2);\n    return x0_2;\n}"
    );

    let callee = decomp(CALL, 0x10020);
    assert_eq!(
        callee.status,
        DecompileStatus::Complete,
        "{:?}",
        callee.warnings
    );
    // Hand-checked: add w0,w0,w1 is a 32-bit two-parameter sum.
    assert_eq!(
        callee.text(),
        "uint32_t sub_10020(uint32_t a1, uint32_t a2)\n{\n    return a1 + a2;\n}"
    );
}

#[test]
fn adrp_page() {
    // adrp loads the 0x10000 page, then adding 0x10 gives 0x10010.
    let d = decomp(ADRP, BASE);
    assert_eq!(d.status, DecompileStatus::Complete, "{:?}", d.warnings);
    // Hand-checked: the adrp page 0x10000 plus 0x10 is the returned constant.
    assert_eq!(
        d.text(),
        "uint32_t sub_10000(void)\n{\n    return 0x10010;\n}"
    );
}

#[test]
fn unlifted_mrs() {
    // mrs x0,s3_3_c4_c2_0; ret — mrs is unlifted, so Partial with one warning.
    let d = decomp(&[0xd53b_4200, 0xd65f_03c0], BASE);
    assert_eq!(d.status, DecompileStatus::Partial);
    assert!(
        d.warnings.iter().any(|w| w.contains("unlifted 'mrs'")),
        "{:?}",
        d.warnings
    );
}

const MAX_STEPS: usize = 10_000;

fn lifted(words: &[u32]) -> LiftedFunc {
    let bytes = bytes_of(words);
    let analysis = analyze_raw(&bytes, BASE, Arch::Aarch64, Some(BASE)).expect("analyzes");
    let func = analysis.functions.get(&BASE).expect("entry function");
    let mut budget = Budget::new(Limits::default());
    lift_function(Arch::Aarch64, func, &mut budget)
        .expect("within budget")
        .expect("aarch64 lifts")
}

#[test]
fn oracle_ldpsw_stride() {
    // ldpsw x1,x0,[x0]; ret
    let mut f = lifted(&[0x6940_0001, 0xd65f_03c0]);
    annotate_calls(&mut f, CallConv::Aapcs64, &|_| None);
    let mut m = machine(0x2000);
    for (offset, value) in [(0, 1_i32), (4, -2), (8, 3)] {
        m.mem.extend((0x2000 + offset..).zip(value.to_le_bytes()));
    }
    assert_eq!(
        run_lifted(&f, m, MAX_STEPS),
        Outcome::Returned(Some(u64::MAX - 1))
    );
}

fn machine(x0: u64) -> Machine {
    let mut regs = BTreeMap::new();
    regs.insert("x0".to_owned(), x0);
    regs.insert("sp".to_owned(), 0x7fff_0000);
    Machine {
        regs,
        mem: BTreeMap::new(),
        stack: BTreeMap::new(),
    }
}

/// Run the lifted and simplified SSA forms of one fixture on the same input.
fn assert_oracle(words: &[u32], x0: u64, expected: u64) {
    let mut lifted_run = lifted(words);
    let mut budget = Budget::new(Limits::default());
    recover_frame(&mut lifted_run, &mut budget, &|_| None).expect("within budget");
    annotate_calls(&mut lifted_run, CallConv::Aapcs64, &|_| None);
    let lifted_outcome = run_lifted(&lifted_run, machine(x0), MAX_STEPS);

    let mut ssa_run = lifted(words);
    let mut budget = Budget::new(Limits::default());
    recover_frame(&mut ssa_run, &mut budget, &|_| None).expect("within budget");
    annotate_calls(&mut ssa_run, CallConv::Aapcs64, &|_| None);
    let mut budget = Budget::new(Limits::default());
    let mut ssa: SsaFunc =
        build_ssa(ssa_run, CallConv::Aapcs64, &mut budget).expect("within budget");
    let mut budget = Budget::new(Limits::default());
    simplify(&mut ssa, &mut budget, &BTreeMap::new()).expect("within budget");
    let ssa_outcome = run_ssa(&ssa, machine(x0), MAX_STEPS);

    assert_eq!(lifted_outcome, ssa_outcome, "lifted vs SSA, x0={x0}");
    assert_eq!(
        lifted_outcome,
        Outcome::Returned(Some(expected)),
        "expected value, x0={x0}"
    );
}

#[test]
fn oracle_straight() {
    // mov w0,#1; add w0,w0,#2; ret ignores the incoming x0 and returns 3.
    assert_oracle(STRAIGHT, 0, 3);
}

#[test]
fn oracle_diamond() {
    // x0==0 takes b.eq to mov w0,#2; x0==7 falls through to mov w0,#1.
    assert_oracle(DIAMOND, 0, 2);
    assert_oracle(DIAMOND, 7, 1);
}

#[test]
fn oracle_loop() {
    // w0 counts up to 3 regardless of the incoming x0.
    assert_oracle(LOOP, 0, 3);
    assert_oracle(LOOP, 7, 3);
}
