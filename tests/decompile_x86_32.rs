mod common;

use binscout::decode::disasm::Arch;
use binscout::engine::analysis::analyze_raw;
use binscout::engine::decompile::abi::{CallConv, annotate_calls};
use binscout::engine::decompile::emit::Decompiled;
use binscout::engine::decompile::frame::recover_frame;
use binscout::engine::decompile::func::{LiftedFunc, lift_function};
use binscout::engine::decompile::interp::{Machine, Outcome, run_lifted, run_ssa};
use binscout::engine::decompile::simplify::simplify;
use binscout::engine::decompile::ssa::build_ssa;
use binscout::engine::decompile::{Budget, DecompileStatus, Limits, decompile_function};
use binscout::format::loader::BinaryFormat;
use std::collections::BTreeMap;

const BASE: u64 = 0x1000;
// push ebp; mov ebp,esp; mov eax,[ebp+8]; add eax,[ebp+0xc]; pop ebp; ret
const CDECL_PARAMS: &str = "5589e58b450803450c5dc3";
// Same, ending in ret 8.
const STDCALL_PARAMS: &str = "5589e58b450803450c5dc20800";
// push 2; push 1; call 0x100e; add esp,8; ret; int3; <cdecl callee>
const CDECL_CALLER: &str = "6a026a01e80500000083c408c3cc5589e58b450803450c5dc3";
// push 2; push 1; call 0x100b; ret; int3; <stdcall callee, ret 8>
const STDCALL_CALLER: &str = "6a026a01e802000000c3cc5589e58b450803450c5dc20800";

fn bytes_of(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn decomp(hex: &str, entry: u64) -> Decompiled {
    let bytes = bytes_of(hex);
    let analysis = analyze_raw(&bytes, BASE, Arch::X86_32, Some(BASE)).expect("analyzes");
    let mut d = decompile_function(
        Arch::X86_32,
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
fn cdecl_params() {
    // [ebp+8] and [ebp+0xc] are the slots above the return address and the
    // saved ebp, so both become stack parameters summed into eax.
    let d = decomp(CDECL_PARAMS, BASE);
    assert_eq!(d.status, DecompileStatus::Complete, "{:?}", d.warnings);
    assert_eq!(d.conv, Some(CallConv::Cdecl32));
    assert_eq!(d.signature, "uint32_t sub_1000(uint32_t a1, uint32_t a2)");
    assert!(d.text().contains("return a1 + a2;"), "{}", d.text());
}

#[test]
fn stdcall_params() {
    // The same body ending in ret 8 cleans both stack arguments itself.
    let d = decomp(STDCALL_PARAMS, BASE);
    assert_eq!(d.status, DecompileStatus::Complete, "{:?}", d.warnings);
    assert_eq!(d.conv, Some(CallConv::Stdcall32 { pop: 8 }));
    assert_eq!(d.signature, "uint32_t sub_1000(uint32_t a1, uint32_t a2)");
    assert!(d.text().contains("return a1 + a2;"), "{}", d.text());
}

#[test]
fn cdecl_caller() {
    // push 2 then push 1: the slot pushed last (1) sits lowest and is the
    // first argument; the caller cleans both with add esp,8.
    let d = decomp(CDECL_CALLER, BASE);
    assert_eq!(d.status, DecompileStatus::Complete, "{:?}", d.warnings);
    assert_eq!(d.conv, Some(CallConv::Cdecl32));
    assert!(
        d.warnings
            .iter()
            .all(|w| !w.contains("stack pointer not tracked")),
        "{:?}",
        d.warnings
    );
    // Hand-checked: arguments are 1 then 2, and the call result in eax is
    // returned through eax_1, matching the existing call emission pattern.
    assert_eq!(
        d.text(),
        "uint32_t sub_1000(void)\n{\n    uint32_t eax_1;\n    eax_1 = sub_100e(1, 2);\n    return eax_1;\n}"
    );
}

#[test]
fn stdcall_caller() {
    // The callee's ret 8 cleans the two pushed arguments, so no caller-side
    // cleanup follows the call and esp returns to its entry offset.
    let d = decomp(STDCALL_CALLER, BASE);
    assert_eq!(d.status, DecompileStatus::Complete, "{:?}", d.warnings);
    assert_eq!(d.conv, Some(CallConv::Cdecl32));
    assert!(
        d.warnings
            .iter()
            .all(|w| !w.contains("stack pointer not tracked")),
        "{:?}",
        d.warnings
    );
    // Hand-checked: arguments are 1 then 2, and the call result in eax is
    // returned through eax_1, matching the existing call emission pattern.
    assert_eq!(
        d.text(),
        "uint32_t sub_1000(void)\n{\n    uint32_t eax_1;\n    eax_1 = sub_100b(1, 2);\n    return eax_1;\n}"
    );
}

fn lifted(hex: &str) -> LiftedFunc {
    let bytes = bytes_of(hex);
    let analysis = analyze_raw(&bytes, BASE, Arch::X86_32, Some(BASE)).expect("analyzes");
    let func = analysis.functions.get(&BASE).expect("entry function");
    let mut budget = Budget::new(Limits::default());
    lift_function(Arch::X86_32, func, &mut budget)
        .expect("within budget")
        .expect("x86_32 lifts")
}

fn machine() -> Machine {
    let mut stack = BTreeMap::new();
    // Entry stack slots 4 and 8 hold the two parameters.
    stack.insert(4, 7);
    stack.insert(8, 5);
    let mut regs = BTreeMap::new();
    regs.insert("esp".to_owned(), 0x7fff_0000);
    Machine {
        regs,
        mem: BTreeMap::new(),
        stack,
    }
}

#[test]
fn oracle_cdecl_params() {
    // [ebp+8] is slot 4 (7) and [ebp+0xc] is slot 8 (5); their sum is 12 in
    // both the lifted and the simplified SSA forms.
    let mut lifted_run = lifted(CDECL_PARAMS);
    let mut budget = Budget::new(Limits::default());
    recover_frame(&mut lifted_run, &mut budget, &|_| None).expect("within budget");
    annotate_calls(&mut lifted_run, CallConv::Cdecl32, &|_| None);
    let lifted_outcome = run_lifted(&lifted_run, machine(), 10_000);

    let mut ssa_run = lifted(CDECL_PARAMS);
    let mut budget = Budget::new(Limits::default());
    recover_frame(&mut ssa_run, &mut budget, &|_| None).expect("within budget");
    annotate_calls(&mut ssa_run, CallConv::Cdecl32, &|_| None);
    let mut budget = Budget::new(Limits::default());
    let mut ssa = build_ssa(ssa_run, CallConv::Cdecl32, &mut budget).expect("within budget");
    let mut budget = Budget::new(Limits::default());
    simplify(&mut ssa, &mut budget, &BTreeMap::new()).expect("within budget");
    let ssa_outcome = run_ssa(&ssa, machine(), 10_000);

    assert_eq!(lifted_outcome, ssa_outcome);
    assert_eq!(lifted_outcome, Outcome::Returned(Some(12)));
}

#[test]
fn pe32_basic_entry() {
    // The PE32 fixture entry (push ebp; mov ebp,esp; two pushes; ret)
    // decompiles under cdecl without error.
    let dir = common::tmpdir("decompile-pe32");
    let project = common::open_test_project(&dir, "pe32-basic.exe");
    let entry = common::builders::BASIC_ENTRY_VA;
    let v = project
        .query()
        .decompile_of(entry)
        .expect("entry decompiles");
    let status = v["decompile"]["status"].as_str().unwrap_or_default();
    assert!(
        matches!(status, "complete" | "partial"),
        "status {status}: {v}"
    );
    assert_eq!(v["decompile"]["conv"], "Cdecl32", "{v}");
    common::cleanup(&dir);
}
