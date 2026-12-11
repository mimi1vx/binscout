use super::arm32::split_arm_mnem;
use super::*;

fn insn(mnem: &str, ops: &[&str]) -> Insn {
    Insn {
        addr: 0x1000,
        size: 1,
        bytes: vec![0x90],
        mnem: mnem.to_string(),
        ops: ops.iter().map(|s| (*s).to_string()).collect(),
        branch_target: None,
        mem_target: None,
        table_base: None,
        import: None,
        target_name: None,
        comment: None,
        string: None,
        operands: Vec::new(),
        thumb: false,
    }
}

#[test]
fn op_names_are_uppercase() {
    assert_eq!(IrOp::Copy.name(), "COPY");
    assert_eq!(IrOp::CBranch.name(), "CBRANCH");
    assert_eq!(IrOp::Nop.name(), "NOP");
    assert!(IrOp::Call.is_control());
    assert!(!IrOp::Add.is_control());
}

#[test]
fn x86_mov_is_copy() {
    let v = lift_x86(&insn("mov", &["rax", "rbx"]));
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Copy);
    assert_eq!(v[0].outputs, ["rax"]);
    assert_eq!(v[0].inputs, ["rbx"]);
    assert_eq!(v[0].warning, None);
}

#[test]
fn x86_jcc_is_cbranch() {
    let mut i = insn("je", &["short 0x1002"]);
    i.branch_target = Some(0x1002);
    let v = lift_x86(&i);
    assert_eq!(v[0].op, IrOp::CBranch);
    assert_eq!(v[0].target, Some(0x1002));
}

#[test]
fn x86_unknown_is_nop_with_warning() {
    let v = lift_x86(&insn("cpuid", &[]));
    assert_eq!(v[0].op, IrOp::Nop);
    assert!(v[0].warning.is_some());
}

#[test]
fn arm_b_eq_is_cbranch() {
    let mut i = insn("b.eq", &["$+0x8"]);
    i.branch_target = Some(0x4008);
    let v = lift_aarch64(&i);
    assert_eq!(v[0].op, IrOp::CBranch);
    assert_eq!(v[0].target, Some(0x4008));
}

#[test]
fn arm_unknown_is_nop_with_warning() {
    let v = lift_aarch64(&insn("mrs", &["x0", "tpidr_el0"]));
    assert_eq!(v[0].op, IrOp::Nop);
    assert!(v[0].warning.is_some());
}

#[test]
fn arm_adrp_add_pair_second_row_carries_final_address() {
    let mut first = insn("adrp", &["x0", "#0x0"]);
    first.addr = 0x4000;
    first.size = 4;
    first.mem_target = Some(0x4000);
    let mut second = insn("add", &["x0", "x0", "#0x10"]);
    second.addr = 0x4004;
    second.size = 4;
    let v = lift_aarch64_with_prev(&second, Some(&first));
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Add);
    assert_eq!(v[0].target, Some(0x4010));
    // Single lift keeps current behavior exactly.
    let v = lift_aarch64(&second);
    assert_eq!(v[0].target, None);
    // Nonadjacent pairs never resolve.
    let mut gapped = second.clone();
    gapped.addr = 0x4008;
    let v = lift_aarch64_with_prev(&gapped, Some(&first));
    assert_eq!(v[0].target, None);
}

#[test]
fn lift_never_emits_phi() {
    for m in ["mov", "add", "jmp", "call", "ret", "nop", "cpuid"] {
        for ir in lift_x86(&insn(m, &[])) {
            assert_ne!(ir.op, IrOp::Phi, "mnem {m}");
        }
    }
    for m in ["ldr", "add", "b", "blr", "ret", "nop", "mrs"] {
        for ir in lift_aarch64(&insn(m, &[])) {
            assert_ne!(ir.op, IrOp::Phi, "mnem {m}");
        }
    }
    for m in [
        "mov", "movs", "addeq", "b", "beq", "bl", "bl.w", "blx", "bx", "cbz", "svc", "push", "pop",
        "nop",
    ] {
        for ir in lift_arm32(&insn(m, &[])) {
            assert_ne!(ir.op, IrOp::Phi, "mnem {m}");
        }
    }
}

#[test]
fn arm32_mnem_suffixes_reduce_to_base() {
    assert_eq!(split_arm_mnem("bl.w"), ("bl", false));
    assert_eq!(split_arm_mnem("beq.w"), ("b", true));
    assert_eq!(split_arm_mnem("addeq"), ("add", true));
    assert_eq!(split_arm_mnem("adds"), ("add", false));
    assert_eq!(split_arm_mnem("movs"), ("mov", false));
    // Guarded strips: teq keeps its own base, mrs/svc keep the `s`.
    assert_eq!(split_arm_mnem("teq"), ("teq", false));
    assert_eq!(split_arm_mnem("mrs"), ("mrs", false));
    assert_eq!(split_arm_mnem("svc"), ("svc", false));
    assert_eq!(split_arm_mnem("bls"), ("b", true));
}

#[test]
fn arm32_bx_lr_is_return_but_predicated_is_cbranch() {
    let mut i = insn("bx", &["lr"]);
    assert_eq!(lift_arm32(&i)[0].op, IrOp::Return);
    i = insn("bxeq", &["lr"]);
    let v = lift_arm32(&i);
    assert_eq!(v[0].op, IrOp::CBranch);
    assert_eq!(v[0].target, None);
    // Indirect bx without lr is a plain indirect branch.
    let i = insn("bx", &["r3"]);
    let v = lift_arm32(&i);
    assert_eq!(v[0].op, IrOp::Branch);
    assert_eq!(v[0].target, None);
}

#[test]
fn arm32_pop_pc_is_return() {
    let i = insn("pop", &["{r4, pc}"]);
    assert_eq!(lift_arm32(&i)[0].op, IrOp::Return);
    let i = insn("pop", &["{r4, r5}"]);
    assert_eq!(lift_arm32(&i)[0].op, IrOp::Load);
    let i = insn("push", &["{r4, lr}"]);
    assert_eq!(lift_arm32(&i)[0].op, IrOp::Store);
}

#[test]
fn arm32_cond_branch_is_cbranch() {
    let mut i = insn("beq", &["$+0x8"]);
    i.branch_target = Some(0x1008);
    let v = lift_arm32(&i);
    assert_eq!(v[0].op, IrOp::CBranch);
    assert_eq!(v[0].target, Some(0x1008));
    let i = insn("cbz", &["r0", "$+0x4"]);
    let v = lift_arm32(&i);
    assert_eq!(v[0].op, IrOp::CBranch);
}

#[test]
fn arm32_unknown_is_nop_with_warning() {
    let v = lift_arm32(&insn("mrs", &["r0", "cpsr"]));
    assert_eq!(v[0].op, IrOp::Nop);
    assert!(v[0].warning.is_some());
}
