use binscout::decode::disasm::{Arch, ControlFlow, Disassembler, control_flow, disasm_range};

fn synth(mnem: &str, ops: &[&str]) -> binscout::decode::disasm::Insn {
    binscout::decode::disasm::Insn {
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

fn synth_target(mnem: &str, ops: &[&str], target: Option<u64>) -> binscout::decode::disasm::Insn {
    let mut insn = synth(mnem, ops);
    insn.branch_target = target;
    insn
}

#[test]
#[allow(clippy::type_complexity)]
fn control_flow_table() {
    use Arch::{Aarch64, Arm32, Mips32, Ppc32, Ppc64, Thumb, X86_32, X86_64};
    use ControlFlow::{Branch, CBranch, Call, Return};
    let cases: &[(Arch, &str, &[&str], Option<u64>, Option<ControlFlow>)] = &[
        (
            X86_64,
            "jmp",
            &["0x1005"],
            Some(0x1005),
            Some(Branch(Some(0x1005))),
        ),
        (X86_64, "jmp", &["rax"], None, Some(Branch(None))),
        (
            X86_64,
            "call",
            &["0x1005"],
            Some(0x1005),
            Some(Call(Some(0x1005))),
        ),
        (X86_64, "call", &["rax"], None, Some(Call(None))),
        (X86_64, "syscall", &[], None, Some(Call(None))),
        (X86_64, "sysenter", &[], None, Some(Call(None))),
        (X86_64, "int", &["0x3"], None, Some(Call(None))),
        (X86_64, "int3", &[], None, Some(Call(None))),
        (X86_64, "ret", &[], None, Some(Return)),
        (X86_64, "retn", &[], None, Some(Return)),
        (X86_64, "retf", &[], None, Some(Return)),
        (X86_64, "iret", &[], None, Some(Return)),
        (X86_64, "iretd", &[], None, Some(Return)),
        (X86_64, "iretq", &[], None, Some(Return)),
        (X86_64, "sysret", &[], None, Some(Return)),
        (X86_64, "sysexit", &[], None, Some(Return)),
        (X86_64, "mov", &["rax", "rbx"], None, None),
        (X86_64, "pop", &["rax"], None, None),
        (X86_64, "push", &["rax"], None, None),
        (X86_64, "add", &["rax", "rbx"], None, None),
        (X86_64, "cmp", &["rax", "rbx"], None, None),
        (X86_64, "test", &["rax", "rax"], None, None),
        (X86_64, "nop", &[], None, None),
        (X86_64, "pause", &[], None, None),
        (X86_64, "cpuid", &[], None, None),
        (X86_64, "ud2", &[], None, None),
        (
            X86_32,
            "jmp",
            &["0x1005"],
            Some(0x1005),
            Some(Branch(Some(0x1005))),
        ),
        (
            X86_32,
            "call",
            &["0x1005"],
            Some(0x1005),
            Some(Call(Some(0x1005))),
        ),
        (
            X86_32,
            "je",
            &["0x1005"],
            Some(0x1005),
            Some(CBranch(Some(0x1005))),
        ),
        (X86_32, "ret", &[], None, Some(Return)),
        (X86_32, "mov", &["eax", "ebx"], None, None),
        (
            Aarch64,
            "b",
            &["0x4010"],
            Some(0x4010),
            Some(Branch(Some(0x4010))),
        ),
        (Aarch64, "br", &["x16"], None, Some(Branch(None))),
        (Aarch64, "braa", &["x16", "x15"], None, Some(Branch(None))),
        (Aarch64, "brab", &["x16", "x15"], None, Some(Branch(None))),
        (Aarch64, "braaz", &["x16"], None, Some(Branch(None))),
        (Aarch64, "brabz", &["x16"], None, Some(Branch(None))),
        (
            Aarch64,
            "cbz",
            &["w0", "0x4010"],
            Some(0x4010),
            Some(CBranch(Some(0x4010))),
        ),
        (
            Aarch64,
            "cbnz",
            &["x0", "0x4010"],
            Some(0x4010),
            Some(CBranch(Some(0x4010))),
        ),
        (
            Aarch64,
            "tbz",
            &["w0", "#0", "0x4010"],
            Some(0x4010),
            Some(CBranch(Some(0x4010))),
        ),
        (
            Aarch64,
            "tbnz",
            &["x0", "#3", "0x4010"],
            Some(0x4010),
            Some(CBranch(Some(0x4010))),
        ),
        (
            Aarch64,
            "b.eq",
            &["0x4010"],
            Some(0x4010),
            Some(CBranch(Some(0x4010))),
        ),
        (
            Aarch64,
            "b.hs",
            &["0x4010"],
            Some(0x4010),
            Some(CBranch(Some(0x4010))),
        ),
        (
            Aarch64,
            "bc.eq",
            &["0x4010"],
            Some(0x4010),
            Some(CBranch(Some(0x4010))),
        ),
        (
            Aarch64,
            "bl",
            &["0x4010"],
            Some(0x4010),
            Some(Call(Some(0x4010))),
        ),
        (Aarch64, "blr", &["x16"], None, Some(Call(None))),
        (Aarch64, "blraa", &["x16", "x15"], None, Some(Call(None))),
        (Aarch64, "blrab", &["x16", "x15"], None, Some(Call(None))),
        (Aarch64, "blraaz", &["x16"], None, Some(Call(None))),
        (Aarch64, "blrabz", &["x16"], None, Some(Call(None))),
        (Aarch64, "svc", &["#0"], None, Some(Call(None))),
        (Aarch64, "hvc", &["#0"], None, Some(Call(None))),
        (Aarch64, "smc", &["#0"], None, Some(Call(None))),
        (Aarch64, "ret", &[], None, Some(Return)),
        (Aarch64, "eret", &[], None, Some(Return)),
        (Aarch64, "retaa", &[], None, Some(Return)),
        (Aarch64, "eretab", &[], None, Some(Return)),
        (Aarch64, "mov", &["x0", "x1"], None, None),
        (Aarch64, "add", &["x0", "x0", "#0x10"], None, None),
        (Aarch64, "ldr", &["x0", "[x1]"], None, None),
        (Aarch64, "nop", &[], None, None),
        (Aarch64, "mrs", &["x0", "tpidr_el0"], None, None),
        (
            Arm32,
            "b",
            &["0x5008"],
            Some(0x5008),
            Some(Branch(Some(0x5008))),
        ),
        (
            Arm32,
            "beq",
            &["0x5008"],
            Some(0x5008),
            Some(CBranch(Some(0x5008))),
        ),
        (
            Arm32,
            "bne",
            &["0x5008"],
            Some(0x5008),
            Some(CBranch(Some(0x5008))),
        ),
        (
            Arm32,
            "bl",
            &["0x5008"],
            Some(0x5008),
            Some(Call(Some(0x5008))),
        ),
        (
            Arm32,
            "bleq",
            &["0x5008"],
            Some(0x5008),
            Some(Call(Some(0x5008))),
        ),
        (
            Arm32,
            "blx",
            &["0x5008"],
            Some(0x5008),
            Some(Call(Some(0x5008))),
        ),
        (Arm32, "bx", &["lr"], None, Some(Return)),
        (Arm32, "bx", &["r0"], None, Some(Branch(None))),
        (Arm32, "bxne", &["lr"], None, Some(CBranch(None))),
        (
            Arm32,
            "cbz",
            &["r0", "0x5008"],
            Some(0x5008),
            Some(CBranch(Some(0x5008))),
        ),
        (
            Arm32,
            "cbnz",
            &["r0", "0x5008"],
            Some(0x5008),
            Some(CBranch(Some(0x5008))),
        ),
        (Arm32, "tbb", &["[r0, r1]"], None, Some(Branch(None))),
        (
            Arm32,
            "tbh",
            &["[r0, r1, lsl #1]"],
            None,
            Some(Branch(None)),
        ),
        (Arm32, "svc", &["#0"], None, Some(Call(None))),
        (Arm32, "mov", &["pc", "lr"], None, Some(Return)),
        (Arm32, "movne", &["pc", "lr"], None, Some(CBranch(None))),
        (Arm32, "adds", &["pc", "r0", "r1"], None, Some(Branch(None))),
        (
            Arm32,
            "ldr",
            &["pc", "[pc, #-4]"],
            Some(0x5008),
            Some(Branch(Some(0x5008))),
        ),
        (Arm32, "pop", &["{r4, pc}"], None, Some(Return)),
        (Arm32, "popeq", &["{r4, pc}"], None, Some(CBranch(None))),
        (Arm32, "mov", &["r0", "r1"], None, None),
        (Arm32, "ldr", &["r0", "[pc, #4]"], None, None),
        (Arm32, "push", &["{r4, lr}"], None, None),
        (Arm32, "nop", &[], None, None),
        (Arm32, "xyzzy", &[], None, None),
        (
            Thumb,
            "b",
            &["0x5008"],
            Some(0x5008),
            Some(Branch(Some(0x5008))),
        ),
        (
            Thumb,
            "bne",
            &["0x5008"],
            Some(0x5008),
            Some(CBranch(Some(0x5008))),
        ),
        (
            Thumb,
            "bl",
            &["0x5008"],
            Some(0x5008),
            Some(Call(Some(0x5008))),
        ),
        (
            Thumb,
            "blx",
            &["0x5008"],
            Some(0x5008),
            Some(Call(Some(0x5008))),
        ),
        (
            Thumb,
            "bl.w",
            &["0x5008"],
            Some(0x5008),
            Some(Call(Some(0x5008))),
        ),
        (Thumb, "bx", &["lr"], None, Some(Return)),
        (
            Thumb,
            "cbz",
            &["r0", "0x5008"],
            Some(0x5008),
            Some(CBranch(Some(0x5008))),
        ),
        (Thumb, "tbb", &["[r0, r1]"], None, Some(Branch(None))),
        (Thumb, "svc", &["#0"], None, Some(Call(None))),
        (Thumb, "mov", &["pc", "lr"], None, Some(Return)),
        (Thumb, "pop", &["{r4, pc}"], None, Some(Return)),
        (Thumb, "it", &["tt"], None, None),
        (Thumb, "movs", &["r0", "r1"], None, None),
        (Thumb, "nop", &[], None, None),
        (
            Mips32,
            "j",
            &[". + 0x8"],
            Some(0x1008),
            Some(Branch(Some(0x1008))),
        ),
        (
            Mips32,
            "jal",
            &[". + 0x8"],
            Some(0x1008),
            Some(Call(Some(0x1008))),
        ),
        (Mips32, "jalr", &["$t9"], None, Some(Call(None))),
        (Mips32, "jalr", &["$zero", "$t9"], None, Some(Branch(None))),
        (Mips32, "jalr", &["$zero", "$ra"], None, Some(Return)),
        (Mips32, "jr", &["$ra"], None, Some(Return)),
        (Mips32, "jr", &["$t9"], None, Some(Branch(None))),
        (
            Mips32,
            "beq",
            &["$a0", "$a1", ". + 0x8"],
            Some(0x1008),
            Some(CBranch(Some(0x1008))),
        ),
        (
            Mips32,
            "beq",
            &["$zero", "$zero", ". + 0x8"],
            Some(0x1008),
            Some(Branch(Some(0x1008))),
        ),
        (
            Mips32,
            "bne",
            &["$a0", "$a1", ". + 0x8"],
            Some(0x1008),
            Some(CBranch(Some(0x1008))),
        ),
        (
            Mips32,
            "bgezal",
            &["$zero", ". + 0x8"],
            Some(0x1008),
            Some(Call(Some(0x1008))),
        ),
        (Mips32, "syscall", &["0"], None, Some(Call(None))),
        (Mips32, "break", &["0"], None, Some(Call(None))),
        (Mips32, "eret", &[], None, Some(Return)),
        (Mips32, "addiu", &["$sp", "$sp", "-0x10"], None, None),
        (Mips32, "nop", &[], None, None),
        (Mips32, "sqrt.s", &["$fv0", "$fv1"], None, None),
        (
            Ppc32,
            "b",
            &["0x1008"],
            Some(0x1008),
            Some(Branch(Some(0x1008))),
        ),
        (
            Ppc32,
            "ba",
            &["0x1008"],
            Some(0x1008),
            Some(Branch(Some(0x1008))),
        ),
        (
            Ppc32,
            "bl",
            &["0x1008"],
            Some(0x1008),
            Some(Call(Some(0x1008))),
        ),
        (
            Ppc32,
            "bla",
            &["0x1008"],
            Some(0x1008),
            Some(Call(Some(0x1008))),
        ),
        (
            Ppc32,
            "bne",
            &["0x1008"],
            Some(0x1008),
            Some(CBranch(Some(0x1008))),
        ),
        (
            Ppc32,
            "bnel",
            &["0x1008"],
            Some(0x1008),
            Some(Call(Some(0x1008))),
        ),
        (
            Ppc32,
            "bnea",
            &["0x1008"],
            Some(0x1008),
            Some(CBranch(Some(0x1008))),
        ),
        (
            Ppc32,
            "blt",
            &["0x1008"],
            Some(0x1008),
            Some(CBranch(Some(0x1008))),
        ),
        (
            Ppc32,
            "bdnz",
            &["0x1008"],
            Some(0x1008),
            Some(CBranch(Some(0x1008))),
        ),
        (
            Ppc32,
            "bdnzl",
            &["0x1008"],
            Some(0x1008),
            Some(Call(Some(0x1008))),
        ),
        (
            Ppc32,
            "bc",
            &["20", "eq", "0x1008"],
            Some(0x1008),
            Some(CBranch(Some(0x1008))),
        ),
        (Ppc32, "bclr", &["20", "eq"], None, Some(CBranch(None))),
        (Ppc32, "blr", &[], None, Some(Return)),
        (Ppc32, "blrl", &[], None, Some(Call(None))),
        (Ppc32, "bnelr", &[], None, Some(CBranch(None))),
        (Ppc32, "bnelrl", &[], None, Some(Call(None))),
        (Ppc32, "bctr", &[], None, Some(Branch(None))),
        (Ppc32, "bctrl", &[], None, Some(Call(None))),
        (Ppc32, "beqctr", &[], None, Some(CBranch(None))),
        (Ppc32, "beqctrl", &[], None, Some(Call(None))),
        (Ppc32, "bcctr", &["20", "eq"], None, Some(CBranch(None))),
        (
            Ppc64,
            "b",
            &["0x1008"],
            Some(0x1008),
            Some(Branch(Some(0x1008))),
        ),
        (
            Ppc64,
            "bl",
            &["0x1008"],
            Some(0x1008),
            Some(Call(Some(0x1008))),
        ),
        (Ppc64, "blr", &[], None, Some(Return)),
        (Ppc32, "sc", &[], None, Some(Call(None))),
        (Ppc32, "tw", &["3", "r4", "r0"], None, Some(Call(None))),
        (Ppc32, "rfi", &[], None, Some(Return)),
        (Ppc32, "add", &["r3", "r4", "r5"], None, None),
        (Ppc32, "add.", &["r3", "r4", "r5"], None, None),
        (Ppc32, "addo", &["r3", "r4", "r5"], None, None),
        (Ppc32, "stwu", &["r1", "-0x10(r1)"], None, None),
        (Ppc32, "nop", &[], None, None),
        (Ppc32, "vaddfp", &["v0", "v1", "v2"], None, None),
    ];
    for (arch, mnem, ops, target, expected) in cases {
        let insn = synth_target(mnem, ops, *target);
        assert_eq!(
            control_flow(*arch, &insn),
            *expected,
            "{:?} {} {:?}",
            arch,
            mnem,
            ops
        );
    }
}

#[test]
fn x86_jcc_sweep_is_cbranch() {
    use Arch::X86_64;
    use ControlFlow::CBranch;
    for m in [
        "jo", "jno", "jb", "jnae", "jc", "jnb", "jae", "jnc", "je", "jz", "jne", "jnz", "jbe",
        "jna", "jnbe", "ja", "js", "jns", "jp", "jpe", "jnp", "jpo", "jl", "jnge", "jnl", "jge",
        "jle", "jng", "jnle", "jg", "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne",
    ] {
        let insn = synth_target(m, &["0x1005"], Some(0x1005));
        assert_eq!(
            control_flow(X86_64, &insn),
            Some(CBranch(Some(0x1005))),
            "{m}"
        );
    }
}

#[test]
fn arm32_tricky_pins() {
    use Arch::Arm32;
    use ControlFlow::{Branch, CBranch, Return};
    let ret = synth_target("mov", &["pc", "lr"], None);
    assert_eq!(control_flow(Arm32, &ret), Some(Return));
    let pop = synth_target("pop", &["{r4, pc}"], None);
    assert_eq!(control_flow(Arm32, &pop), Some(Return));
    let movne = synth_target("movne", &["pc", "lr"], None);
    assert_eq!(control_flow(Arm32, &movne), Some(CBranch(None)));
    let popeq = synth_target("popeq", &["{r4, pc}"], None);
    assert_eq!(control_flow(Arm32, &popeq), Some(CBranch(None)));
    let adds = synth_target("adds", &["pc", "r0", "r1"], None);
    assert_eq!(control_flow(Arm32, &adds), Some(Branch(None)));
    let ldr = synth_target("ldr", &["pc", "[pc, #-4]"], Some(0x5008));
    assert_eq!(control_flow(Arm32, &ldr), Some(Branch(Some(0x5008))));
}

#[test]
fn conditioned_data_mnemonics_are_fallthrough() {
    use Arch::Arm32;
    let ldreq = synth_target("ldreq", &["r0", "[pc, #4]"], None);
    assert_eq!(control_flow(Arm32, &ldreq), None);
    let bics = synth_target("bics", &["r0", "r1"], None);
    assert_eq!(control_flow(Arm32, &bics), None);
    let addeq = synth("addeq", &["r0", "r1", "r2"]);
    assert_eq!(control_flow(Arm32, &addeq), None);
    let teq = synth("teq", &["r0", "r1"]);
    assert_eq!(control_flow(Arm32, &teq), None);
}

#[test]
fn mips_zero_zero_beq_is_branch() {
    use Arch::Mips32;
    use ControlFlow::{Branch, CBranch};
    let uncond = synth_target("beq", &["$zero", "$zero", ". + 0x8"], Some(0x1008));
    assert_eq!(control_flow(Mips32, &uncond), Some(Branch(Some(0x1008))));
    let cond = synth_target("beq", &["$a0", "$a1", ". + 0x8"], Some(0x1008));
    assert_eq!(control_flow(Mips32, &cond), Some(CBranch(Some(0x1008))));
}

#[test]
fn riscv_ret_shapes_are_return() {
    use Arch::Riscv64;
    use ControlFlow::{Branch, Call, Return};
    let ret = synth("ret", &[]);
    assert_eq!(control_flow(Riscv64, &ret), Some(Return));
    let jalr_ret = synth("jalr", &["zero", "0(ra)"]);
    assert_eq!(control_flow(Riscv64, &jalr_ret), Some(Return));
    let cjr_ret = synth("c.jr", &["ra"]);
    assert_eq!(control_flow(Riscv64, &cjr_ret), Some(Return));
    let jr_jump = synth("jr", &["ra"]);
    assert_eq!(control_flow(Riscv64, &jr_jump), Some(Branch(None)));
    let jalr_call = synth("jalr", &["ra", "0(t0)"]);
    assert_eq!(control_flow(Riscv64, &jalr_call), Some(Call(None)));
    let cjalr_call = synth("c.jalr", &["ra"]);
    assert_eq!(control_flow(Riscv64, &cjalr_call), Some(Call(None)));
}

#[test]
fn ppc_hint_and_link_forms() {
    use Arch::Ppc32;
    use ControlFlow::{Branch, CBranch, Call, Return};
    let bne_hint = synth_target("bne+", &["0x1008"], Some(0x1008));
    assert_eq!(control_flow(Ppc32, &bne_hint), Some(CBranch(Some(0x1008))));
    let bne_hint_down = synth_target("bne-", &["0x1008"], Some(0x1008));
    assert_eq!(
        control_flow(Ppc32, &bne_hint_down),
        Some(CBranch(Some(0x1008)))
    );
    let bnel_hint = synth_target("bnel+", &["0x1008"], Some(0x1008));
    assert_eq!(control_flow(Ppc32, &bnel_hint), Some(Call(Some(0x1008))));
    let blr = synth("blr", &[]);
    assert_eq!(control_flow(Ppc32, &blr), Some(Return));
    let bctrl = synth("bctrl", &[]);
    assert_eq!(control_flow(Ppc32, &bctrl), Some(Call(None)));
    let bctr = synth("bctr", &[]);
    assert_eq!(control_flow(Ppc32, &bctr), Some(Branch(None)));
}

#[test]
fn real_decoder_blobs_agree() {
    use Arch::{Aarch64, Arm32, Mips32, Ppc32, Thumb, X86_32, X86_64};
    use ControlFlow::{Branch, CBranch, Call, Return};
    let x86_blob: &[u8] = &[
        0x48, 0x89, 0xd8, // mov rax, rbx
        0x74, 0x02, // je +2
        0xe8, 0x00, 0x00, 0x00, 0x00, // call +0
        0xeb, 0x00, // jmp +0
        0xc3, // ret
        0x90, // nop
        0x0f, 0xa2, // cpuid (unmapped)
    ];
    let insns = disasm_range(X86_64, x86_blob, 0x1000, 100).expect("x86 decodes");
    assert!(insns.len() >= 7, "{}", insns.len());
    let expected: &[Option<ControlFlow>] = &[
        None,
        Some(CBranch(insns[1].branch_target)),
        Some(Call(insns[2].branch_target)),
        Some(Branch(insns[3].branch_target)),
        Some(Return),
        None,
        None,
    ];
    for (insn, want) in insns.iter().zip(expected.iter()) {
        assert_eq!(
            &control_flow(X86_64, insn),
            want,
            "{} {}",
            insn.mnem,
            insn.addr
        );
    }
    let insns = X86_32
        .disassembler()
        .disasm_range(x86_blob, 0x1000)
        .expect("x86_32 decodes");
    for insn in &insns {
        let want = match insn.mnem.as_str() {
            "je" => Some(CBranch(insn.branch_target)),
            "call" => Some(Call(insn.branch_target)),
            "jmp" => Some(Branch(insn.branch_target)),
            "ret" => Some(Return),
            _ => None,
        };
        assert_eq!(control_flow(X86_32, insn), want, "{}", insn.mnem);
    }
    let arm_blob: &[u8] = &[
        0x04, 0x00, 0x00, 0x14, // b #0x10
        0x04, 0x00, 0x00, 0x94, // bl #0x10
        0x40, 0x00, 0x00, 0x34, // cbz w0, #0x10
        0x40, 0x00, 0x00, 0x54, // b.eq #0x10
        0xc0, 0x03, 0x5f, 0xd6, // ret
        0x00, 0x00, 0x1f, 0xd6, // br x0
        0x00, 0x00, 0x3f, 0xd6, // blr x0
        0x01, 0x00, 0x00, 0xd4, // svc #0
        0xe0, 0x03, 0x01, 0xaa, // mov x0, x1
        0xe0, 0x41, 0x30, 0xd5, // mrs x0, tpidr_el0 (unmapped)
    ];
    let insns = disasm_range(Aarch64, arm_blob, 0x4000, 100).expect("aarch64 decodes");
    assert_eq!(insns.len(), 10);
    let mut saw_control = 0;
    let mut saw_seq = 0;
    for insn in &insns {
        if control_flow(Aarch64, insn).is_some() {
            saw_control += 1;
        } else {
            saw_seq += 1;
        }
    }
    assert!(saw_control >= 7, "{saw_control}");
    assert!(saw_seq >= 2, "{saw_seq}");
    let arm32_blob: &[u8] = &[
        0x02, 0x00, 0x00, 0xea, // b #0x10
        0x02, 0x00, 0x00, 0xeb, // bl #0x10
        0x02, 0x00, 0x00, 0x1a, // bne #0x10
        0x1e, 0xff, 0x2f, 0xe1, // bx lr
        0x0e, 0xf0, 0xa0, 0xe1, // mov pc, lr
        0x04, 0xf0, 0x1f, 0xe5, // ldr pc, [pc, #-4]
        0x00, 0x00, 0x00, 0xef, // svc #0
        0x02, 0x00, 0x81, 0xe0, // add r0, r1, r2
    ];
    let insns = disasm_range(Arm32, arm32_blob, 0x5000, 100).expect("arm32 decodes");
    assert_eq!(insns.len(), 8);
    for insn in &insns {
        let _ = control_flow(Arm32, insn);
    }
    assert_eq!(
        control_flow(Arm32, &insns[0]),
        Some(Branch(insns[0].branch_target))
    );
    assert_eq!(control_flow(Arm32, &insns[3]), Some(Return));
    assert_eq!(control_flow(Arm32, &insns[4]), Some(Return));
    assert_eq!(control_flow(Arm32, &insns[7]), None);
    let thumb_blob: &[u8] = &[
        0x08, 0xe0, // b #0x10
        0x00, 0xf0, 0x00, 0xf8, // bl #0
        0x70, 0x47, // bx lr
        0x08, 0xb1, // cbz r0, #8
        0x00, 0xdf, // svc #0
        0x08, 0x46, // mov r0, r1
    ];
    let insns = Thumb
        .disassembler()
        .disasm_range(thumb_blob, 0x5000)
        .expect("thumb decodes");
    assert!(insns.len() >= 6, "{}", insns.len());
    for insn in &insns {
        let _ = control_flow(Thumb, insn);
    }
    let mips_blob: &[u8] = &[
        0x09, 0x40, 0x00, 0x0C, // jal 0x10024
        0x00, 0x00, 0x00, 0x00, // delay slot
        0x02, 0x00, 0x84, 0x10, // beq a0, a0, +2
        0x00, 0x00, 0x00, 0x00, // delay slot
        0x00, 0x40, 0x00, 0x08, // j 0x10000
        0x00, 0x00, 0x00, 0x00, // delay slot
        0x09, 0xF8, 0x20, 0x03, // jalr t9
        0x00, 0x00, 0x00, 0x00, // delay slot
        0x08, 0x00, 0xE0, 0x03, // jr ra
        0x00, 0x00, 0x00, 0x00, // delay slot
        0x0C, 0x00, 0x00, 0x00, // syscall
        0x01, 0x00, 0x84, 0x24, // addiu a0, a0, 1
    ];
    let insns = disasm_range(Mips32, mips_blob, 0x10000, 100).expect("mips decodes");
    assert_eq!(insns.len(), 12);
    let mut saw_control = 0;
    let mut saw_seq = 0;
    for insn in &insns {
        if control_flow(Mips32, insn).is_some() {
            saw_control += 1;
        } else {
            saw_seq += 1;
        }
    }
    assert_eq!(saw_control, 6, "{saw_control}");
    assert_eq!(saw_seq, 6, "{saw_seq}");
    let ppc_blob: &[u8] = &[
        0x48, 0x00, 0x00, 0x10, // b +0x10
        0x48, 0x00, 0x00, 0x11, // bl +0x10
        0x40, 0x82, 0x00, 0x40, // bne +0x40
        0x40, 0x82, 0x00, 0x41, // bnel +0x40
        0x4E, 0x80, 0x00, 0x20, // blr
        0x4E, 0x80, 0x04, 0x20, // bctr
        0x4E, 0x80, 0x04, 0x21, // bctrl
        0x44, 0x00, 0x00, 0x02, // sc
        0x60, 0x00, 0x00, 0x00, // nop
        0x38, 0x64, 0x00, 0x01, // addi r3, r4, 1
        0x94, 0x21, 0xFF, 0xF0, // stwu r1, -16(r1)
        0x7C, 0x64, 0x00, 0x38, // and
    ];
    let insns = disasm_range(Ppc32, ppc_blob, 0x10000, 100).expect("ppc decodes");
    assert_eq!(insns.len(), 12);
    let mut saw_control = 0;
    let mut saw_seq = 0;
    for insn in &insns {
        if control_flow(Ppc32, insn).is_some() {
            saw_control += 1;
        } else {
            saw_seq += 1;
        }
    }
    assert_eq!(saw_control, 8, "{saw_control}");
    assert_eq!(saw_seq, 4, "{saw_seq}");
}
