use binscout::decode::disasm::{Arch, Disassembler, disasm_range};
use binscout::decode::ir::{IrOp, coverage, is_mapped, lift, lift_range, lift_riscv_with_prev};

mod common;

use std::collections::HashSet;

use common::{cleanup, temp_db, tmpdir, write_bin};

const ALL_ARCHES: [Arch; 10] = [
    Arch::X86_64,
    Arch::X86_32,
    Arch::Aarch64,
    Arch::Arm32,
    Arch::Thumb,
    Arch::Riscv32,
    Arch::Riscv64,
    Arch::Mips32,
    Arch::Ppc32,
    Arch::Ppc64,
];

fn arch_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "x86_64",
        Arch::X86_32 => "x86_32",
        Arch::Aarch64 => "aarch64",
        Arch::Arm32 => "arm32",
        Arch::Thumb => "thumb",
        Arch::Riscv32 => "riscv32",
        Arch::Riscv64 => "riscv64",
        Arch::Mips32 => "mips32",
        Arch::Ppc32 => "ppc32",
        Arch::Ppc64 => "ppc64",
    }
}

/// Synthetic instruction: raw mnemonic plus operand strings, no decoding.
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

fn x86(bytes: &[u8], va: u64) -> Vec<binscout::decode::ir::IrInsn> {
    let insns = disasm_range(Arch::X86_64, bytes, va, 100).expect("valid x86_64 must decode");
    assert_eq!(insns.len(), 1);
    lift(Arch::X86_64, &insns[0])
}

fn arm(bytes: &[u8], va: u64) -> Vec<binscout::decode::ir::IrInsn> {
    let insns = disasm_range(Arch::Aarch64, bytes, va, 100).expect("valid aarch64 must decode");
    assert_eq!(insns.len(), 1);
    lift(Arch::Aarch64, &insns[0])
}

fn arm32(bytes: &[u8], va: u64) -> Vec<binscout::decode::ir::IrInsn> {
    let insns = disasm_range(Arch::Arm32, bytes, va, 100).expect("valid arm32 must decode");
    assert_eq!(insns.len(), 1);
    lift(Arch::Arm32, &insns[0])
}

fn thumb(bytes: &[u8], va: u64) -> Vec<binscout::decode::ir::IrInsn> {
    let dis = Arch::Thumb.disassembler();
    let insns = dis
        .disasm_range(bytes, va)
        .expect("valid thumb must decode");
    lift(Arch::Thumb, &insns[0])
}

fn riscv64(bytes: &[u8], va: u64) -> Vec<binscout::decode::disasm::Insn> {
    disasm_range(Arch::Riscv64, bytes, va, 100).expect("valid riscv64 must decode")
}

fn mips32(bytes: &[u8], va: u64) -> Vec<binscout::decode::disasm::Insn> {
    disasm_range(Arch::Mips32, bytes, va, 100).expect("valid mips32 must decode")
}

fn ppc32(bytes: &[u8], va: u64) -> Vec<binscout::decode::disasm::Insn> {
    disasm_range(Arch::Ppc32, bytes, va, 100).expect("valid ppc32 must decode")
}

#[test]
fn ppc_prologue_pattern_lifts_store_with_sp_delta() {
    // stwu r1, -16(r1): the standard frame-setup prologue.
    let insns = ppc32(&[0x94, 0x21, 0xFF, 0xF0], 0x10000);
    assert_eq!(insns.len(), 1);
    assert_eq!(insns[0].mnem, "stwu");
    assert_eq!(insns[0].ops, ["r1", "-0x10(r1)"]);
    let v = lift(Arch::Ppc32, &insns[0]);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Store);
    assert_eq!(v[0].warning, None);
    assert_eq!(v[0].effects.sp_delta, Some(-16));
}

#[test]
fn ppc_jumps_split_call_branch_return_by_suffix() {
    // bl +8: link means a call with a direct target.
    let insns = ppc32(&[0x48, 0x00, 0x00, 0x11], 0x10000);
    assert_eq!(insns[0].mnem, "bl");
    assert_eq!(insns[0].branch_target, Some(0x10010));
    let v = lift(Arch::Ppc32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Call, Some(0x10010)));
    // b +8: no link means a plain branch.
    let insns = ppc32(&[0x48, 0x00, 0x00, 0x10], 0x10000);
    assert_eq!(insns[0].mnem, "b");
    assert_eq!(insns[0].branch_target, Some(0x10010));
    let v = lift(Arch::Ppc32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Branch, Some(0x10010)));
    // blr: the standard return carries no target.
    let insns = ppc32(&[0x4E, 0x80, 0x00, 0x20], 0x10000);
    assert_eq!(insns[0].mnem, "blr");
    assert_eq!(insns[0].branch_target, None);
    let v = lift(Arch::Ppc32, &insns[0]);
    assert_eq!(v[0].op, IrOp::Return);
    assert_eq!(v[0].warning, None);
    // bctr: an indirect branch through CTR, no target.
    let insns = ppc32(&[0x4E, 0x80, 0x04, 0x20], 0x10000);
    assert_eq!(insns[0].mnem, "bctr");
    let v = lift(Arch::Ppc32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Branch, None));
    // bctrl: link through CTR means an indirect call.
    let insns = ppc32(&[0x4E, 0x80, 0x04, 0x21], 0x10000);
    assert_eq!(insns[0].mnem, "bctrl");
    let v = lift(Arch::Ppc32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Call, None));
    // bne carries a direct conditional target.
    let insns = ppc32(&[0x40, 0x82, 0x00, 0x40], 0x10000);
    assert_eq!(insns[0].mnem, "bne");
    assert_eq!(insns[0].branch_target, Some(0x10040));
    let v = lift(Arch::Ppc32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::CBranch, Some(0x10040)));
    // bnel (link) is a conditional call, not a CBranch.
    let insns = ppc32(&[0x40, 0x82, 0x00, 0x41], 0x10000);
    let v = lift(Arch::Ppc32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Call, Some(0x10040)));
    // bnelr is a conditional indirect branch (return shape), no target.
    let insns = ppc32(&[0x4C, 0x82, 0x00, 0x20], 0x10000);
    assert_eq!(insns[0].mnem, "bnelr");
    let v = lift(Arch::Ppc32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::CBranch, None));
}

#[test]
fn ppc_data_and_system_instructions_lift() {
    // Integer loads/stores.
    let insns = ppc32(&[0x80, 0x61, 0x00, 0x10], 0x10000);
    assert_eq!(insns[0].mnem, "lwz");
    assert_eq!(lift(Arch::Ppc32, &insns[0])[0].op, IrOp::Load);
    let insns = ppc32(&[0x90, 0x61, 0x00, 0x10], 0x10000);
    assert_eq!(insns[0].mnem, "stw");
    assert_eq!(lift(Arch::Ppc32, &insns[0])[0].op, IrOp::Store);
    // Dotted/record forms lift through the stripped base.
    let insns = ppc32(&[0x7C, 0x64, 0x1A, 0x15], 0x10000);
    assert_eq!(insns[0].mnem, "add.");
    assert_eq!(lift(Arch::Ppc32, &insns[0])[0].op, IrOp::Add);
    // Traps mirror x86 int3 as calls; sync is a barrier nop.
    let insns = ppc32(&[0x44, 0x00, 0x00, 0x02], 0x10000);
    assert_eq!(insns[0].mnem, "sc");
    assert_eq!(lift(Arch::Ppc32, &insns[0])[0].op, IrOp::Call);
    let insns = ppc32(&[0x7C, 0x00, 0x04, 0xAC], 0x10000);
    assert_eq!(insns[0].mnem, "sync");
    let v = lift(Arch::Ppc32, &insns[0]);
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Nop, None));
    // AltiVec stays unmapped with a warning.
    let v = lift(Arch::Ppc32, &synth("vaddfp", &[]));
    assert_eq!(v[0].op, IrOp::Nop);
    assert!(v[0].warning.is_some());
    // SPR moves lift as copies.
    let insns = ppc32(&[0x7C, 0x08, 0x02, 0xA6], 0x10000);
    assert_eq!(insns[0].mnem, "mflr");
    let v = lift(Arch::Ppc32, &insns[0]);
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Copy, None));
}

#[test]
fn mips_prologue_pattern_lifts_add_with_sp_delta() {
    // addiu sp, sp, -16: the standard frame-setup prologue.
    let insns = mips32(&[0xF0, 0xFF, 0xBD, 0x27], 0x10000);
    assert_eq!(insns.len(), 1);
    assert_eq!(insns[0].mnem, "addiu");
    assert_eq!(insns[0].ops, ["$sp", "$sp", "-0x10"]);
    let v = lift(Arch::Mips32, &insns[0]);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Add);
    assert_eq!(v[0].warning, None);
    assert_eq!(v[0].effects.sp_delta, Some(-16));
}

#[test]
fn mips_jumps_split_call_branch_return_by_operand() {
    // jal +8: link means a call with a direct target.
    let insns = mips32(&[0x02, 0x40, 0x00, 0x0C], 0x10000);
    assert_eq!(insns[0].mnem, "jal");
    assert_eq!(insns[0].branch_target, Some(0x10008));
    let v = lift(Arch::Mips32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Call, Some(0x10008)));
    // j +8: no link means a plain branch.
    let insns = mips32(&[0x02, 0x40, 0x00, 0x08], 0x10000);
    assert_eq!(insns[0].mnem, "j");
    assert_eq!(insns[0].branch_target, Some(0x10008));
    let v = lift(Arch::Mips32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Branch, Some(0x10008)));
    // jr ra: the standard return reads the return register.
    let insns = mips32(&[0x08, 0x00, 0xE0, 0x03], 0x10000);
    assert_eq!(insns[0].mnem, "jr");
    assert_eq!(insns[0].branch_target, None);
    let v = lift(Arch::Mips32, &insns[0]);
    assert_eq!(v[0].op, IrOp::Return);
    assert_eq!(v[0].warning, None);
    // jalr t9: no link target in text means an indirect call.
    let insns = mips32(&[0x09, 0xF8, 0x20, 0x03], 0x10000);
    assert_eq!(insns[0].mnem, "jalr");
    let v = lift(Arch::Mips32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Call, None));
    // jalr zero, ra: no link written means a return, not a call.
    let insns = mips32(&[0x09, 0x00, 0xE0, 0x03], 0x10000);
    let v = lift(Arch::Mips32, &insns[0]);
    assert_eq!(v[0].op, IrOp::Return);
    // beq carries a direct conditional target.
    let insns = mips32(&[0x02, 0x00, 0x84, 0x10], 0x10000);
    assert_eq!(insns[0].mnem, "beq");
    assert_eq!(insns[0].branch_target, Some(0x1000c));
    let v = lift(Arch::Mips32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::CBranch, Some(0x1000c)));
    // beq zero, zero is an unconditional branch, not a CBranch.
    let insns = mips32(&[0x03, 0x00, 0x00, 0x10], 0x10000);
    let v = lift(Arch::Mips32, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Branch, Some(0x10010)));
}

#[test]
fn mips_data_and_system_instructions_lift() {
    // Integer loads/stores.
    let insns = mips32(&[0x10, 0x00, 0xA4, 0x8F], 0x10000);
    assert_eq!(insns[0].mnem, "lw");
    assert_eq!(lift(Arch::Mips32, &insns[0])[0].op, IrOp::Load);
    let insns = mips32(&[0x14, 0x00, 0xBF, 0xAF], 0x10000);
    assert_eq!(insns[0].mnem, "sw");
    assert_eq!(lift(Arch::Mips32, &insns[0])[0].op, IrOp::Store);
    // Traps mirror x86 int3 as calls; sync is a barrier nop.
    let insns = mips32(&[0x0C, 0x00, 0x00, 0x00], 0x10000);
    assert_eq!(insns[0].mnem, "syscall");
    assert_eq!(lift(Arch::Mips32, &insns[0])[0].op, IrOp::Call);
    let insns = mips32(&[0x0F, 0x00, 0x00, 0x00], 0x10000);
    assert_eq!(insns[0].mnem, "sync");
    let v = lift(Arch::Mips32, &insns[0]);
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Nop, None));
    // sqrt stays unmapped with a warning.
    let v = lift(Arch::Mips32, &synth("sqrt.s", &[]));
    assert_eq!(v[0].op, IrOp::Nop);
    assert!(v[0].warning.is_some());
    // Coprocessor moves lift as copies.
    let insns = mips32(&[0x00, 0x60, 0x08, 0x40], 0x10000);
    assert_eq!(insns[0].mnem, "mfc0");
    let v = lift(Arch::Mips32, &insns[0]);
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Copy, None));
}

#[test]
fn mips_lui_pair_resolves_exact_target() {
    // lui $t0, 0x4; addiu $t0, $t0, 0x10: the add carries the exact address.
    let bytes = [0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x08, 0x25];
    let insns = disasm_range(Arch::Mips32, &bytes, 0x40000, 8).expect("mips decodes");
    assert_eq!(insns.len(), 2);
    assert_eq!(insns[0].mem_target, Some(0x40000));
    let rows = lift_range(Arch::Mips32, &insns);
    assert_eq!(rows.len(), 2);
    assert_eq!((rows[0].op, rows[0].target), (IrOp::Copy, None));
    assert_eq!((rows[1].op, rows[1].target), (IrOp::Add, Some(0x40010)));
    // lui $t0, 0x4; lw $t1, 0x10($t0): the load carries the exact address.
    let bytes = [0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x09, 0x8D];
    let insns = disasm_range(Arch::Mips32, &bytes, 0x40000, 8).expect("mips decodes");
    let rows = lift_range(Arch::Mips32, &insns);
    assert_eq!((rows[1].op, rows[1].target), (IrOp::Load, Some(0x40010)));
    // Without the predecessor the same row keeps no target.
    let rows = lift(Arch::Mips32, &insns[1]);
    assert_eq!((rows[0].op, rows[0].target), (IrOp::Load, None));
    // A gap between the rows breaks the pair.
    let mut split = insns.clone();
    split[1].addr = 0x40008;
    let rows = lift_range(Arch::Mips32, &split);
    assert_eq!((rows[1].op, rows[1].target), (IrOp::Load, None));
}

#[test]
fn riscv_prologue_pattern_lifts_add_with_sp_delta() {
    // addi sp, sp, -16: the standard frame-setup prologue.
    let insns = riscv64(&[0x13, 0x01, 0x01, 0xFF], 0x10000);
    assert_eq!(insns.len(), 1);
    assert_eq!(insns[0].mnem, "addi");
    assert_eq!(insns[0].ops, ["sp", "sp", "-16"]);
    let v = lift(Arch::Riscv64, &insns[0]);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Add);
    assert_eq!(v[0].warning, None);
    assert_eq!(v[0].effects.sp_delta, Some(-16));
}

#[test]
fn riscv_jumps_split_call_branch_return_by_operand() {
    // jal ra, +8: link register means a call with a direct target.
    let insns = riscv64(&[0xEF, 0x00, 0x80, 0x00], 0x10000);
    assert_eq!(insns[0].mnem, "jal");
    assert_eq!(insns[0].branch_target, Some(0x10008));
    let v = lift(Arch::Riscv64, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Call, Some(0x10008)));
    // jal x0, +8: no link means a plain branch.
    let insns = riscv64(&[0x6F, 0x00, 0x80, 0x00], 0x10000);
    assert_eq!(insns[0].mnem, "jal");
    assert_eq!(insns[0].branch_target, Some(0x10008));
    let v = lift(Arch::Riscv64, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Branch, Some(0x10008)));
    // jalr x0, 0(x1): return reads ra into x0 (objdump prints `ret`).
    let insns = riscv64(&[0x67, 0x80, 0x00, 0x00], 0x10000);
    assert_eq!(insns[0].mnem, "jalr");
    assert_eq!(insns[0].branch_target, None);
    let v = lift(Arch::Riscv64, &insns[0]);
    assert_eq!(v[0].op, IrOp::Return);
    assert_eq!(v[0].warning, None);
    // jalr ra, 0(t0): link register means an indirect call.
    let insns = riscv64(&[0xE7, 0x80, 0x02, 0x00], 0x10000);
    let v = lift(Arch::Riscv64, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::Call, None));
    // beq carries a direct conditional target.
    let insns = riscv64(&[0x63, 0x04, 0xB5, 0x00], 0x10000);
    assert_eq!(insns[0].mnem, "beq");
    assert_eq!(insns[0].branch_target, Some(0x10008));
    let v = lift(Arch::Riscv64, &insns[0]);
    assert_eq!((v[0].op, v[0].target), (IrOp::CBranch, Some(0x10008)));
}

#[test]
fn riscv_data_and_system_instructions_lift() {
    // auipc resolves its page base as a memory target and a copy.
    let insns = riscv64(&[0x97, 0x01, 0x01, 0x00], 0x10000);
    assert_eq!(insns[0].mnem, "auipc");
    assert_eq!(insns[0].mem_target, Some(0x20000));
    let v = lift(Arch::Riscv64, &insns[0]);
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Copy, None));
    // Integer and compressed loads/stores.
    let insns = riscv64(&[0x03, 0x25, 0x01, 0x00], 0x10000);
    assert_eq!(insns[0].mnem, "lw");
    assert_eq!(lift(Arch::Riscv64, &insns[0])[0].op, IrOp::Load);
    let insns = riscv64(&[0x23, 0x20, 0xA1, 0x00], 0x10000);
    assert_eq!(insns[0].mnem, "sw");
    assert_eq!(lift(Arch::Riscv64, &insns[0])[0].op, IrOp::Store);
    // Traps mirror x86 int3 as calls; the full fence is a nop.
    // ebreak is 0x00100073; the byte-swapped 0x00001073 would genuinely
    // decode as `csrrw x0, fflags, x0`.
    let insns = riscv64(&[0x73, 0x00, 0x10, 0x00], 0x10000);
    assert_eq!(insns[0].mnem, "ebreak");
    assert_eq!(lift(Arch::Riscv64, &insns[0])[0].op, IrOp::Call);
    let insns = riscv64(&[0x0F, 0x00, 0xF0, 0x0F], 0x10000);
    assert_eq!(insns[0].mnem, "fence");
    let v = lift(Arch::Riscv64, &insns[0]);
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Nop, None));
    // Vector extension stays unmapped with a warning.
    let v = lift(Arch::Riscv64, &synth("vadd.vv", &[]));
    assert_eq!(v[0].op, IrOp::Nop);
    assert!(v[0].warning.is_some());
    // CSR reads lift as copies.
    let insns = riscv64(&[0x73, 0x11, 0x00, 0xC0], 0x10000);
    assert_eq!(insns[0].mnem, "csrrw");
    let v = lift(Arch::Riscv64, &insns[0]);
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Copy, None));
}

#[test]
fn riscv_compressed_forms_decode_and_lift() {
    // 0x0001 matches the `c.addi` spec before the exact-mask `c.nop`
    // spec, so it decodes (and lifts) as an `addi` writing `x0`: a
    // semantic nop through the Add family.
    let insns = riscv64(&[0x01, 0x00], 0x10000);
    assert_eq!((insns[0].mnem.as_str(), insns[0].size), ("c.addi", 2));
    assert_eq!(lift(Arch::Riscv64, &insns[0])[0].op, IrOp::Add);
    let insns = riscv64(&[0x01, 0x71], 0x10000);
    assert_eq!(insns[0].mnem, "c.addi16sp");
    let v = lift(Arch::Riscv64, &insns[0]);
    assert_eq!(v[0].op, IrOp::Add);
    // The 10-bit immediate is signed: 0x7101 allocates -512 (dealloc).
    assert_eq!(v[0].effects.sp_delta, Some(-512));
    // c.addi decodes as its own mnemonic, not the `li` alias.
    let insns = riscv64(&[0x05, 0x01], 0x10000);
    assert_eq!(insns[0].mnem, "c.addi");
    assert_eq!(lift(Arch::Riscv64, &insns[0])[0].op, IrOp::Add);
}

#[test]
fn riscv_auipc_pair_lifts_exact_address() {
    // auipc a0, 2 at 0x10000 (page 0x12000); addi a0, a0, 52.
    let insns = riscv64(&[0x17, 0x25, 0x00, 0x00, 0x13, 0x05, 0x45, 0x03], 0x10000);
    assert_eq!(insns.len(), 2);
    assert_eq!(
        (insns[0].mnem.as_str(), insns[1].mnem.as_str()),
        ("auipc", "addi")
    );
    let v = lift_range(Arch::Riscv64, &insns);
    assert_eq!(v.len(), 2);
    assert_eq!((v[0].op, v[0].target), (IrOp::Copy, None));
    assert_eq!((v[1].op, v[1].target), (IrOp::Add, Some(0x12034)));
    // Single-row lift keeps current behavior: no predecessor, no target.
    assert_eq!(lift(Arch::Riscv64, &insns[1])[0].target, None);
    // A nonadjacent predecessor never resolves.
    let mut gapped = insns[0].clone();
    gapped.addr = 0x20000;
    assert_eq!(
        lift_riscv_with_prev(&insns[1], Some(&gapped))[0].target,
        None
    );
    // Loads and stores resolve through the same path.
    let insns = riscv64(&[0x17, 0x25, 0x00, 0x00, 0x03, 0x25, 0x45, 0x03], 0x10000);
    let v = lift_range(Arch::Riscv64, &insns);
    assert_eq!((v[1].op, v[1].target), (IrOp::Load, Some(0x12034)));
    let insns = riscv64(&[0x17, 0x26, 0x00, 0x00, 0x23, 0x22, 0xA6, 0x02], 0x10010);
    let v = lift_range(Arch::Riscv64, &insns);
    assert_eq!((v[1].op, v[1].target), (IrOp::Store, Some(0x12034)));
}

#[test]
fn x86_mov_lifts_copy() {
    let v = x86(&[0x48, 0x89, 0xd8], 0x1000);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Copy);
    assert_eq!(v[0].addr, 0x1000);
    assert_eq!(v[0].outputs, ["rax"]);
    assert_eq!(v[0].inputs, ["rbx"]);
    assert_eq!(v[0].target, None);
    assert_eq!(v[0].warning, None);
}

#[test]
fn x86_add_lifts_add() {
    let v = x86(&[0x48, 0x01, 0xd8], 0x1000);
    assert_eq!(v[0].op, IrOp::Add);
    assert_eq!(v[0].outputs, ["rax"]);
    assert_eq!(v[0].inputs, ["rbx"]);
}

#[test]
fn x86_jmp_lifts_branch() {
    let v = x86(&[0xeb, 0x00], 0x1000);
    assert_eq!(v[0].op, IrOp::Branch);
    assert_eq!(v[0].target, Some(0x1002));
    assert_eq!(v[0].warning, None);
}

#[test]
fn x86_call_lifts_call() {
    let v = x86(&[0xe8, 0, 0, 0, 0], 0x2000);
    assert_eq!(v[0].op, IrOp::Call);
    assert_eq!(v[0].target, Some(0x2005));
}

#[test]
fn x86_ret_lifts_return() {
    let v = x86(&[0xc3], 0x1000);
    assert_eq!(v[0].op, IrOp::Return);
    assert_eq!(v[0].target, None);
    assert_eq!(v[0].warning, None);
}

#[test]
fn x86_unknown_lifts_nop_with_warning() {
    // cpuid decodes but has no IR mapping.
    let v = x86(&[0x0f, 0xa2], 0x1000);
    assert_eq!(v[0].op, IrOp::Nop);
    assert!(v[0].warning.is_some(), "expected warning, got {:?}", v[0]);
}

#[test]
fn arm_ldr_lifts_load() {
    // ldr x0, [x1]
    let v = arm(&[0x20, 0x00, 0x40, 0xf9], 0x4000);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Load);
    assert_eq!(v[0].addr, 0x4000);
    assert_eq!(v[0].outputs, ["x0"]);
    assert_eq!(v[0].inputs, ["[x1]"]);
    assert_eq!(v[0].warning, None);
}

#[test]
fn arm_add_lifts_add() {
    // add x0, x1, x2
    let v = arm(&[0x20, 0x00, 0x02, 0x8b], 0x4000);
    assert_eq!(v[0].op, IrOp::Add);
    assert_eq!(v[0].outputs, ["x0"]);
    assert_eq!(v[0].inputs, ["x1", "x2"]);
}

#[test]
fn arm_b_lifts_branch() {
    // b .+16
    let v = arm(&[0x04, 0x00, 0x00, 0x14], 0x4000);
    assert_eq!(v[0].op, IrOp::Branch);
    assert_eq!(v[0].target, Some(0x4010));
}

#[test]
fn arm_blr_lifts_indirect_call() {
    // blr x1
    let v = arm(&[0x20, 0x00, 0x3f, 0xd6], 0x4000);
    assert_eq!(v[0].op, IrOp::Call);
    assert_eq!(v[0].target, None);
    assert_eq!(v[0].inputs, ["x1"]);
}

#[test]
fn arm_ret_lifts_return() {
    let v = arm(&[0xc0, 0x03, 0x5f, 0xd6], 0x4000);
    assert_eq!(v[0].op, IrOp::Return);
    assert_eq!(v[0].warning, None);
}

#[test]
fn arm_cbz_lifts_cbranch() {
    // cbz x0, .+0
    let v = arm(&[0x00, 0x00, 0x00, 0xb4], 0x4000);
    assert_eq!(v[0].op, IrOp::CBranch);
    assert_eq!(v[0].target, Some(0x4000));
}

#[test]
fn arm32_mov_lifts_copy() {
    // mov r0, r1
    let v = arm32(&[0x01, 0x00, 0xa0, 0xe1], 0x10000);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Copy);
    assert_eq!(v[0].outputs, ["r0"]);
    assert_eq!(v[0].inputs, ["r1"]);
    assert_eq!(v[0].warning, None);
}

#[test]
fn arm32_bl_lifts_call() {
    // bl with a zero field at 0x10000 targets 0x10008.
    let v = arm32(&[0x00, 0x00, 0x00, 0xeb], 0x10000);
    assert_eq!(v[0].op, IrOp::Call);
    assert_eq!(v[0].target, Some(0x10008));
}

#[test]
fn arm32_bx_lr_lifts_return() {
    let v = arm32(&[0x1e, 0xff, 0x2f, 0xe1], 0x10000);
    assert_eq!(v[0].op, IrOp::Return);
    assert_eq!(v[0].warning, None);
}

#[test]
fn arm32_ldr_address_stays_one_input() {
    // ldr r0, [r1, #4]: the bracketed address is a single input, the
    // destination the only output.
    let v = arm32(&[0x04, 0x00, 0x91, 0xe5], 0x10000);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Load);
    assert_eq!(v[0].outputs, ["r0"]);
    assert_eq!(v[0].inputs, ["[r1, 0x4]"]);
    assert_eq!(v[0].warning, None);
}

#[test]
fn arm32_ldr_pc_stays_branch_with_one_address_operand() {
    // ldr pc, [pc, #-4]: a pc destination is control flow, and the
    // bracketed address still arrives as one operand.
    let v = arm32(&[0x04, 0xf0, 0x1f, 0xe5], 0x10000);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Branch);
    assert!(v[0].outputs.is_empty());
    assert_eq!(v[0].inputs, ["pc", "[pc, -0x4]"]);
    assert_eq!(v[0].warning, None);
}

#[test]
fn arm32_ldm_writeback_splits_base_and_list() {
    // ldm r0!, {r1, r2}: the base is read, the list is written, and the
    // write-back base is written too.
    let v = arm32(&[0x06, 0x00, 0xb0, 0xe8], 0x10000);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Load);
    assert_eq!(v[0].inputs, ["r0"]);
    assert_eq!(v[0].outputs, ["r1", "r2", "r0"]);
    assert_eq!(v[0].warning, None);
    // Without write-back the base is read-only.
    let v = arm32(&[0x06, 0x00, 0x90, 0xe8], 0x10000);
    assert_eq!(v[0].op, IrOp::Load);
    assert_eq!(v[0].inputs, ["r0"]);
    assert_eq!(v[0].outputs, ["r1", "r2"]);
    assert_eq!(v[0].warning, None);
}

#[test]
fn arm32_store_mirrors_load() {
    // str r0, [r1, #4]: stored value and address are both inputs.
    let v = arm32(&[0x04, 0x00, 0x81, 0xe5], 0x10000);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].op, IrOp::Store);
    assert_eq!(v[0].inputs, ["r0", "[r1, 0x4]"]);
    assert!(v[0].outputs.is_empty());
    assert_eq!(v[0].warning, None);
    // stm r0!, {r1, r2}: base plus list are inputs, the write-back
    // base is also an output.
    let v = arm32(&[0x06, 0x00, 0xa0, 0xe8], 0x10000);
    assert_eq!(v[0].op, IrOp::Store);
    assert_eq!(v[0].inputs, ["r0", "r1", "r2"]);
    assert_eq!(v[0].outputs, ["r0"]);
    assert_eq!(v[0].warning, None);
}

#[test]
fn thumb_cbz_lifts_cbranch() {
    // cbz r0, #2 at 0x20000 targets 0x20006.
    let v = thumb(&[0x08, 0xb1], 0x20000);
    assert_eq!(v[0].op, IrOp::CBranch);
    assert_eq!(v[0].target, Some(0x20006));
}

#[test]
fn thumb_bl_lifts_call() {
    // bl #0 at 0x20000 targets 0x20004.
    let v = thumb(&[0x00, 0xf0, 0x00, 0xf8], 0x20000);
    assert_eq!(v[0].op, IrOp::Call);
    assert_eq!(v[0].target, Some(0x20004));
}

#[test]
fn lift_range_preserves_order() {
    // nop ; ret
    let insns = Arch::X86_64
        .disassembler()
        .disasm_range(&[0x90, 0xc3], 0x1000)
        .expect("valid range must decode");
    let v = lift_range(Arch::X86_64, &insns);
    assert_eq!(v.len(), 2);
    assert_eq!((v[0].op, v[0].addr), (IrOp::Nop, 0x1000));
    assert_eq!((v[1].op, v[1].addr), (IrOp::Return, 0x1001));
}

#[test]
fn x86_popcnt_is_not_a_load() {
    // popcnt eax, eax decodes but is a bit-count, not a stack pop.
    let v = x86(&[0xf3, 0x0f, 0xb8, 0xc0], 0x1000);
    assert_eq!(v[0].op, IrOp::Nop);
    assert!(v[0].warning.is_some());
}

/// Unmapped mnemonic per arch for the fallback checks below.
fn unmapped_mnem(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 | Arch::X86_32 => "cpuid",
        Arch::Aarch64 | Arch::Arm32 | Arch::Thumb => "mrs",
        Arch::Riscv32 | Arch::Riscv64 => "vadd.vv",
        // `sqrt.s` stays unmapped by design (see the lift docs).
        Arch::Mips32 => "sqrt.s",
        // AltiVec stays unmapped by design (decodes as Illegal).
        Arch::Ppc32 | Arch::Ppc64 => "vaddfp",
    }
}

fn family(c: &binscout::decode::ir::Coverage, op: IrOp) -> &binscout::decode::ir::FamilyCoverage {
    c.families
        .iter()
        .find(|f| f.op == op)
        .unwrap_or_else(|| panic!("no {op:?} family"))
}

#[test]
fn coverage_publishes_all_families_limits_and_fallback() {
    use binscout::decode::ir::{COVERAGE_LIMITATIONS, CoverageStatus};
    for arch in ALL_ARCHES {
        let c = coverage(arch);
        assert_eq!(c.arch, arch_name(arch));
        // One family per op, in IrOp declaration order, Phi never lifted.
        assert_eq!(c.families.len(), 19, "{arch:?}");
        assert_eq!(family(&c, IrOp::Phi).status, CoverageStatus::Unmapped);
        assert!(family(&c, IrOp::Phi).mnemonics.is_empty());
        assert_eq!(
            c.limitations,
            COVERAGE_LIMITATIONS
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(c.fallback.op, IrOp::Nop);
        assert_eq!(c.fallback.status, CoverageStatus::Unmapped);
        assert!(c.fallback.warning.contains("unlifted"), "{arch:?}");
        assert!(!c.fallback.distinguish.is_empty());
        // Notes ride on ARM32/Thumb (suffix stripping), RISC-V
        // (no-aliases canonical names, atomic suffixes, jump splitting),
        // MIPS32 (canonical names, delay slots, jump splitting), and
        // PowerPC (simplified names, o/dot stripping, branch suffixes).
        assert_eq!(
            c.arch_note.is_some(),
            matches!(
                arch,
                Arch::Arm32
                    | Arch::Thumb
                    | Arch::Riscv32
                    | Arch::Riscv64
                    | Arch::Mips32
                    | Arch::Ppc32
                    | Arch::Ppc64
            ),
            "{arch:?}"
        );
    }
}

#[test]
fn genuine_nop_and_fallback_nop_are_distinguishable() {
    for arch in ALL_ARCHES {
        // Genuine `nop` lifts clean in every mode.
        let v = lift(arch, &synth("nop", &[]));
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].op, IrOp::Nop, "{arch:?}");
        assert_eq!(v[0].warning, None, "{arch:?}");
        assert!(is_mapped(arch, "nop"), "{arch:?}");
        // An unmapped mnemonic falls back to NOP with a warning.
        let unmapped = unmapped_mnem(arch);
        let v = lift(arch, &synth(unmapped, &[]));
        assert_eq!(v[0].op, IrOp::Nop, "{arch:?}");
        let want = format!("unlifted '{unmapped}'; emitted NOP");
        assert_eq!(v[0].warning.as_deref(), Some(want.as_str()), "{arch:?}");
        assert!(!is_mapped(arch, unmapped), "{arch:?}");
        // The published tables agree: `nop` advertised, fallback not.
        let c = coverage(arch);
        assert!(
            family(&c, IrOp::Nop).mnemonics.contains(&"nop".to_string()),
            "{arch:?}"
        );
        assert!(
            c.families
                .iter()
                .flat_map(|f| f.mnemonics.iter())
                .all(|m| m != unmapped),
            "{arch:?}"
        );
    }
    // Real bytes end to end: x86 `nop` vs `cpuid`, aarch64 `nop`.
    let v = x86(&[0x90], 0x1000);
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Nop, None));
    let v = x86(&[0x0f, 0xa2], 0x1000);
    assert_eq!(v[0].op, IrOp::Nop);
    assert!(v[0].warning.is_some());
    let v = arm(&[0x1f, 0x20, 0x03, 0xd5], 0x4000);
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Nop, None));
}

#[test]
fn advertised_families_match_actual_lifts() {
    use binscout::decode::ir::CoverageStatus;
    for arch in ALL_ARCHES {
        let c = coverage(arch);
        // No literal mnemonic belongs to two families.
        let mut seen: HashSet<&str> = HashSet::new();
        for f in &c.families {
            for m in &f.mnemonics {
                assert!(seen.insert(m.as_str()), "{arch:?} {m} in two families");
            }
        }
        // Every listed mnemonic (and pattern example) lifts with no warning
        // to its family's op.
        for f in &c.families {
            if f.status == CoverageStatus::Unmapped {
                continue;
            }
            for m in &f.mnemonics {
                assert!(is_mapped(arch, m), "{arch:?} {m} not mapped");
                let v = lift(arch, &synth(m, &[]));
                assert_eq!(v.len(), 1, "{arch:?} {m}");
                assert_eq!(v[0].warning, None, "{arch:?} {m}");
                assert_eq!(v[0].op, f.op, "{arch:?} {m}");
            }
        }
        // Pattern members lift too (AArch64 `b.<cond>` / `bc.<cond>`).
        for f in &c.families {
            for p in &f.patterns {
                let example = p.replace("<cond>", "eq");
                assert!(is_mapped(arch, &example), "{arch:?} {p}");
                let v = lift(arch, &synth(&example, &[]));
                assert_eq!(v[0].warning, None, "{arch:?} {p}");
                assert_eq!(v[0].op, f.op, "{arch:?} {p}");
            }
        }
        // Suffixed ARM32/Thumb forms count as mapped through base reduction.
        if matches!(arch, Arch::Arm32 | Arch::Thumb) {
            for m in ["addeq", "bl.w", "beq", "movs"] {
                assert!(is_mapped(arch, m), "{arch:?} {m}");
            }
        }
    }
}

#[test]
fn partial_means_mapped_but_semantically_incomplete() {
    use binscout::decode::ir::CoverageStatus;
    for arch in ALL_ARCHES {
        let c = coverage(arch);
        // CMP records the comparison; flag effects are unmodeled everywhere
        // except RISC-V, MIPS32, and PowerPC, which have no flags to model
        // (and no rotates to approximate as shifts, so Shr is exact there
        // too).
        let cmp_mnem = match arch {
            Arch::Riscv32 | Arch::Riscv64 => "slt",
            Arch::Mips32 => "slt",
            Arch::Ppc32 | Arch::Ppc64 => "cmpw",
            _ => "cmp",
        };
        let want_status = match arch {
            Arch::Riscv32 | Arch::Riscv64 | Arch::Mips32 | Arch::Ppc32 | Arch::Ppc64 => {
                CoverageStatus::Implemented
            }
            _ => CoverageStatus::Partial,
        };
        assert_eq!(family(&c, IrOp::Cmp).status, want_status, "{arch:?}");
        let v = lift(arch, &synth(cmp_mnem, &[]));
        assert_eq!(v[0].op, IrOp::Cmp, "{arch:?}");
        assert_eq!(v[0].warning, None, "{arch:?}");
        // Rotates approximate to shifts.
        assert_eq!(family(&c, IrOp::Shr).status, want_status, "{arch:?}");
        // Implemented families still disclaim completeness globally.
        assert!(c.limitations.iter().any(|l| l.contains("SSA")), "{arch:?}");
        assert!(
            c.limitations
                .iter()
                .any(|l| l.contains("not semantically complete")),
            "{arch:?}"
        );
    }
}

#[test]
fn range_accounting_agrees_with_actual_lifts() {
    // cpuid (unmapped) x2, nop, ret: raw fallback maps at base 0.
    let dir = tmpdir("ir-coverage-range");
    let bin = write_bin(&dir, "mixed.bin", &[0x0f, 0xa2, 0x0f, 0xa2, 0x90, 0xc3]);
    let db = temp_db(&dir, "mixed");
    let p = binscout::Project::open_with_db(&bin, &db).expect("raw fallback opens");
    assert_eq!(p.snapshot().binary().arch, Arch::X86_64);

    let v = p
        .query()
        .ir_coverage_at(Arch::X86_64, 0, 6)
        .expect("coverage range");
    assert_eq!(v["arch"], "x86_64");
    let range = &v["range"];
    assert_eq!(
        (range["addr"].as_u64(), range["addr_hex"].as_str()),
        (Some(0), Some("0x0"))
    );
    assert_eq!(range["decoded"], 4);
    assert_eq!(range["lifted"], 2);
    assert_eq!(range["unlifted"], 2);
    assert_eq!(
        range["unlifted_mnemonics"],
        serde_json::json!([{"mnemonic": "cpuid", "count": 2, "warning": "unlifted 'cpuid'; emitted NOP"}])
    );
    assert_eq!(range["truncated"], false);
    assert!(range["error_at"].is_null());

    // Same counts fall out of the actual `ir` rows.
    let ir = p.query().ir_at(0, 6).expect("ir rows");
    let rows = ir["ir"].as_array().expect("ir array");
    assert_eq!(rows.len(), range["decoded"].as_u64().unwrap() as usize);
    let warned = rows.iter().filter(|r| !r["warning"].is_null()).count();
    assert_eq!(warned, range["unlifted"].as_u64().unwrap() as usize);

    // Coverage arch must match the binary arch.
    assert!(p.query().ir_coverage_at(Arch::Aarch64, 0, 6).is_err());
    // Range reads never save the sidecar.
    assert!(!db.exists(), "reads never create the sidecar");
    cleanup(&dir);
}

#[test]
fn x86_sse_basic_lifts() {
    // movaps/addps anchors plus one member per packed family.
    let cases: &[(&[u8], IrOp)] = &[
        (&[0x0f, 0x28, 0xc0], IrOp::Copy),       // movaps
        (&[0x0f, 0x58, 0xc0], IrOp::Add),        // addps
        (&[0x0f, 0x5c, 0xc0], IrOp::Sub),        // subps
        (&[0x0f, 0x59, 0xc0], IrOp::Mul),        // mulps
        (&[0x0f, 0x5e, 0xc0], IrOp::Div),        // divps
        (&[0x66, 0x0f, 0xdb, 0xc0], IrOp::And),  // pand
        (&[0x0f, 0x56, 0xc0], IrOp::Or),         // orps
        (&[0x0f, 0x57, 0xc0], IrOp::Xor),        // xorps
        (&[0x66, 0x0f, 0xf1, 0xc0], IrOp::Shl),  // psllw
        (&[0x66, 0x0f, 0xd1, 0xc0], IrOp::Shr),  // psrlw
        (&[0x66, 0x0f, 0x74, 0xc0], IrOp::Cmp),  // pcmpeqb
        (&[0x0f, 0xc6, 0xc0, 0x00], IrOp::Copy), // shufps
        (&[0xf3, 0x0f, 0x10, 0xc0], IrOp::Copy), // movss
    ];
    for (bytes, want) in cases {
        let v = x86(bytes, 0x1000);
        assert_eq!(v.len(), 1, "{bytes:02x?}");
        assert_eq!(v[0].op, *want, "{bytes:02x?}");
        assert_eq!(v[0].warning, None, "{bytes:02x?}");
    }
}

#[test]
fn x86_imm_folded_cmp_pseudo_ops_lift() {
    // iced-x86 folds the imm predicate into the mnemonic: there is no plain
    // `cmpps` row, only cmpeqps/cmpltps/...; the vowels match by pattern.
    let v = x86(&[0x0f, 0xc2, 0xc0, 0x00], 0x1000); // cmpeqps
    assert_eq!(v[0].op, IrOp::Cmp);
    assert_eq!(v[0].warning, None);
    let v = x86(&[0xc5, 0xf8, 0xc2, 0xc0, 0x00], 0x1000); // vcmpeqps
    assert_eq!(v[0].op, IrOp::Cmp);
    assert_eq!(v[0].warning, None);
    for m in [
        "cmpeqps",
        "cmpltps",
        "cmpunordss",
        "cmpnlesd",
        "cmpeqpd",
        "cmpordps",
        "vcmpeqps",
        "vcmpltpd",
        "vcmpneqss",
        "vcmpordsd",
        "cmp",
        "test",
        "cmpsb",
        "scasd",
    ] {
        assert!(is_mapped(Arch::X86_64, m), "{m}");
        let v = lift(Arch::X86_64, &synth(m, &[]));
        assert_eq!(v[0].op, IrOp::Cmp, "{m}");
        assert_eq!(v[0].warning, None, "{m}");
    }
    // Near-miss non-compares stay out.
    for m in ["cmpxchg", "cpuid", "popcnt"] {
        assert!(!is_mapped(Arch::X86_64, m), "{m}");
    }
}

#[test]
fn x86_avx_crypto_lifts() {
    let cases: &[(&[u8], IrOp)] = &[
        (&[0xc5, 0xf8, 0x58, 0xc0], IrOp::Add),             // vaddps
        (&[0xc5, 0xf8, 0x28, 0xc0], IrOp::Copy),            // vmovaps
        (&[0xc5, 0xf9, 0xef, 0xc0], IrOp::Xor),             // vpxor
        (&[0xc4, 0xe2, 0x79, 0x18, 0xc0], IrOp::Copy),      // vbroadcastss
        (&[0x66, 0x0f, 0x38, 0xdc, 0xc0], IrOp::Xor),       // aesenc
        (&[0x66, 0x0f, 0x38, 0xdd, 0xc0], IrOp::Xor),       // aesenclast
        (&[0x66, 0x0f, 0x3a, 0xdf, 0xc0, 0x01], IrOp::Xor), // aeskeygenassist
        (&[0x66, 0x0f, 0x3a, 0x44, 0xc0, 0x00], IrOp::Xor), // pclmullqlqdq
        (&[0x0f, 0x38, 0xcb, 0xc0], IrOp::Xor),             // sha256rnds2
        (&[0x0f, 0x3a, 0xcc, 0xc0, 0x00], IrOp::Xor),       // sha1rnds4
        (&[0xf2, 0x0f, 0x38, 0xf1, 0xc0], IrOp::Xor),       // crc32
    ];
    for (bytes, want) in cases {
        let v = x86(bytes, 0x1000);
        assert_eq!(v.len(), 1, "{bytes:02x?}");
        assert_eq!(v[0].op, *want, "{bytes:02x?}");
        assert_eq!(v[0].warning, None, "{bytes:02x?}");
    }
}

#[test]
fn x86_int_bit_string_lifts() {
    let cases: &[(&[u8], IrOp)] = &[
        (&[0x0f, 0x45, 0xc3], IrOp::Copy),             // cmovne
        (&[0x0f, 0x95, 0xc0], IrOp::Copy),             // setne
        (&[0x0f, 0xc8], IrOp::Copy),                   // bswap
        (&[0x99], IrOp::Copy),                         // cdq
        (&[0x0f, 0xa4, 0xd8, 0x01], IrOp::Shl),        // shld
        (&[0x0f, 0xac, 0xd8, 0x01], IrOp::Shr),        // shrd
        (&[0x0f, 0xba, 0xe0, 0x01], IrOp::Cmp),        // bt
        (&[0x0f, 0xab, 0xd8], IrOp::Or),               // bts
        (&[0x0f, 0xb3, 0xd8], IrOp::And),              // btr
        (&[0x0f, 0xbb, 0xd8], IrOp::Xor),              // btc
        (&[0xc4, 0xe2, 0x78, 0xf3, 0xd8], IrOp::And),  // blsi
        (&[0x0f, 0xc7, 0xf0], IrOp::Copy),             // rdrand
        (&[0x0f, 0x31], IrOp::Copy),                   // rdtsc
        (&[0xa4], IrOp::Copy),                         // movsb
        (&[0xab], IrOp::Store),                        // stosd
        (&[0xac], IrOp::Load),                         // lodsb
        (&[0xae], IrOp::Cmp),                          // scasb
        (&[0xa6], IrOp::Cmp),                          // cmpsb
        (&[0xec], IrOp::Load),                         // in al, dx
        (&[0xd7], IrOp::Load),                         // xlat
        (&[0x66, 0x0f, 0x38, 0x2a, 0x00], IrOp::Load), // movntdqa
        (&[0x0f, 0xae, 0x00], IrOp::Store),            // fxsave
        (&[0x0f, 0x07], IrOp::Return),                 // sysret
    ];
    for (bytes, want) in cases {
        let v = x86(bytes, 0x1000);
        assert_eq!(v.len(), 1, "{bytes:02x?}");
        assert_eq!(v[0].op, *want, "{bytes:02x?}");
        assert_eq!(v[0].warning, None, "{bytes:02x?}");
    }
    // Prefixed string/atomic forms lift through the stripped mnemonic.
    let v = x86(&[0xf3, 0xa4], 0x1000); // rep movsb
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Copy, None));
    let v = x86(&[0xf0, 0x01, 0x00], 0x1000); // lock add [rax], eax
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Add, None));
    let v = x86(&[0xf3, 0xc3], 0x1000); // rep ret
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Return, None));
}

#[test]
fn x86_fpu_lifts() {
    let cases: &[(&[u8], IrOp)] = &[
        (&[0xd9, 0x00], IrOp::Load),  // fld dword [rax]
        (&[0xd9, 0xe8], IrOp::Copy),  // fld1
        (&[0xd8, 0xc1], IrOp::Add),   // fadd
        (&[0xde, 0xc1], IrOp::Add),   // faddp
        (&[0xda, 0x00], IrOp::Add),   // fiadd
        (&[0xd8, 0xe0], IrOp::Sub),   // fsub
        (&[0xd8, 0xc9], IrOp::Mul),   // fmul
        (&[0xde, 0xf9], IrOp::Div),   // fdivp
        (&[0xd9, 0x18], IrOp::Store), // fstp dword [rax]
        (&[0xdf, 0x38], IrOp::Store), // fistp qword [rax]
        (&[0xd8, 0x10], IrOp::Cmp),   // fcom
        (&[0xdb, 0xf0], IrOp::Cmp),   // fcomi
        (&[0xda, 0xc0], IrOp::Copy),  // fcmovb
        (&[0xd9, 0xc9], IrOp::Copy),  // fxch
        (&[0xd9, 0xe1], IrOp::Copy),  // fabs
        (&[0xd9, 0xe0], IrOp::Sub),   // fchs
        (&[0xd9, 0x28], IrOp::Load),  // fldcw
        (&[0xd9, 0x38], IrOp::Store), // fnstcw
    ];
    for (bytes, want) in cases {
        let v = x86(bytes, 0x1000);
        assert_eq!(v.len(), 1, "{bytes:02x?}");
        assert_eq!(v[0].op, *want, "{bytes:02x?}");
        assert_eq!(v[0].warning, None, "{bytes:02x?}");
    }
    // fnstsw ax writes ax: single-operand copy.
    let v = x86(&[0xdf, 0xe0], 0x1000);
    assert_eq!(v[0].op, IrOp::Copy);
    assert_eq!(v[0].outputs, ["ax"]);
}

#[test]
fn x86_system_nop_lifts() {
    for bytes in [
        vec![0x0f, 0xae, 0xf0], // mfence
        vec![0x0f, 0xae, 0xe8], // lfence
        vec![0x0f, 0xae, 0xf8], // sfence
        vec![0x0f, 0xae, 0x38], // clflush
        vec![0x0f, 0x18, 0x00], // prefetchnta
        vec![0x0f, 0x77],       // emms
        vec![0xfc],             // cld
        vec![0x9e],             // sahf
        vec![0xc5, 0xf8, 0x77], // vzeroupper
        vec![0x9b],             // fwait
        vec![0xd9, 0xd0],       // fnop
    ] {
        let v = x86(&bytes, 0x1000);
        assert_eq!(
            (v[0].op, v[0].warning.clone()),
            (IrOp::Nop, None),
            "{bytes:02x?}"
        );
    }
    // Deliberately unmapped: queries, counts, atomics, faults.
    for bytes in [
        vec![0x0f, 0xa2],             // cpuid
        vec![0xf3, 0x0f, 0xb8, 0xc0], // popcnt
        vec![0x0f, 0x0b],             // ud2
        vec![0x0f, 0xc1, 0xc0],       // xadd
        vec![0x0f, 0xb1, 0xc0],       // cmpxchg
    ] {
        let v = x86(&bytes, 0x1000);
        assert_eq!(v[0].op, IrOp::Nop, "{bytes:02x?}");
        assert!(v[0].warning.is_some(), "{bytes:02x?}");
    }
}

#[test]
fn arm_fp_simd_lifts() {
    let cases: &[(&[u8], IrOp)] = &[
        (&[0x00, 0x28, 0x21, 0x1e], IrOp::Add),   // fadd s0, s1, s2
        (&[0x00, 0x38, 0x21, 0x1e], IrOp::Sub),   // fsub
        (&[0x00, 0x08, 0x22, 0x1e], IrOp::Mul),   // fmul
        (&[0x00, 0x18, 0x21, 0x1e], IrOp::Div),   // fdiv
        (&[0x00, 0x00, 0x22, 0x1e], IrOp::Copy),  // scvtf
        (&[0x20, 0x20, 0x21, 0x1e], IrOp::Cmp),   // fcmp
        (&[0x20, 0x00, 0x82, 0x9a], IrOp::Copy),  // csel
        (&[0x20, 0x84, 0x21, 0x4e], IrOp::Add),   // add v0.16b, v1.16b, v2.16b
        (&[0x0f, 0xe4, 0x00, 0x0f], IrOp::Copy),  // movi
        (&[0x00, 0x07, 0x40, 0x0c], IrOp::Load),  // ld4
        (&[0x00, 0x07, 0x00, 0x0d], IrOp::Store), // st1
        (&[0x00, 0xc0, 0x40, 0x0d], IrOp::Load),  // ld1r
    ];
    for (bytes, want) in cases {
        let v = arm(bytes, 0x4000);
        assert_eq!(v.len(), 1, "{bytes:02x?}");
        assert_eq!(v[0].op, *want, "{bytes:02x?}");
        assert_eq!(v[0].warning, None, "{bytes:02x?}");
    }
    // Aliases and scalar/SIMD rows without hand-encoded bytes.
    for (m, want) in [
        ("fmov", IrOp::Copy),
        ("fabs", IrOp::Copy),
        ("fneg", IrOp::Sub),
        ("mvn", IrOp::Copy),
        ("sxtb", IrOp::Copy),
        ("ubfx", IrOp::Copy),
        ("bfi", IrOp::Copy),
        ("cinc", IrOp::Copy),
        ("cset", IrOp::Copy),
        ("fcsel", IrOp::Copy),
        ("fmax", IrOp::Copy),
        ("smaxv", IrOp::Copy),
        ("umax", IrOp::Copy),
        ("clz", IrOp::Copy),
        ("cnt", IrOp::Copy),
        ("rbit", IrOp::Copy),
        ("dup", IrOp::Copy),
        ("smov", IrOp::Copy),
        ("ext", IrOp::Copy),
        ("tbl", IrOp::Copy),
        ("addv", IrOp::Add),
        ("faddp", IrOp::Add),
        ("fmla", IrOp::Mul),
        ("fmadd", IrOp::Mul),
        ("udot", IrOp::Mul),
        ("pmull", IrOp::Mul),
        ("mneg", IrOp::Mul),
        ("ngc", IrOp::Sub),
        ("fabd", IrOp::Sub),
        ("subp", IrOp::Sub),
        ("shl", IrOp::Shl),
        ("sqrshl", IrOp::Shl),
        ("shrn", IrOp::Shr),
        ("uqrshrn", IrOp::Shr),
        ("cmeq", IrOp::Cmp),
        ("cmhi", IrOp::Cmp),
        ("fcmp", IrOp::Cmp),
        ("fccmp", IrOp::Cmp),
        ("ccmp", IrOp::Cmp),
        ("bsl", IrOp::Or),
        ("eor3", IrOp::Xor),
        ("mvni", IrOp::Xor),
        ("crc32b", IrOp::Xor),
        ("crc32cx", IrOp::Xor),
        ("aese", IrOp::Xor),
        ("sha256h", IrOp::Xor),
        ("sha512su0", IrOp::Xor),
        ("sm4e", IrOp::Xor),
        ("xar", IrOp::Xor),
    ] {
        assert!(is_mapped(Arch::Aarch64, m), "{m}");
        let v = lift(Arch::Aarch64, &synth(m, &[]));
        assert_eq!(v[0].op, want, "{m}");
        assert_eq!(v[0].warning, None, "{m}");
    }
}

#[test]
fn arm_atomics_and_system_lifts() {
    // w/zr-destination store-only forms lift as STORE.
    for (m, want) in [
        ("ldadd", IrOp::Add),
        ("ldaddl", IrOp::Add),
        ("ldaddalb", IrOp::Add),
        ("ldclr", IrOp::And),
        ("ldeor", IrOp::Xor),
        ("ldeoralh", IrOp::Xor),
        ("ldset", IrOp::Or),
        ("stadd", IrOp::Store),
        ("staddl", IrOp::Store),
        ("steorh", IrOp::Store),
        ("cas", IrOp::Cmp),
        ("casal", IrOp::Cmp),
        ("swp", IrOp::Copy),
        ("swpalh", IrOp::Copy),
        ("ldpsw", IrOp::Load),
        ("ldaxr", IrOp::Load),
        ("stlxr", IrOp::Store),
        ("sys", IrOp::Nop),
        ("sysl", IrOp::Nop),
        ("rmif", IrOp::Nop),
        ("hlt", IrOp::Nop),
        ("clrex", IrOp::Nop),
        ("sb", IrOp::Nop),
        ("yield", IrOp::Nop),
        ("sevl", IrOp::Nop),
        ("psb", IrOp::Nop),
        ("esb", IrOp::Nop),
        ("csdb", IrOp::Nop),
        ("dcps1", IrOp::Nop),
    ] {
        assert!(is_mapped(Arch::Aarch64, m), "{m}");
        let v = lift(Arch::Aarch64, &synth(m, &[]));
        assert_eq!(v[0].op, want, "{m}");
        assert_eq!(v[0].warning, None, "{m}");
    }
    // Real bytes: waits, prefetches, halts.
    for (bytes, want) in [
        (&[0x5f, 0x20, 0x03, 0xd5][..], IrOp::Nop), // wfe
        (&[0x3f, 0x20, 0x03, 0xd5][..], IrOp::Nop), // yield
        (&[0x00, 0x00, 0x80, 0xf9][..], IrOp::Nop), // prfm
        (&[0x00, 0x00, 0x42, 0xd4][..], IrOp::Nop), // hlt
    ] {
        let v = arm(bytes, 0x4000);
        assert_eq!(
            (v[0].op, v[0].warning.clone()),
            (want, None),
            "{bytes:02x?}"
        );
    }
    // mrs/msr/udf stay unmapped.
    for m in ["mrs", "msr", "udf"] {
        assert!(!is_mapped(Arch::Aarch64, m), "{m}");
    }
}

#[test]
fn arm32_extended_lifts() {
    let cases: &[(&[u8], IrOp)] = &[
        (&[0x11, 0x0f, 0x6f, 0xe1], IrOp::Copy), // clz
        (&[0x91, 0x00, 0x02, 0xe1], IrOp::Copy), // swp
        (&[0x90, 0x21, 0x43, 0xe0], IrOp::Mul),  // umaal
        (&[0x90, 0x31, 0x62, 0xe0], IrOp::Mul),  // mls
        (&[0x81, 0x32, 0x00, 0xe1], IrOp::Mul),  // smlabb
        (&[0x81, 0x32, 0x20, 0xe1], IrOp::Mul),  // smlawb
        (&[0x81, 0x30, 0x42, 0xe1], IrOp::Mul),  // smlalbb
        (&[0x81, 0x21, 0x60, 0xe1], IrOp::Mul),  // smulbb
        (&[0x52, 0x00, 0x41, 0xe1], IrOp::Add),  // qdadd
        (&[0x9f, 0x0f, 0x91, 0xe1], IrOp::Load), // ldrex
    ];
    for (bytes, want) in cases {
        let v = arm32(bytes, 0x10000);
        assert_eq!(v.len(), 1, "{bytes:02x?}");
        assert_eq!(v[0].op, *want, "{bytes:02x?}");
        assert_eq!(v[0].warning, None, "{bytes:02x?}");
    }
    // Addressing-mode spellings of ldm/stm join the tables; pc-naming
    // still steers to RETURN (CBRANCH when predicated).
    for m in ["ldmia", "ldmdb", "ldmda", "stmia", "stmdb", "stmda"] {
        assert!(is_mapped(Arch::Arm32, m), "{m}");
        assert!(is_mapped(Arch::Thumb, m), "{m}");
    }
    let v = lift(Arch::Arm32, &synth("ldmia", &["{r4, pc}"]));
    assert_eq!(v[0].op, IrOp::Return);
    let v = lift(Arch::Arm32, &synth("ldmiaeq", &["{r4, pc}"]));
    assert_eq!(v[0].op, IrOp::CBranch);
    let v = lift(Arch::Arm32, &synth("stmdb", &["sp!", "{r4, lr}"]));
    assert_eq!(v[0].op, IrOp::Store);
    for (m, want) in [
        ("ldrt", IrOp::Load),
        ("ldrsbt", IrOp::Load),
        ("strt", IrOp::Store),
        ("strex", IrOp::Store),
        ("qadd", IrOp::Add),
        ("qadd16", IrOp::Add),
        ("uqadd8", IrOp::Add),
        ("qdsub", IrOp::Sub),
        ("qsub8", IrOp::Sub),
        ("rev", IrOp::Copy),
        ("sxth", IrOp::Copy),
        ("uxtb", IrOp::Copy),
        ("bkpt", IrOp::Nop),
        ("it", IrOp::Nop),
        ("hint", IrOp::Nop),
        ("wfe", IrOp::Nop),
        ("cpsid", IrOp::Nop),
        ("setend", IrOp::Nop),
    ] {
        assert!(is_mapped(Arch::Arm32, m), "{m}");
        let v = lift(Arch::Arm32, &synth(m, &[]));
        assert_eq!(v[0].op, want, "{m}");
        assert_eq!(v[0].warning, None, "{m}");
    }
}

#[test]
fn thumb_extended_lifts() {
    let cases: &[(&[u8], IrOp)] = &[
        (&[0x08, 0xba][..], IrOp::Copy),             // rev
        (&[0x48, 0xba][..], IrOp::Copy),             // rev16
        (&[0xc9, 0xba][..], IrOp::Copy),             // revsh
        (&[0x09, 0xb2][..], IrOp::Copy),             // sxth
        (&[0x49, 0xb2][..], IrOp::Copy),             // sxtb
        (&[0x89, 0xb2][..], IrOp::Copy),             // uxth
        (&[0xc9, 0xb2][..], IrOp::Copy),             // uxtb
        (&[0x20, 0xbf][..], IrOp::Nop),              // wfe
        (&[0x08, 0xbf][..], IrOp::Nop),              // it
        (&[0x72, 0xb6][..], IrOp::Nop),              // cpsid
        (&[0x62, 0xb6][..], IrOp::Nop),              // cpsie
        (&[0x50, 0xb6][..], IrOp::Nop),              // setend
        (&[0x00, 0xbe][..], IrOp::Nop),              // bkpt
        (&[0x80, 0xbf][..], IrOp::Nop),              // hint
        (&[0x91, 0xfb, 0xf2, 0xf0][..], IrOp::Div),  // sdiv.w
        (&[0xb1, 0xfb, 0xf2, 0xf0][..], IrOp::Div),  // udiv.w
        (&[0x90, 0xfa, 0xa0, 0xf0][..], IrOp::Copy), // rbit.w
        (&[0xaf, 0xf3, 0xf0, 0x80][..], IrOp::Nop),  // dbg.w
        (&[0x00, 0xdf][..], IrOp::Call),             // svc
    ];
    for (bytes, want) in cases {
        let v = thumb(bytes, 0x20000);
        assert_eq!(v.len(), 1, "{bytes:02x?}");
        assert_eq!(v[0].op, *want, "{bytes:02x?}");
        assert_eq!(v[0].warning, None, "{bytes:02x?}");
    }
}

#[test]
fn arm_adrp_add_pair_second_row_carries_final_address() {
    // adrp x0, #0 at 0x4000 (page 0x4000); add x0, x0, #0x10 => 0x4010.
    let bytes = [0x00, 0x00, 0x00, 0x90, 0x00, 0x40, 0x00, 0x91];
    let insns = disasm_range(Arch::Aarch64, &bytes, 0x4000, 100).expect("pair decodes");
    assert_eq!(insns.len(), 2);
    let v = lift_range(Arch::Aarch64, &insns);
    assert_eq!(v.len(), 2);
    assert_eq!(v[0].op, IrOp::Copy);
    assert_eq!(v[0].target, None);
    assert_eq!(v[1].op, IrOp::Add);
    assert_eq!(v[1].target, Some(0x4010));
    assert_eq!(v[1].warning, None);
    // Unresolvable pair keeps current behavior: mismatched base leaves no target.
    let bad = [0x00, 0x00, 0x00, 0x90, 0x20, 0x40, 0x00, 0x91];
    let insns = disasm_range(Arch::Aarch64, &bad, 0x4000, 100).expect("pair decodes");
    let v = lift_range(Arch::Aarch64, &insns);
    assert_eq!(v[1].op, IrOp::Add);
    assert_eq!(v[1].target, None);
}

#[test]
fn arm_pac_control_flow_lifts() {
    // Pointer-authenticated returns end the function like `ret`.
    for m in ["retaa", "retab", "eretaa", "eretab"] {
        assert!(is_mapped(Arch::Aarch64, m), "{m}");
        let v = lift(Arch::Aarch64, &synth(m, &[]));
        assert_eq!(v.len(), 1, "{m}");
        assert_eq!(v[0].op, IrOp::Return, "{m}");
        assert_eq!(v[0].target, None, "{m}");
        assert_eq!(v[0].warning, None, "{m}");
    }
    // Pointer-authenticated branches/calls are always indirect: operands
    // kept, no target, mirroring `br`/`blr`.
    for (m, ops, want) in [
        ("braa", &["x16", "x15"][..], IrOp::Branch),
        ("brab", &["x16", "x15"][..], IrOp::Branch),
        ("braaz", &["x16"][..], IrOp::Branch),
        ("brabz", &["x16"][..], IrOp::Branch),
        ("blraa", &["x16", "x15"][..], IrOp::Call),
        ("blrab", &["x16", "x15"][..], IrOp::Call),
        ("blraaz", &["x16"][..], IrOp::Call),
        ("blrabz", &["x16"][..], IrOp::Call),
    ] {
        assert!(is_mapped(Arch::Aarch64, m), "{m}");
        let v = lift(Arch::Aarch64, &synth(m, ops));
        assert_eq!(v.len(), 1, "{m}");
        assert_eq!(v[0].op, want, "{m}");
        assert_eq!(v[0].target, None, "{m}");
        assert_eq!(v[0].inputs, ops, "{m}");
        assert_eq!(v[0].warning, None, "{m}");
    }
    // Real bytes end to end: retab (0xD65F0FFF), braaz x16, blraaz x16.
    let v = arm(&[0xFF, 0x0F, 0x5F, 0xD6], 0x4000);
    assert_eq!((v[0].op, v[0].warning.clone()), (IrOp::Return, None));
    let v = arm(&[0x1F, 0x0A, 0x1F, 0xD6], 0x4000);
    assert_eq!(v[0].op, IrOp::Branch);
    assert_eq!(v[0].target, None);
    assert_eq!(v[0].inputs, ["x16"]);
    assert_eq!(v[0].warning, None);
    let v = arm(&[0x1F, 0x0A, 0x3F, 0xD6], 0x4000);
    assert_eq!(v[0].op, IrOp::Call);
    assert_eq!(v[0].target, None);
    assert_eq!(v[0].inputs, ["x16"]);
    assert_eq!(v[0].warning, None);
}
