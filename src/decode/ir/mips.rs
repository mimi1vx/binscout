//! `lift_mips` covers MIPS32 mnemonics as rabbitizer prints them with
//! pseudos disabled (canonical base names: `beq`, not `beqz`; `bgezal`,
//! not `bal`; the `b`/`move`/`li` aliases never appear):
//!
//! - `COPY`: `lui`, `nor` (OR+NOT folded away), conditional `movn`/
//!   `movz`, HI/LO and coprocessor moves (`mfhi`/`mflo`, `mfc*`/`cfc*`,
//!   coprocessor-out `mtc*`/`ctc*`/`mth*` keep operands as inputs), FP
//!   moves/converts (`mov`/`abs`/`neg`, `cvt*`, `round`/`trunc`/`ceil`/
//!   `floor`). `LOAD`: `lb`/`lh`/`lw`/`lbu`/`lhu`/`lwl`/`lwr`, FP
//!   `lwc1`/`ldc1`, `ll`, 64-bit `ld`/`lld`/`ldl`/`ldr`/`lwu`. `STORE`:
//!   `sb`/`sh`/`sw`/`swl`/`swr`, FP `swc1`/`sdc1`, `sc`, 64-bit `sd`/
//!   `scd`/`sdl`/`sdr`.
//! - `ADD`: `add`, `addu`, `addi`, `addiu`, 64-bit `dadd*`, FP `add.s`/
//!   `add.d`. `SUB`: `sub`, `subu`, 64-bit `dsub*`, FP `sub.s`/`sub.d`.
//!   `MUL`: `mult`, `multu`, 64-bit `dmult*`, FP `mul.s`/`mul.d`. `DIV`:
//!   `div`, `divu`, 64-bit `ddiv*`, FP `div.s`/`div.d`. `AND`: `and`,
//!   `andi`. `OR`: `or`, `ori`. `XOR`: `xor`, `xori`. `SHL`: `sll`,
//!   `sllv`, 64-bit `dsll*`. `SHR`: `srl`, `srlv`, `sra`, `srav`,
//!   64-bit `dsr*`.
//! - `CMP`: `slt`, `slti`, `sltu`, `sltiu`, FP `c.*`. `BRANCH`: `j`,
//!   plus non-link `jr` and `$zero`-destination `jalr`, plus zero-zero
//!   `beq` (indirect keeps operands). `CBRANCH`: `beq`, `bne`, `blez`,
//!   `bgtz` and `-likely` forms, `bltz`/`bgez` and `-likely`/`-link`
//!   forms, FP `bc1*`. `CALL`: `jal`, link branches (`bgezal`,
//!   `bgezall`, `bltzal`, `bltzall`), link-writing `jalr`,
//!   `syscall`/`break`/traps (mirror x86 `int3`). `RETURN`:
//!   operand-dependent (`jr $ra`, `jalr $zero, $ra`) plus `eret`.
//!   `NOP`: `nop`, `sync`, `pref`, `cache`. Still unmapped by design:
//!   FP `sqrt`, privileged TLB ops (`tlbr`/`tlbwi`/`tlbwr`/`tlbp`,
//!   `rfe`), and MIPS32r2 bit operations (no rabbitizer opcode).

use crate::arch::Arch;
use crate::decode::disasm::{
    Insn, MIPS_CALL, MIPS_CBRANCH, control_flow, is_mips_cbranch, mips_is_uncond_branch,
    resolve_mips_pair,
};

use super::coverage::{CoverageStatus, FamilyCoverage, NOP_NOTE, fam, phi_family};
use super::{IrEffects, IrInsn, IrOp, control_rows, first_out_rest_in, unlifted};

pub(super) fn mips_families() -> Vec<FamilyCoverage> {
    use CoverageStatus::Implemented;
    vec![
        fam(
            IrOp::Copy,
            Implemented,
            MIPS_COPY,
            &[],
            Some(
                "nor folds the OR+NOT away; coprocessor-out moves (mtc/mth) keep operands as inputs",
            ),
        ),
        fam(IrOp::Load, Implemented, MIPS_LOAD, &[], None),
        fam(IrOp::Store, Implemented, MIPS_STORE, &[], None),
        fam(
            IrOp::Add,
            Implemented,
            MIPS_ADD,
            &[],
            Some("no flag effects on any integer or FP form"),
        ),
        fam(
            IrOp::Sub,
            Implemented,
            MIPS_SUB,
            &[],
            Some("no flag effects on any integer or FP form"),
        ),
        fam(IrOp::Mul, Implemented, MIPS_MUL, &[], None),
        fam(IrOp::Div, Implemented, MIPS_DIV, &[], None),
        fam(IrOp::And, Implemented, MIPS_AND, &[], None),
        fam(IrOp::Or, Implemented, MIPS_OR, &[], None),
        fam(IrOp::Xor, Implemented, MIPS_XOR, &[], None),
        fam(IrOp::Shl, Implemented, MIPS_SHL, &[], None),
        fam(IrOp::Shr, Implemented, MIPS_SHR, &[], None),
        fam(
            IrOp::Cmp,
            Implemented,
            MIPS_CMP,
            &[],
            Some("set-less-than and FP compares record no flags (MIPS has none)"),
        ),
        fam(
            IrOp::Branch,
            Implemented,
            &["j"],
            &[],
            Some(
                "plus non-link jr and rd-zero jalr (indirect keeps operands); beq $zero,$zero is unconditional",
            ),
        ),
        fam(IrOp::CBranch, Implemented, MIPS_CBRANCH, &[], None),
        fam(
            IrOp::Call,
            Implemented,
            MIPS_CALL,
            &[],
            Some(
                "plus link-writing jalr (indirect keeps operands); syscall/break/traps mirror x86 int3",
            ),
        ),
        fam(
            IrOp::Return,
            Implemented,
            &["eret"],
            &[],
            Some("operand-dependent: jr $ra and jalr $zero,$ra"),
        ),
        phi_family(),
        fam(IrOp::Nop, Implemented, MIPS_NOP, &[], Some(NOP_NOTE)),
    ]
}

/// Lift one MIPS32 instruction.
///
/// No flags on MIPS either, so `sets_flags` is always false and
/// `sp_delta` is assigned by [`lift`](super::lift). `j`/`jal`/`jalr`/`jr` split by
/// operand: link-writing forms lift as `Call`, `jr $ra` and
/// `jalr $zero, $ra` as `Return`, the rest as `Branch`; a zero-zero
/// `beq` is an unconditional `Branch`. Coprocessor-out moves (`mtc*`,
/// `mth*`) keep their operands as inputs.
#[must_use]
pub fn lift_mips(insn: &Insn) -> Vec<IrInsn> {
    if let Some(cf) = control_flow(Arch::Mips32, insn) {
        if mips_is_uncond_branch(insn.mnem.as_str(), insn) {
            return vec![IrInsn {
                addr: insn.addr,
                op: IrOp::Branch,
                inputs: insn.ops.clone(),
                outputs: Vec::new(),
                target: insn.branch_target,
                warning: None,
                effects: IrEffects {
                    sets_flags: false,
                    sp_delta: None,
                },
                operands: insn.operands.clone(),
            }];
        }
        return control_rows(insn, cf);
    }
    let mnem = insn.mnem.as_str();
    let (op, inputs, outputs, target) = match mnem {
        s if is_mips_copy(s) => first_out_rest_in(insn, IrOp::Copy),
        s if is_mips_cop_out(s) => (IrOp::Copy, insn.ops.clone(), Vec::new(), None),
        s if is_mips_load(s) => first_out_rest_in(insn, IrOp::Load),
        s if is_mips_store(s) => (IrOp::Store, insn.ops.clone(), Vec::new(), None),
        s if is_mips_alu(s, IrOp::Add) => first_out_rest_in(insn, IrOp::Add),
        s if is_mips_alu(s, IrOp::Sub) => first_out_rest_in(insn, IrOp::Sub),
        s if is_mips_alu(s, IrOp::Mul) => first_out_rest_in(insn, IrOp::Mul),
        s if is_mips_alu(s, IrOp::Div) => first_out_rest_in(insn, IrOp::Div),
        s if is_mips_alu(s, IrOp::And) => first_out_rest_in(insn, IrOp::And),
        s if is_mips_alu(s, IrOp::Or) => first_out_rest_in(insn, IrOp::Or),
        s if is_mips_alu(s, IrOp::Xor) => first_out_rest_in(insn, IrOp::Xor),
        s if is_mips_alu(s, IrOp::Shl) => first_out_rest_in(insn, IrOp::Shl),
        s if is_mips_alu(s, IrOp::Shr) => first_out_rest_in(insn, IrOp::Shr),
        s if is_mips_cmp(s) => (IrOp::Cmp, insn.ops.clone(), Vec::new(), None),
        s if is_mips_nop(s) => (IrOp::Nop, Vec::new(), Vec::new(), None),
        _ => return unlifted(insn),
    };
    vec![IrInsn {
        addr: insn.addr,
        op,
        inputs,
        outputs,
        target,
        warning: None,
        effects: IrEffects {
            sets_flags: false,
            sp_delta: None,
        },
        operands: insn.operands.clone(),
    }]
}

/// Lift one MIPS32 instruction with its immediate predecessor, if any.
///
/// When `prev` ends where `insn` begins and the two form a `lui` pair
/// resolving to a final address, the second row's `target` carries that
/// address; otherwise the row is identical to [`lift_mips`].
/// Nonadjacent or unresolvable pairs keep current behavior exactly.
#[must_use]
pub fn lift_mips_with_prev(insn: &Insn, prev: Option<&Insn>) -> Vec<IrInsn> {
    let mut rows = lift_mips(insn);
    if let [row] = rows.as_mut_slice()
        && row.target.is_none()
        && let Some(first) = prev
        && first.addr.wrapping_add(u64::from(first.size)) == insn.addr
        && let Some(resolved) = resolve_mips_pair(first, insn)
    {
        row.target = Some(resolved);
    }
    rows
}

/// Whether `s` is a MIPS32 coprocessor-out move (`mtc*`, `mth*`): lifts as
/// [`IrOp::Copy`] with all operands as inputs (the destination lives in
/// coprocessor state, not in a named GPR).
fn is_mips_cop_out(s: &str) -> bool {
    matches!(
        s,
        "mtc0" | "dmtc0" | "ctc0" | "mtc1" | "dmtc1" | "ctc1" | "mthi" | "mtlo"
    )
}

fn is_mips_copy(s: &str) -> bool {
    MIPS_COPY.contains(&s)
}

fn is_mips_load(s: &str) -> bool {
    MIPS_LOAD.contains(&s)
}

fn is_mips_store(s: &str) -> bool {
    MIPS_STORE.contains(&s)
}

fn is_mips_alu(s: &str, op: IrOp) -> bool {
    match op {
        IrOp::Add => MIPS_ADD.contains(&s),
        IrOp::Sub => MIPS_SUB.contains(&s),
        IrOp::Mul => MIPS_MUL.contains(&s),
        IrOp::Div => MIPS_DIV.contains(&s),
        IrOp::And => MIPS_AND.contains(&s),
        IrOp::Or => MIPS_OR.contains(&s),
        IrOp::Xor => MIPS_XOR.contains(&s),
        IrOp::Shl => MIPS_SHL.contains(&s),
        IrOp::Shr => MIPS_SHR.contains(&s),
        _ => false,
    }
}

fn is_mips_cmp(s: &str) -> bool {
    MIPS_CMP.contains(&s)
}

fn is_mips_nop(s: &str) -> bool {
    MIPS_NOP.contains(&s)
}

/// Canonical rabbitizer mnemonics (pseudos disabled: `b`/`bal`/`beqz`/
/// `move`/`li` aliases never appear; `nop` still prints for the all-zero
/// word). Coprocessor-out moves (`mtc*`, `mth*`) lift through
/// [`is_mips_cop_out`] with operands as inputs.
const MIPS_COPY: &[&str] = &[
    "lui",
    "nor",
    "movn",
    "movz",
    "mfhi",
    "mflo",
    "mfc0",
    "dmfc0",
    "cfc0",
    "mfc1",
    "dmfc1",
    "cfc1",
    "mtc0",
    "dmtc0",
    "ctc0",
    "mtc1",
    "dmtc1",
    "ctc1",
    "mthi",
    "mtlo",
    "mov.s",
    "mov.d",
    "abs.s",
    "abs.d",
    "neg.s",
    "neg.d",
    "cvt.s.d",
    "cvt.d.s",
    "cvt.w.s",
    "cvt.w.d",
    "cvt.l.s",
    "cvt.l.d",
    "cvt.s.w",
    "cvt.d.w",
    "cvt.s.l",
    "cvt.d.l",
    "round.w.s",
    "round.l.s",
    "round.w.d",
    "round.l.d",
    "trunc.w.s",
    "trunc.l.s",
    "trunc.w.d",
    "trunc.l.d",
    "ceil.w.s",
    "ceil.l.s",
    "ceil.w.d",
    "ceil.l.d",
    "floor.w.s",
    "floor.l.s",
    "floor.w.d",
    "floor.l.d",
];

const MIPS_LOAD: &[&str] = &[
    "lb", "lh", "lw", "lbu", "lhu", "lwl", "lwr", "ll", "lwc1", "ldc1", "ld", "lld", "ldl", "ldr",
    "lwu",
];

const MIPS_STORE: &[&str] = &[
    "sb", "sh", "sw", "swl", "swr", "sc", "swc1", "sdc1", "sd", "scd", "sdl", "sdr",
];

const MIPS_ADD: &[&str] = &[
    "add", "addu", "addi", "addiu", "dadd", "daddu", "daddi", "daddiu", "add.s", "add.d",
];

const MIPS_SUB: &[&str] = &["sub", "subu", "dsub", "dsubu", "sub.s", "sub.d"];

const MIPS_MUL: &[&str] = &["mult", "multu", "dmult", "dmultu", "mul.s", "mul.d"];

const MIPS_DIV: &[&str] = &["div", "divu", "ddiv", "ddivu", "div.s", "div.d"];

const MIPS_AND: &[&str] = &["and", "andi"];

const MIPS_OR: &[&str] = &["or", "ori"];

const MIPS_XOR: &[&str] = &["xor", "xori"];

const MIPS_SHL: &[&str] = &["sll", "sllv", "dsll", "dsllv", "dsll32"];

const MIPS_SHR: &[&str] = &[
    "srl", "srlv", "sra", "srav", "dsrl", "dsrlv", "dsrl32", "dsra", "dsrav", "dsra32",
];

const MIPS_CMP: &[&str] = &[
    "slt", "slti", "sltu", "sltiu", "c.f.s", "c.un.s", "c.eq.s", "c.ueq.s", "c.olt.s", "c.ult.s",
    "c.ole.s", "c.ule.s", "c.sf.s", "c.ngle.s", "c.seq.s", "c.ngl.s", "c.lt.s", "c.nge.s",
    "c.le.s", "c.ngt.s", "c.f.d", "c.un.d", "c.eq.d", "c.ueq.d", "c.olt.d", "c.ult.d", "c.ole.d",
    "c.ule.d", "c.sf.d", "c.ngle.d", "c.seq.d", "c.ngl.d", "c.lt.d", "c.nge.d", "c.le.d",
    "c.ngt.d",
];

const MIPS_NOP: &[&str] = &["nop", "sync", "pref", "cache"];

pub(super) fn mips_mapped(mnem: &str) -> bool {
    is_mips_copy(mnem)
        || is_mips_load(mnem)
        || is_mips_store(mnem)
        || is_mips_alu(mnem, IrOp::Add)
        || is_mips_alu(mnem, IrOp::Sub)
        || is_mips_alu(mnem, IrOp::Mul)
        || is_mips_alu(mnem, IrOp::Div)
        || is_mips_alu(mnem, IrOp::And)
        || is_mips_alu(mnem, IrOp::Or)
        || is_mips_alu(mnem, IrOp::Xor)
        || is_mips_alu(mnem, IrOp::Shl)
        || is_mips_alu(mnem, IrOp::Shr)
        || is_mips_cmp(mnem)
        || matches!(mnem, "j" | "jr" | "jalr" | "eret")
        || is_mips_cbranch(mnem)
        || MIPS_CALL.contains(&mnem)
        || is_mips_nop(mnem)
}
