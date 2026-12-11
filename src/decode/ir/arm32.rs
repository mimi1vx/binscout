//! `lift_arm32` covers ARMv7/ARM32 and Thumb mnemonics as printed by the
//! disassembler (one `.w`/`.n` width suffix, one condition suffix, and one
//! flag `s` stripped first; the decoder has no VFP/NEON or media
//! instructions, so those stay unmapped rather than mislifting):
//!
//! - `COPY`: `mov`, `movw`, `movt`, `mvn`, `adr`, `swp`, `swpb`, `clz`,
//!   `rev`, `rev16`, `revsh`, `sxth`, `sxtb`, `uxth`, `uxtb`. `LOAD`:
//!   `ldr`, `ldrb`, `ldrh`, `ldrsb`, `ldrsh`, `ldrd`, `ldm` (plus `ldmia`/
//!   `ldmdb`/`ldmda`), unprivileged `ldrt`/`ldrbt`/`ldrht`/`ldrsbt`/
//!   `ldrsht`, exclusives `ldrex`/`ldrexb`/`ldrexh`/`ldrexd`
//!   (`pop`/`ldm*` naming `pc` lifts to `RETURN`, or `CBRANCH` when
//!   conditioned). `STORE`: `str`, `strb`, `strh`, `strd`, `stm` (plus
//!   `stmia`/`stmdb`/`stmda`), unprivileged `strt`/`strbt`/`strht`,
//!   exclusives `strex`/`strexb`/`strexh`/`strexd`, `push`.
//! - `ADD`: `add`, `adc`, saturating `qadd`, `qdadd`, `qadd16`, `qadd8`,
//!   `uqadd16`, `uqadd8`. `SUB`: `sub`, `sbc`, `rsb`, `rsc`, saturating
//!   `qsub`, `qdsub`, `qsub16`, `qsub8`, `uqsub16`, `uqsub8`. `MUL`:
//!   `mul`, `mla`, `umaal`, `mls`, halfword `smlabb`/`smlabt`/`smlatb`/
//!   `smlatt`, `smlawb`/`smlawt`, `smulbb`/`smulbt`/`smultb`/`smultt`,
//!   `smlalbb`/`smlalbt`/`smlaltb`/`smlaltt`. `DIV`: `sdiv`, `udiv`
//!   (Thumb only; ARM-mode divide is outside the decoder). `AND`: `and`,
//!   `bic`. `OR`: `orr`, `orn`. `XOR`: `eor`. `SHL`: `lsl`. `SHR`:
//!   `lsr`, `asr`, `ror`, `rrx`.
//! - `CMP`: `cmp`, `cmn`, `tst`, `teq`. `BRANCH`: plain `b`/`bx` (indirect
//!   keeps operands), `tbb`/`tbh`. `CBRANCH`: conditioned `b`/`bx`,
//!   `cbz`/`cbnz`. `CALL`: direct `bl`/`blx` (indirect keeps operands) plus
//!   `svc`, `hvc`, `smc`. `RETURN`: `pop`/`ldm*` with `pc`, plain `bx lr`.
//!   `NOP`: `nop`, `dmb`, `dsb`, `isb`, `bkpt`, `it`, `hint`, `wfe`/
//!   `wfi`/`sev`/`yield`, `cpsid`/`cpsie`, `setend`, `dbg` (mostly Thumb;
//!   ARM-mode hints/barriers are outside the decoder).

use crate::arch::Arch;
use crate::decode::disasm::{
    ARM_CONDS, ARM32_STORE, Insn, control_flow, is_arm32_ldm, is_arm32_store, resolve_movw_pair,
};

use super::coverage::{CoverageStatus, FamilyCoverage, NOP_NOTE, fam, phi_family};
use super::effects::arm32_sets_flags;
use super::{IrEffects, IrInsn, IrOp, control_rows, first_out_rest_in, unlifted};

pub(super) fn arm32_families() -> Vec<FamilyCoverage> {
    use CoverageStatus::{Implemented, Partial};
    vec![
        fam(IrOp::Copy, Implemented, ARM32_COPY, &[], None),
        fam(
            IrOp::Load,
            Implemented,
            ARM32_LOAD,
            &[],
            Some(
                "pop/ldm/ldmia/ldmdb/ldmda naming pc lift as RETURN (CBRANCH when predicated), not LOAD; exclusives carry no ordering effects; push/pop-equivalent stack deltas need register-list decoding, reported as none",
            ),
        ),
        fam(
            IrOp::Store,
            Implemented,
            ARM32_STORE,
            &[],
            Some("push lifts as STORE; stack deltas need register-list decoding, reported as none"),
        ),
        fam(
            IrOp::Add,
            Implemented,
            ARM32_ADD,
            &[],
            Some("s-suffixed forms record sets_flags; saturating Q-flag effects unmodeled"),
        ),
        fam(
            IrOp::Sub,
            Implemented,
            ARM32_SUB,
            &[],
            Some("s-suffixed forms record sets_flags; carry-in reads (sbc/rsc) unmodeled"),
        ),
        fam(IrOp::Mul, Implemented, ARM32_MUL, &[], None),
        fam(IrOp::Div, Implemented, ARM32_DIV, &[], None),
        fam(IrOp::And, Implemented, ARM32_AND, &[], None),
        fam(IrOp::Or, Implemented, ARM32_OR, &[], None),
        fam(IrOp::Xor, Implemented, ARM32_XOR, &[], None),
        fam(IrOp::Shl, Implemented, ARM32_SHL, &[], None),
        fam(
            IrOp::Shr,
            Partial,
            ARM32_SHR,
            &[],
            Some("ror/rrx are rotates, approximated as shifts"),
        ),
        fam(
            IrOp::Cmp,
            Partial,
            ARM32_CMP,
            &[],
            Some("cmp/cmn/tst/teq and s-suffixed add/sub record sets_flags"),
        ),
        fam(
            IrOp::Branch,
            Implemented,
            &["b", "bx", "tbb", "tbh"],
            &[],
            Some("condition-suffixed b/bx lift as CBRANCH; bx lr lifts as RETURN"),
        ),
        fam(
            IrOp::CBranch,
            Implemented,
            &["cbz", "cbnz"],
            &[],
            Some("plus condition-suffixed b/bx and predicated pop/ldm naming pc"),
        ),
        fam(
            IrOp::Call,
            Implemented,
            &["bl", "blx", "svc", "hvc", "smc"],
            &[],
            Some("indirect bl/blx keep operands without target"),
        ),
        fam(
            IrOp::Return,
            Implemented,
            &[],
            &[],
            Some(
                "operand-dependent: bx lr and pop/ldm naming pc (predicated forms lift as CBRANCH)",
            ),
        ),
        phi_family(),
        fam(IrOp::Nop, Implemented, ARM32_NOP, &[], Some(NOP_NOTE)),
    ]
}

/// Input/output split for an ARM32 load.
///
/// Single loads (`ldr` family) write the first operand and read the rest.
/// Load-multiples (`ldm` family, `pop`) read the base register and write
/// the listed registers; a write-back `!` base is read and written.
fn arm32_load_parts(base: &str, insn: &Insn) -> (Vec<String>, Vec<String>) {
    if !is_arm32_ldm(base) {
        return match insn.ops.as_slice() {
            [] => (Vec::new(), Vec::new()),
            [dst, rest @ ..] => (rest.to_vec(), vec![dst.clone()]),
        };
    }
    match insn.ops.as_slice() {
        [] => (Vec::new(), Vec::new()),
        [single] => match arm32_reglist(single) {
            Some(regs) => (Vec::new(), regs),
            None => (Vec::new(), vec![single.clone()]),
        },
        [first, rest @ ..] => {
            let (base_reg, writeback) = arm32_strip_bang(first);
            let mut outputs = Vec::new();
            for op in rest {
                match arm32_reglist(op) {
                    Some(regs) => outputs.extend(regs),
                    None => outputs.push(op.clone()),
                }
            }
            if writeback && !outputs.iter().any(|o| o == base_reg) {
                outputs.push(base_reg.to_string());
            }
            (vec![base_reg.to_string()], outputs)
        }
    }
}

/// Input/output split for an ARM32 store, mirroring [`arm32_load_parts`].
///
/// Single stores (`str` family) read every operand (stored value plus
/// address). Store-multiples (`stm` family, `push`) read the base register
/// and the listed registers; a write-back `!` base is also written.
fn arm32_store_parts(base: &str, insn: &Insn) -> (Vec<String>, Vec<String>) {
    if !is_arm32_stm(base) {
        return (insn.ops.clone(), Vec::new());
    }
    match insn.ops.as_slice() {
        [] => (Vec::new(), Vec::new()),
        [single] => match arm32_reglist(single) {
            Some(regs) => (regs, Vec::new()),
            None => (vec![single.clone()], Vec::new()),
        },
        [first, rest @ ..] => {
            let (base_reg, writeback) = arm32_strip_bang(first);
            let mut inputs = vec![base_reg.to_string()];
            for op in rest {
                match arm32_reglist(op) {
                    Some(regs) => inputs.extend(regs),
                    None => inputs.push(op.clone()),
                }
            }
            let outputs = if writeback {
                vec![base_reg.to_string()]
            } else {
                Vec::new()
            };
            (inputs, outputs)
        }
    }
}

/// Expand a `{r1, r2}` register-list operand into its registers.
///
/// Returns `None` when `op` is not a single brace-enclosed list, so
/// callers can fall back to treating the operand verbatim.
fn arm32_reglist(op: &str) -> Option<Vec<String>> {
    let inner = op.strip_prefix('{')?.strip_suffix('}')?;
    let regs: Vec<String> = inner
        .split(',')
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .collect();
    if regs.is_empty() { None } else { Some(regs) }
}

/// Split a write-back `!` base (`r0!` into `("r0", true)`).
fn arm32_strip_bang(op: &str) -> (&str, bool) {
    op.strip_suffix('!')
        .map_or((op, false), |base| (base, true))
}

/// Lift one ARM32/Thumb instruction.
///
/// ARMv7 Display bakes the condition code and flag suffix into the mnemonic
/// (`addeq`, `adds`, `bl.w`), so `split_arm_mnem` reduces it to the base
/// first; a stripped condition turns a plain `b` into a conditional branch
/// and keeps predicated returns on the fallthrough path.
#[must_use]
pub fn lift_arm32(insn: &Insn) -> Vec<IrInsn> {
    if let Some(cf) = control_flow(Arch::Arm32, insn) {
        return control_rows(insn, cf);
    }
    let (base, _) = split_arm_mnem(&insn.mnem);
    let (op, inputs, outputs, target) = match base {
        s if is_arm32_copy(s) => first_out_rest_in(insn, IrOp::Copy),
        s if is_arm32_load(s) => {
            let (inputs, outputs) = arm32_load_parts(s, insn);
            (IrOp::Load, inputs, outputs, None)
        }
        s if is_arm32_store(s) => {
            let (inputs, outputs) = arm32_store_parts(s, insn);
            (IrOp::Store, inputs, outputs, None)
        }
        s if is_arm32_alu(s, IrOp::Add) => first_out_rest_in(insn, IrOp::Add),
        s if is_arm32_alu(s, IrOp::Sub) => first_out_rest_in(insn, IrOp::Sub),
        s if is_arm32_alu(s, IrOp::Mul) => first_out_rest_in(insn, IrOp::Mul),
        s if is_arm32_alu(s, IrOp::Div) => first_out_rest_in(insn, IrOp::Div),
        s if is_arm32_alu(s, IrOp::And) => first_out_rest_in(insn, IrOp::And),
        s if is_arm32_alu(s, IrOp::Or) => first_out_rest_in(insn, IrOp::Or),
        s if is_arm32_alu(s, IrOp::Xor) => first_out_rest_in(insn, IrOp::Xor),
        s if is_arm32_alu(s, IrOp::Shl) => first_out_rest_in(insn, IrOp::Shl),
        s if is_arm32_alu(s, IrOp::Shr) => first_out_rest_in(insn, IrOp::Shr),
        s if ARM32_CMP.contains(&s) => (IrOp::Cmp, insn.ops.clone(), Vec::new(), None),
        s if is_arm32_nop(s) => (IrOp::Nop, Vec::new(), Vec::new(), None),
        _ => return unlifted(insn),
    };
    let sets_flags =
        matches!(op, IrOp::Add | IrOp::Sub | IrOp::Cmp) && arm32_sets_flags(base, &insn.mnem);
    vec![IrInsn {
        addr: insn.addr,
        op,
        inputs,
        outputs,
        target,
        warning: None,
        effects: IrEffects {
            sets_flags,
            sp_delta: None,
        },
        operands: insn.operands.clone(),
    }]
}

/// Lift one ARM32/Thumb instruction with its immediate predecessor, if any.
///
/// When `prev` ends where `insn` begins and the two form a `movw`+`movt`
/// pair resolving to a final address, the second row's `target` carries
/// that address; otherwise the row is identical to [`lift_arm32`].
/// Nonadjacent or unresolvable pairs keep current behavior exactly.
#[must_use]
pub fn lift_arm32_with_prev(insn: &Insn, prev: Option<&Insn>) -> Vec<IrInsn> {
    let mut rows = lift_arm32(insn);
    if let [row] = rows.as_mut_slice()
        && row.target.is_none()
        && let Some(first) = prev
        && first.addr.wrapping_add(u64::from(first.size)) == insn.addr
        && let Some(resolved) = resolve_movw_pair(first, insn)
    {
        row.target = Some(resolved);
    }
    rows
}

/// Reduce an ARMv7 mnemonic to its base plus whether it carries a condition
/// code. Strips one `.w`/`.n` width suffix, then one condition suffix
/// (`eq`..`le`, only when the remainder is a known base so `teq`/`bics`
/// survive), then one flag `s` (same guard, so `mrs`/`svc` survive).
pub(super) fn split_arm_mnem(mnem: &str) -> (&str, bool) {
    let base = mnem
        .strip_suffix(".w")
        .or_else(|| mnem.strip_suffix(".n"))
        .unwrap_or(mnem);
    if base.len() > 2 {
        let (prefix, suffix) = base.split_at(base.len() - 2);
        if ARM_CONDS.contains(&suffix) && arm_base_mnem(prefix) {
            return (prefix, true);
        }
    }
    if let Some(prefix) = base.strip_suffix('s')
        && arm_base_mnem(prefix)
    {
        return (prefix, false);
    }
    (base, false)
}

/// Whether `s` is a base mnemonic of [`lift_arm32`]: the load/store/copy
/// tables, any ALU table, the compare table, or the control/nop words
/// matched inline by the lifter.
pub(super) fn arm_base_mnem(s: &str) -> bool {
    is_arm32_copy(s)
        || is_arm32_load(s)
        || is_arm32_store(s)
        || is_arm32_alu(s, IrOp::Add)
        || is_arm32_alu(s, IrOp::Sub)
        || is_arm32_alu(s, IrOp::Mul)
        || is_arm32_alu(s, IrOp::Div)
        || is_arm32_alu(s, IrOp::And)
        || is_arm32_alu(s, IrOp::Or)
        || is_arm32_alu(s, IrOp::Xor)
        || is_arm32_alu(s, IrOp::Shl)
        || is_arm32_alu(s, IrOp::Shr)
        || ARM32_CMP.contains(&s)
        || is_arm32_nop(s)
        || matches!(
            s,
            "b" | "bl" | "blx" | "bx" | "cbz" | "cbnz" | "tbb" | "tbh" | "svc" | "hvc" | "smc"
        )
}

fn is_arm32_copy(s: &str) -> bool {
    ARM32_COPY.contains(&s)
}

fn is_arm32_load(s: &str) -> bool {
    ARM32_LOAD.contains(&s)
}

pub(super) fn is_arm32_alu(s: &str, op: IrOp) -> bool {
    match op {
        IrOp::Add => ARM32_ADD.contains(&s),
        IrOp::Sub => ARM32_SUB.contains(&s),
        IrOp::Mul => ARM32_MUL.contains(&s),
        IrOp::Div => ARM32_DIV.contains(&s),
        IrOp::And => ARM32_AND.contains(&s),
        IrOp::Or => ARM32_OR.contains(&s),
        IrOp::Xor => ARM32_XOR.contains(&s),
        IrOp::Shl => ARM32_SHL.contains(&s),
        IrOp::Shr => ARM32_SHR.contains(&s),
        _ => false,
    }
}

/// Whether `s` is a store-multiple covered by the register-list store
/// rule (`stm` and its `ia`/`db`/`da` addressing-mode spellings, plus
/// the `push` alias for `stmdb sp!`).
fn is_arm32_stm(s: &str) -> bool {
    s == "push" || s == "stm" || s == "stmia" || s == "stmdb" || s == "stmda"
}

fn is_arm32_nop(s: &str) -> bool {
    ARM32_NOP.contains(&s)
}

const ARM32_COPY: &[&str] = &[
    "mov", "movw", "movt", "mvn", "adr", "swp", "swpb", "clz", "rev", "rev16", "revsh", "rbit",
    "sxth", "sxtb", "uxth", "uxtb",
];

const ARM32_LOAD: &[&str] = &[
    "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd", "ldm", "ldmia", "ldmdb", "ldmda", "pop",
    "ldrt", "ldrbt", "ldrht", "ldrsbt", "ldrsht", "ldrex", "ldrexb", "ldrexh", "ldrexd",
];

const ARM32_ADD: &[&str] = &[
    "add", "adc", "qadd", "qdadd", "qadd16", "qadd8", "uqadd16", "uqadd8",
];

const ARM32_SUB: &[&str] = &[
    "sub", "sbc", "rsb", "rsc", "qsub", "qdsub", "qsub16", "qsub8", "uqsub16", "uqsub8",
];

const ARM32_MUL: &[&str] = &[
    "mul", "mla", "umaal", "mls", "smlabb", "smlabt", "smlatb", "smlatt", "smlawb", "smlawt",
    "smulbb", "smulbt", "smultb", "smultt", "smlalbb", "smlalbt", "smlaltb", "smlaltt",
];

const ARM32_DIV: &[&str] = &["sdiv", "udiv"];

const ARM32_AND: &[&str] = &["and", "bic"];

const ARM32_OR: &[&str] = &["orr", "orn"];

const ARM32_XOR: &[&str] = &["eor"];

const ARM32_SHL: &[&str] = &["lsl"];

const ARM32_SHR: &[&str] = &["lsr", "asr", "ror", "rrx"];

pub(super) const ARM32_CMP: &[&str] = &["cmp", "cmn", "tst", "teq"];

const ARM32_NOP: &[&str] = &[
    "nop", "dmb", "dsb", "isb", "bkpt", "it", "hint", "wfe", "wfi", "sev", "yield", "cpsid",
    "cpsie", "setend", "dbg",
];

pub(super) fn arm32_mapped(mnem: &str) -> bool {
    arm_base_mnem(split_arm_mnem(mnem).0)
}
