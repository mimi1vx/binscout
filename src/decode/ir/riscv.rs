//! `lift_riscv` covers RISC-V mnemonics as rvdasm prints them with
//! `no-aliases` (canonical names: compressed forms keep their `c.` prefix,
//! so `c.addi` never prints as `addi` and the `li`/`mv`/`ret`/`nop`
//! aliases never appear; atomics carry their ordering as `.aq`/`.rl`/
//! `.aqrl`, stripped before lookup):
//!
//! - `COPY`: `lui`, `auipc` (pc-relative add folded away), `c.lui`,
//!   `c.mv`, `c.li`, CSR `csrrw`/`csrrs`/`csrrc`/`csrrwi`/`csrrsi`/
//!   `csrrci`, FP moves/converts `fmv`/`fsgnj*`/`fcvt*`. `LOAD`: `lb`/
//!   `lh`/`lw`/`lbu`/`lhu`/`ld`/`lwu`, FP `flw`/`fld`, the `c.` loads
//!   (including `sp`-relative), `lr.w`/`lr.d`, read-modify-write atomics
//!   `amo*` (store half unmodeled). `STORE`: `sb`/`sh`/`sw`/`sd`, FP
//!   `fsw`/`fsd`, the `c.` stores, `sc.w`/`sc.d`.
//! - `ADD`: `add`, `addi`, `addw`, `addiw`, the `c.` adds (`c.addi4spn`/
//!   `c.addi16sp`/`c.addiw`/`c.add`/`c.addw`), FP `fadd`. `SUB`: `sub`,
//!   `subw`, `c.sub`, `c.subw`, FP `fsub`. `MUL`: `mul`, `mulh`,
//!   `mulhsu`, `mulhu`, `mulw`, FP `fmul`/`fmadd`/`fmsub`/`fnmadd`/
//!   `fnmsub` (fused add folded away). `DIV`: `div`, `divu`, `rem`,
//!   `remu`, `divw`, `divuw`, `remw`, `remuw`, FP `fdiv`. `AND`: `and`,
//!   `andi`, `c.and`, `c.andi`. `OR`: `or`, `ori`, `c.or`. `XOR`: `xor`,
//!   `xori`, `c.xor`. `SHL`: `sll`, `slli`, `sllw`, `slliw`, `c.slli`.
//!   `SHR`: `srl`, `srli`, `sra`, `srai`, `srlw`, `srliw`, `sraw`,
//!   `sraiw`, `c.srli`, `c.srai`.
//! - `CMP`: `slt`, `slti`, `sltu`, `sltiu`, FP `feq`/`flt`/`fle`.
//!   `BRANCH`: `c.j`, plus non-link `jal`/`jalr`/`jr`/`c.jalr`/`c.jr`
//!   (indirect keeps operands). `CBRANCH`: `beq`, `bne`, `blt`, `bge`,
//!   `bltu`, `bgeu`, `c.beqz`, `c.bnez`. `CALL`: `c.jal`, link-writing
//!   `jal`/`jalr`/`c.jalr`, `call`, `tail`, `ecall`, `ebreak` (traps
//!   mirror x86 `int3`). `RETURN`: operand-dependent (`jalr`-family
//!   reading `ra` into `x0`, what objdump prints as `ret`). `NOP`:
//!   `fence`, `unimp`, `c.unimp` (`unimp` is the `csrrw x0, cycle, x0`
//!   encoding rvdasm names; `nop` also maps, for the cross-arch
//!   genuine-nop contract, though no-aliases text never prints it).
//!   Still unmapped by design: the
//!   V vector extension, Zbb-style bitmanip, FP `fmin`/`fmax`/`fsqrt`/
//!   `fclass`, and privileged `mret`/`sret`/`sfence`/`hfence`.

use crate::arch::Arch;
use crate::decode::disasm::{
    Insn, RISCV_CALL, RISCV_CBRANCH, control_flow, is_riscv_cbranch, is_riscv_jump,
    resolve_auipc_pair,
};

use super::coverage::{CoverageStatus, FamilyCoverage, NOP_NOTE, fam, phi_family};
use super::{IrEffects, IrInsn, IrOp, control_rows, first_out_rest_in, unlifted};

pub(super) fn riscv_families() -> Vec<FamilyCoverage> {
    use CoverageStatus::Implemented;
    vec![
        fam(
            IrOp::Copy,
            Implemented,
            RISCV_COPY,
            &[],
            Some("auipc folds the pc-relative add away; fused FP multiply-adds are under Mul"),
        ),
        fam(
            IrOp::Load,
            Implemented,
            RISCV_LOAD,
            &[],
            Some(
                "atomic ordering suffixes (.aq/.rl/.aqrl) strip before lookup; read-modify-write atomics fold the store half away",
            ),
        ),
        fam(
            IrOp::Store,
            Implemented,
            RISCV_STORE,
            &[],
            Some("atomic ordering suffixes (.aq/.rl/.aqrl) strip before lookup"),
        ),
        fam(
            IrOp::Add,
            Implemented,
            RISCV_ADD,
            &[],
            Some("no flag effects on any integer or FP form"),
        ),
        fam(
            IrOp::Sub,
            Implemented,
            RISCV_SUB,
            &[],
            Some("no flag effects on any integer or FP form"),
        ),
        fam(
            IrOp::Mul,
            Implemented,
            RISCV_MUL,
            &[],
            Some("fused FP multiply-adds fold the add away"),
        ),
        fam(IrOp::Div, Implemented, RISCV_DIV, &[], None),
        fam(IrOp::And, Implemented, RISCV_AND, &[], None),
        fam(IrOp::Or, Implemented, RISCV_OR, &[], None),
        fam(IrOp::Xor, Implemented, RISCV_XOR, &[], None),
        fam(IrOp::Shl, Implemented, RISCV_SHL, &[], None),
        fam(IrOp::Shr, Implemented, RISCV_SHR, &[], None),
        fam(
            IrOp::Cmp,
            Implemented,
            RISCV_CMP,
            &[],
            Some("set-less-than and FP compares record no flags (RISC-V has none)"),
        ),
        fam(
            IrOp::Branch,
            Implemented,
            &["c.j"],
            &[],
            Some(
                "plus non-link jal/jalr/jr/c.jalr/c.jr (indirect keeps operands; link forms are Call, ra-targeting forms are Return)",
            ),
        ),
        fam(IrOp::CBranch, Implemented, RISCV_CBRANCH, &[], None),
        fam(
            IrOp::Call,
            Implemented,
            RISCV_CALL,
            &[],
            Some(
                "plus link-writing jal/jalr/c.jalr (indirect keeps operands); ebreak/c.ebreak mirror x86 int3",
            ),
        ),
        fam(
            IrOp::Return,
            Implemented,
            &["ret"],
            &[],
            Some(
                "operand-dependent: jalr/jr/c.jalr/c.jr reading ra into x0 (what objdump prints as ret)",
            ),
        ),
        phi_family(),
        fam(IrOp::Nop, Implemented, RISCV_NOP, &[], Some(NOP_NOTE)),
    ]
}

/// Lift one RISC-V (32- or 64-bit) instruction.
///
/// Mode-agnostic by design (one table for both XLENs): RISC-V has no
/// flags, so `sets_flags` is always false, and frame-pointer effects are
/// magnitudes, so `sp_delta` is assigned by [`lift`](super::lift), which owns the arch
/// context. `jal`/`jalr`-family jumps split by operand: link-writing forms
/// lift as `Call`, `ra`-into-`x0` forms as `Return`, the rest as `Branch`.
#[must_use]
pub fn lift_riscv(insn: &Insn) -> Vec<IrInsn> {
    if let Some(cf) = control_flow(Arch::Riscv64, insn) {
        return control_rows(insn, cf);
    }
    let mnem = insn.mnem.as_str();
    let (op, inputs, outputs, target) = match mnem {
        s if is_riscv_copy(s) => first_out_rest_in(insn, IrOp::Copy),
        s if is_riscv_load(s) => first_out_rest_in(insn, IrOp::Load),
        s if is_riscv_store(s) => (IrOp::Store, insn.ops.clone(), Vec::new(), None),
        s if is_riscv_alu(s, IrOp::Add) => first_out_rest_in(insn, IrOp::Add),
        s if is_riscv_alu(s, IrOp::Sub) => first_out_rest_in(insn, IrOp::Sub),
        s if is_riscv_alu(s, IrOp::Mul) => first_out_rest_in(insn, IrOp::Mul),
        s if is_riscv_alu(s, IrOp::Div) => first_out_rest_in(insn, IrOp::Div),
        s if is_riscv_alu(s, IrOp::And) => first_out_rest_in(insn, IrOp::And),
        s if is_riscv_alu(s, IrOp::Or) => first_out_rest_in(insn, IrOp::Or),
        s if is_riscv_alu(s, IrOp::Xor) => first_out_rest_in(insn, IrOp::Xor),
        s if is_riscv_alu(s, IrOp::Shl) => first_out_rest_in(insn, IrOp::Shl),
        s if is_riscv_alu(s, IrOp::Shr) => first_out_rest_in(insn, IrOp::Shr),
        s if is_riscv_cmp(s) => (IrOp::Cmp, insn.ops.clone(), Vec::new(), None),
        s if is_riscv_nop(s) => (IrOp::Nop, Vec::new(), Vec::new(), None),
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

/// Lift one RISC-V instruction with its immediate predecessor, if any.
///
/// When `prev` ends where `insn` begins and the two form an
/// `auipc`+`addi`/`addiw`/`lw`/`ld`/`sw` pair resolving to a final
/// address, the second row's `target` carries that address; otherwise the
/// row is identical to [`lift_riscv`]. Nonadjacent or unresolvable pairs
/// keep current behavior exactly.
#[must_use]
pub fn lift_riscv_with_prev(insn: &Insn, prev: Option<&Insn>) -> Vec<IrInsn> {
    let mut rows = lift_riscv(insn);
    if let [row] = rows.as_mut_slice()
        && row.target.is_none()
        && let Some(first) = prev
        && first.addr.wrapping_add(u64::from(first.size)) == insn.addr
        && let Some(resolved) = resolve_auipc_pair(first, insn)
    {
        row.target = Some(resolved);
    }
    rows
}

/// Strip a RISC-V atomic ordering suffix (`.aq`, `.rl`, `.aqrl`): the
/// tables list the bare mnemonic, and only load/store families consult
/// suffixed forms.
fn strip_riscv_atomic(s: &str) -> &str {
    s.strip_suffix(".aqrl")
        .or_else(|| s.strip_suffix(".aq"))
        .or_else(|| s.strip_suffix(".rl"))
        .unwrap_or(s)
}

fn is_riscv_copy(s: &str) -> bool {
    RISCV_COPY.contains(&s)
}

fn is_riscv_load(s: &str) -> bool {
    RISCV_LOAD.contains(&strip_riscv_atomic(s))
}

fn is_riscv_store(s: &str) -> bool {
    RISCV_STORE.contains(&strip_riscv_atomic(s))
}

fn is_riscv_alu(s: &str, op: IrOp) -> bool {
    match op {
        IrOp::Add => RISCV_ADD.contains(&s),
        IrOp::Sub => RISCV_SUB.contains(&s),
        IrOp::Mul => RISCV_MUL.contains(&s),
        IrOp::Div => RISCV_DIV.contains(&s),
        IrOp::And => RISCV_AND.contains(&s),
        IrOp::Or => RISCV_OR.contains(&s),
        IrOp::Xor => RISCV_XOR.contains(&s),
        IrOp::Shl => RISCV_SHL.contains(&s),
        IrOp::Shr => RISCV_SHR.contains(&s),
        _ => false,
    }
}

fn is_riscv_cmp(s: &str) -> bool {
    RISCV_CMP.contains(&s)
}

fn is_riscv_nop(s: &str) -> bool {
    RISCV_NOP.contains(&s)
}

/// Canonical rvdasm `no-aliases` mnemonics (compressed forms keep their
/// `c.` prefix; `li`/`mv`/`ret`/`nop` aliases never appear).
const RISCV_COPY: &[&str] = &[
    "lui",
    "auipc",
    "c.lui",
    "c.mv",
    "c.li",
    "csrrw",
    "csrrs",
    "csrrc",
    "csrrwi",
    "csrrsi",
    "csrrci",
    "fmv.s",
    "fmv.d",
    "fsgnj.s",
    "fsgnj.d",
    "fsgnjn.s",
    "fsgnjn.d",
    "fsgnjx.s",
    "fsgnjx.d",
    "fcvt.s.d",
    "fcvt.d.s",
    "fcvt.s.w",
    "fcvt.s.wu",
    "fcvt.s.l",
    "fcvt.s.lu",
    "fcvt.d.w",
    "fcvt.d.wu",
    "fcvt.d.l",
    "fcvt.d.lu",
    "fcvt.w.s",
    "fcvt.wu.s",
    "fcvt.l.s",
    "fcvt.lu.s",
    "fcvt.w.d",
    "fcvt.wu.d",
    "fcvt.l.d",
    "fcvt.lu.d",
];

const RISCV_LOAD: &[&str] = &[
    "lb",
    "lh",
    "lw",
    "lbu",
    "lhu",
    "ld",
    "lwu",
    "flw",
    "fld",
    "c.lw",
    "c.ld",
    "c.flw",
    "c.fld",
    "c.lwsp",
    "c.ldsp",
    "c.flwsp",
    "c.fldsp",
    "lr.w",
    "lr.d",
    "amoadd.w",
    "amoadd.d",
    "amoxor.w",
    "amoxor.d",
    "amoand.w",
    "amoand.d",
    "amoor.w",
    "amoor.d",
    "amomin.w",
    "amomin.d",
    "amomax.w",
    "amomax.d",
    "amominu.w",
    "amominu.d",
    "amomaxu.w",
    "amomaxu.d",
    "amoswap.w",
    "amoswap.d",
];

const RISCV_STORE: &[&str] = &[
    "sb", "sh", "sw", "sd", "fsw", "fsd", "c.sw", "c.sd", "c.fsw", "c.fsd", "c.swsp", "c.sdsp",
    "c.fswsp", "c.fsdsp", "sc.w", "sc.d",
];

const RISCV_ADD: &[&str] = &[
    "add",
    "addi",
    "addw",
    "addiw",
    "c.addi",
    "c.addiw",
    "c.add",
    "c.addw",
    "c.addi16sp",
    "c.addi4spn",
    "fadd.s",
    "fadd.d",
];

const RISCV_SUB: &[&str] = &["sub", "subw", "c.sub", "c.subw", "fsub.s", "fsub.d"];

const RISCV_MUL: &[&str] = &[
    "mul", "mulh", "mulhsu", "mulhu", "mulw", "fmul.s", "fmul.d", "fmadd.s", "fmadd.d", "fmsub.s",
    "fmsub.d", "fnmadd.s", "fnmadd.d", "fnmsub.s", "fnmsub.d",
];

const RISCV_DIV: &[&str] = &[
    "div", "divu", "rem", "remu", "divw", "divuw", "remw", "remuw", "fdiv.s", "fdiv.d",
];

const RISCV_AND: &[&str] = &["and", "andi", "c.and", "c.andi"];

const RISCV_OR: &[&str] = &["or", "ori", "c.or"];

const RISCV_XOR: &[&str] = &["xor", "xori", "c.xor"];

const RISCV_SHL: &[&str] = &["sll", "slli", "sllw", "slliw", "c.slli"];

const RISCV_SHR: &[&str] = &[
    "srl", "srli", "sra", "srai", "srlw", "srliw", "sraw", "sraiw", "c.srli", "c.srai",
];

const RISCV_CMP: &[&str] = &[
    "slt", "slti", "sltu", "sltiu", "feq.s", "feq.d", "flt.s", "flt.d", "fle.s", "fle.d",
];

const RISCV_NOP: &[&str] = &["nop", "fence", "unimp", "c.unimp"];

pub(super) fn riscv_mapped(mnem: &str) -> bool {
    is_riscv_copy(mnem)
        || is_riscv_load(mnem)
        || is_riscv_store(mnem)
        || is_riscv_alu(mnem, IrOp::Add)
        || is_riscv_alu(mnem, IrOp::Sub)
        || is_riscv_alu(mnem, IrOp::Mul)
        || is_riscv_alu(mnem, IrOp::Div)
        || is_riscv_alu(mnem, IrOp::And)
        || is_riscv_alu(mnem, IrOp::Or)
        || is_riscv_alu(mnem, IrOp::Xor)
        || is_riscv_alu(mnem, IrOp::Shl)
        || is_riscv_alu(mnem, IrOp::Shr)
        || is_riscv_cmp(mnem)
        || mnem == "c.j"
        || is_riscv_cbranch(mnem)
        || RISCV_CALL.contains(&mnem)
        || is_riscv_jump(mnem)
        || mnem == "ret"
        || is_riscv_nop(mnem)
}
