//! `lift_ppc` covers PowerPC base-ISA mnemonics as the powerpc crate prints
//! them in `simplified` form (LK/AA/BO folded into the mnemonic, e.g. `bl`,
//! `bne`, `blr`; `ori r0,r0,0` prints as `nop`, `or` with matching sources
//! as `mr`, `addi` with a zero base as `li`, negative immediates as
//! `subi`/`subis`):
//!
//! - `COPY`: `mr`, `li`, `lis`, SPR moves (`mflr`/`mfctr`/`mfcr`/`mfxer`/
//!   `mftb`/`mfmsr`/`mfocrf`/`mfspr` and `mtlr`/`mtctr`/`mtcrf`/`mtxer`/
//!   `mtspr`/`mtmsr`/`mtmsrd`, `mcrf`), CR moves (`crmove`/`crclr`/
//!   `crset`/`crnot`), FP `fmr`/`fabs`/`fnabs`. `LOAD`: `lbz`/`lbzu`/
//!   `lbzx`/`lbzux`, `lhz`/`lhzu`/`lhzx`/`lhzux`, `lha`/`lhau`/`lhax`/
//!   `lhaux`, `lwz`/`lwzu`/`lwzx`/`lwzux`, `lmw`, `lswi`/`lswx`, `lwarx`,
//!   `lwbrx`/`lhbrx`, FP `lfd`/`lfdu`/`lfdx`/`lfdux`/`lfs`/`lfsu`/`lfsx`/
//!   `lfsux`, 64-bit `ld`/`ldu`/`ldx`/`ldux`/`lwa`/`lwax`/`lwaux`/
//!   `ldarx`. `STORE`: `stb`/`stbu`/`stbx`/`stbux`, `sth`/`sthu`/`sthx`/
//!   `sthux`, `stw`/`stwu`/`stwx`/`stwux`, `stmw`, `stswi`/`stswx`,
//!   `stwcx.`/`stwbrx`/`sthbrx`, FP `stfd`/`stfdu`/`stfdx`/`stfdux`/
//!   `stfs`/`stfsu`/`stfsx`/`stfsux`/`stfiwx`, 64-bit `std`/`stdu`/`stdx`/
//!   `stdux`/`stdcx.`.
//! - `ADD`: `add`, `addc`, `adde`, `addi`, `addic`, `addic.`, `addis`,
//!   `addme`, `addze`, FP `fadd`/`fadds`. `SUB`: `subf`, `subfc`, `subfe`,
//!   `subfic`, `subi`, `subic`, `subic.`, `subis`, `subfme`, `subfze`,
//!   `neg`, FP `fsub`/`fsubs`. `MUL`: `mullw`, `mulhw`, `mulhwu`, `mulli`,
//!   FP `fmul`/`fmuls`/`fmadd`/`fmadds`/`fmsub`/`fmsubs`/`fnmadd`/
//!   `fnmadds`/`fnmsub`/`fnmsubs` (fused add folded away). `DIV`: `divw`,
//!   `divwu`, FP `fdiv`/`fdivs`. `AND`: `and`, `andc`, `andi`, `andis`,
//!   `nand`. `OR`: `or`, `orc`, `ori`, `oris`, `nor`. `XOR`: `xor`,
//!   `xori`, `xoris`, `eqv`. `SHL`: `slw`, `rlwimi`, `rlwinm`, `rlwnm`
//!   and the `rlwinm` clear/extend/rotate aliases (`clrlwi`, `clrrwi`,
//!   `extlwi`, `extrwi`, `rotlwi`, `rotrwi`, `slwi`, `srwi`, `rotlw`).
//!   `SHR`: `srw`, `sraw`, `srawi`.
//! - `CMP`: `cmpw`, `cmpwi`, `cmplw`, `cmplwi` (plus `cmp`/`cmpi`/`cmpl`/
//!   `cmpli` spellings), 64-bit `cmpd`/`cmpdi`/`cmpld`/`cmpldi`, FP
//!   `fcmpo`/`fcmpu`. `BRANCH`: `b`, `ba`, `bctr` (indirect keeps
//!   operands). `CBRANCH`: `bc` family (`bne`, `beq`, `blt`, `ble`,
//!   `bge`, `bgt`, `bso`, `bns`, `bdnz*`, `bdz*`, generic `bc`) and LR/CTR
//!   forms (`bnelr`, `beqlr`, `bdnzlr`, `bdzlr`, generic `bclr`; `beqctr`,
//!   generic `bcctr`) — each with optional `l` (link: lifts as `CALL`),
//!   `a` (absolute), `lr`/`ctr`, and `+`/`-` hint suffixes. `CALL`:
//!   `bl`, `bla`, link (`l`-suffixed) conditionals (`bnel`, `bltl`, ...),
//!   indirect-link forms (`blrl`, `bctrl`, `bnelrl`, `beqctrl`, `bcctrl`,
//!   `bclrl`), traps (`sc`, `tw*`, `td*`, `trap`, mirror x86 `int3`).
//!   `RETURN`: `blr`, `rfi`, `rfid`. `NOP`: `nop`, `sync`, `lwsync`,
//!   `ptesync`, `eieio`, `isync`. Still unmapped by design: AltiVec/
//!   paired-singles/VMX128 (decode as `Illegal`), FP converts/roundings
//!   (`fctiw*`, `fcfid`, `frsp`, `fres`, `frsqrte`, `fsel`, `fsqrt`),
//!   cache/TLB ops (`dcb*`, `icbi`, `tlbie`, `tlbsync`), CR logicals
//!   beyond moves (`crand`, `cror`, `crxor`, ...), and privileged
//!   MMU/debug SPRs.

use crate::arch::Arch;
use crate::decode::disasm::{
    Insn, PPC_CBRANCH_BASES, control_flow, ppc_is_branch, ppc_is_call, ppc_is_cbranch, ppc_is_ret,
};

use super::coverage::{CoverageStatus, FamilyCoverage, NOP_NOTE, fam, phi_family};
use super::{IrEffects, IrInsn, IrOp, control_rows, first_out_rest_in, unlifted};

/// PowerPC base-ISA families (rsdbg-9syq): the `is_ppc_*` predicates
/// consult these tables (after `ppc_base_mnem` strips one `o` overflow
/// suffix and one `.` record suffix), and [`coverage`](super::coverage::coverage) publishes the same
/// slices so the report cannot drift from the lifters. Branch suffixes
/// (`l` link, `a` absolute, `lr`/`ctr`, `+`/`-` hints) are handled by the
/// control helpers, not the tables: the published control lists hold the
/// unconditional spellings plus the condition bases, and the arch note
/// documents the suffix rule.
pub(super) fn ppc_families() -> Vec<FamilyCoverage> {
    use CoverageStatus::Implemented;
    vec![
        fam(IrOp::Copy, Implemented, PPC_COPY, &[], None),
        fam(IrOp::Load, Implemented, PPC_LOAD, &[], None),
        fam(IrOp::Store, Implemented, PPC_STORE, &[], None),
        fam(
            IrOp::Add,
            Implemented,
            PPC_ADD,
            &[],
            Some("no flag effects on any integer or FP form"),
        ),
        fam(
            IrOp::Sub,
            Implemented,
            PPC_SUB,
            &[],
            Some("no flag effects on any integer or FP form"),
        ),
        fam(IrOp::Mul, Implemented, PPC_MUL, &[], None),
        fam(IrOp::Div, Implemented, PPC_DIV, &[], None),
        fam(IrOp::And, Implemented, PPC_AND, &[], None),
        fam(IrOp::Or, Implemented, PPC_OR, &[], None),
        fam(IrOp::Xor, Implemented, PPC_XOR, &[], None),
        fam(
            IrOp::Shl,
            Implemented,
            PPC_SHL,
            &[],
            Some("rotates approximate to shifts; exact bit motion is out of scope"),
        ),
        fam(IrOp::Shr, Implemented, PPC_SHR, &[], None),
        fam(
            IrOp::Cmp,
            Implemented,
            PPC_CMP,
            &[],
            Some("integer and FP compares record no flags (PPC CR effects unmodeled)"),
        ),
        fam(
            IrOp::Branch,
            Implemented,
            PPC_BRANCH,
            &[],
            Some("plus unconditional lr/ctr spellings via suffix rule (see arch note)"),
        ),
        fam(
            IrOp::CBranch,
            Implemented,
            PPC_CBRANCH,
            &[],
            Some("condition bases; l-suffixed forms lift as Call (see arch note)"),
        ),
        fam(
            IrOp::Call,
            Implemented,
            PPC_CALL,
            &[],
            Some(
                "plus l-suffixed conditionals and indirect-link lr/ctr forms; traps mirror x86 int3",
            ),
        ),
        fam(
            IrOp::Return,
            Implemented,
            PPC_RETURN,
            &[],
            Some("exact: blr plus rfi/rfid"),
        ),
        phi_family(),
        fam(IrOp::Nop, Implemented, PPC_NOP, &[], Some(NOP_NOTE)),
    ]
}

/// Lift one PowerPC (32- or 64-bit) instruction.
///
/// Mode-agnostic by design (one table for both modes): PowerPC has no
/// flags in the IR sense (CR/XER effects unmodeled), so `sets_flags` is
/// always false, and `sp_delta` is assigned by [`lift`](super::lift). Data tables
/// consult `ppc_base_mnem` (one overflow `o` and one record `.`
/// stripped); control splits by suffix: `l`-suffixed direct branches and
/// indirect-link `lr`/`ctr` forms lift as `Call`, `blr`/`rfi`/`rfid` as
/// `Return`, the rest as `Branch`/`CBranch` (see `ppc_is_call` in
/// `crate::disasm`).
#[must_use]
pub fn lift_ppc(insn: &Insn) -> Vec<IrInsn> {
    if let Some(cf) = control_flow(Arch::Ppc64, insn) {
        return control_rows(insn, cf);
    }
    let mnem = insn.mnem.as_str();
    let base = ppc_base_mnem(mnem);
    let (op, inputs, outputs, target) = match base {
        s if is_ppc_copy(s) => first_out_rest_in(insn, IrOp::Copy),
        s if is_ppc_load(s) => first_out_rest_in(insn, IrOp::Load),
        s if is_ppc_store(s) => (IrOp::Store, insn.ops.clone(), Vec::new(), None),
        s if is_ppc_alu(s, IrOp::Add) => first_out_rest_in(insn, IrOp::Add),
        s if is_ppc_alu(s, IrOp::Sub) => first_out_rest_in(insn, IrOp::Sub),
        s if is_ppc_alu(s, IrOp::Mul) => first_out_rest_in(insn, IrOp::Mul),
        s if is_ppc_alu(s, IrOp::Div) => first_out_rest_in(insn, IrOp::Div),
        s if is_ppc_alu(s, IrOp::And) => first_out_rest_in(insn, IrOp::And),
        s if is_ppc_alu(s, IrOp::Or) => first_out_rest_in(insn, IrOp::Or),
        s if is_ppc_alu(s, IrOp::Xor) => first_out_rest_in(insn, IrOp::Xor),
        s if is_ppc_alu(s, IrOp::Shl) => first_out_rest_in(insn, IrOp::Shl),
        s if is_ppc_alu(s, IrOp::Shr) => first_out_rest_in(insn, IrOp::Shr),
        s if is_ppc_cmp(s) => (IrOp::Cmp, insn.ops.clone(), Vec::new(), None),
        s if is_ppc_nop(s) => (IrOp::Nop, Vec::new(), Vec::new(), None),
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

/// Reduce a PowerPC mnemonic to its base: one record `.` suffix, then one
/// overflow `o` suffix, each stripped only when the remainder is a known
/// base (so `eieio`, `sync`, `isync` survive: `eiei`, `syn`, `isyn` are
/// not bases).
fn ppc_base_mnem(mnem: &str) -> &str {
    let no_dot = mnem.strip_suffix('.').unwrap_or(mnem);
    if let Some(no_o) = no_dot.strip_suffix('o')
        && ppc_base_known(no_o)
    {
        return no_o;
    }
    // A bare `.`-strip that leaves an unknown stem (e.g. `andi.` whose
    // table holds `andi`) still resolves through the tables below; only
    // fall back to the full mnemonic when neither stem is known.
    if ppc_base_known(no_dot) || !ppc_base_known(mnem) {
        return no_dot;
    }
    mnem
}

/// Whether `s` is a PowerPC base mnemonic: any data table, compare,
/// nop, or control word matched inline by the lifter.
fn ppc_base_known(s: &str) -> bool {
    is_ppc_copy(s)
        || is_ppc_load(s)
        || is_ppc_store(s)
        || is_ppc_alu(s, IrOp::Add)
        || is_ppc_alu(s, IrOp::Sub)
        || is_ppc_alu(s, IrOp::Mul)
        || is_ppc_alu(s, IrOp::Div)
        || is_ppc_alu(s, IrOp::And)
        || is_ppc_alu(s, IrOp::Or)
        || is_ppc_alu(s, IrOp::Xor)
        || is_ppc_alu(s, IrOp::Shl)
        || is_ppc_alu(s, IrOp::Shr)
        || is_ppc_cmp(s)
        || is_ppc_nop(s)
        || matches!(
            s,
            "b" | "ba"
                | "bl"
                | "bla"
                | "blr"
                | "blrl"
                | "bctr"
                | "bctrl"
                | "bc"
                | "bclr"
                | "bcctr"
                | "sc"
                | "rfi"
                | "rfid"
                | "trap"
        )
        || PPC_CBRANCH_BASES.contains(&s)
}

fn is_ppc_copy(s: &str) -> bool {
    PPC_COPY.contains(&s)
}

fn is_ppc_load(s: &str) -> bool {
    PPC_LOAD.contains(&s)
}

fn is_ppc_store(s: &str) -> bool {
    PPC_STORE.contains(&s)
}

fn is_ppc_alu(s: &str, op: IrOp) -> bool {
    match op {
        IrOp::Add => PPC_ADD.contains(&s),
        IrOp::Sub => PPC_SUB.contains(&s),
        IrOp::Mul => PPC_MUL.contains(&s),
        IrOp::Div => PPC_DIV.contains(&s),
        IrOp::And => PPC_AND.contains(&s),
        IrOp::Or => PPC_OR.contains(&s),
        IrOp::Xor => PPC_XOR.contains(&s),
        IrOp::Shl => PPC_SHL.contains(&s),
        IrOp::Shr => PPC_SHR.contains(&s),
        _ => false,
    }
}

fn is_ppc_cmp(s: &str) -> bool {
    PPC_CMP.contains(&s)
}

fn is_ppc_nop(s: &str) -> bool {
    PPC_NOP.contains(&s)
}

/// Canonical powerpc `simplified` mnemonics (base forms before
/// `ppc_base_mnem` strips one overflow `o` and one record `.`;
/// `andi`/`andis` only ever print dotted, so the tables hold the
/// stripped stems like the ARM base forms).
const PPC_COPY: &[&str] = &[
    "mr", "li", "lis", "mflr", "mfctr", "mfcr", "mfxer", "mftb", "mfmsr", "mfocrf", "mfspr",
    "mtlr", "mtctr", "mtcrf", "mtxer", "mtspr", "mtmsr", "mtmsrd", "mcrf", "crmove", "crclr",
    "crset", "crnot", "fmr", "fabs", "fnabs",
];

const PPC_LOAD: &[&str] = &[
    "lbz", "lbzu", "lbzx", "lbzux", "lhz", "lhzu", "lhzx", "lhzux", "lha", "lhau", "lhax", "lhaux",
    "lwz", "lwzu", "lwzx", "lwzux", "lmw", "lswi", "lswx", "lwarx", "lwbrx", "lhbrx", "lfd",
    "lfdu", "lfdx", "lfdux", "lfs", "lfsu", "lfsx", "lfsux", "ld", "ldu", "ldx", "ldux", "lwa",
    "lwax", "lwaux", "ldarx",
];

const PPC_STORE: &[&str] = &[
    "stb", "stbu", "stbx", "stbux", "sth", "sthu", "sthx", "sthux", "stw", "stwu", "stwx", "stwux",
    "stmw", "stswi", "stswx", "stwcx", "stwbrx", "sthbrx", "stfd", "stfdu", "stfdx", "stfdux",
    "stfs", "stfsu", "stfsx", "stfsux", "stfiwx", "std", "stdu", "stdx", "stdux", "stdcx",
];

const PPC_ADD: &[&str] = &[
    "add", "addc", "adde", "addi", "addic", "addis", "addme", "addze", "fadd", "fadds",
];

const PPC_SUB: &[&str] = &[
    "subf", "subfc", "subfe", "subfic", "subi", "subic", "subis", "subfme", "subfze", "neg",
    "fsub", "fsubs",
];

const PPC_MUL: &[&str] = &[
    "mullw", "mulhw", "mulhwu", "mulli", "fmul", "fmuls", "fmadd", "fmadds", "fmsub", "fmsubs",
    "fnmadd", "fnmadds", "fnmsub", "fnmsubs",
];

const PPC_DIV: &[&str] = &["divw", "divwu", "fdiv", "fdivs"];

const PPC_AND: &[&str] = &["and", "andc", "andi", "andis", "nand"];

const PPC_OR: &[&str] = &["or", "orc", "ori", "oris", "nor"];

const PPC_XOR: &[&str] = &["xor", "xori", "xoris", "eqv"];

const PPC_SHL: &[&str] = &[
    "slw", "rlwimi", "rlwinm", "rlwnm", "clrlwi", "clrrwi", "clrlslwi", "extlwi", "extrwi",
    "rotlwi", "rotrwi", "slwi", "srwi", "rotlw",
];

const PPC_SHR: &[&str] = &["srw", "sraw", "srawi"];

const PPC_CMP: &[&str] = &[
    "cmp", "cmpi", "cmpl", "cmpli", "cmpw", "cmpwi", "cmplw", "cmplwi", "cmpd", "cmpdi", "cmpld",
    "cmpldi", "fcmpo", "fcmpu",
];

/// Unconditional PowerPC spellings published by the Branch family; the
/// conditional `CBRANCH` bases live in [`PPC_CBRANCH_BASES`] and the
/// link/trap call spellings in [`PPC_CALL`].
const PPC_BRANCH: &[&str] = &["b", "ba", "bctr"];

const PPC_CBRANCH: &[&str] = &[
    "bc", "blt", "ble", "beq", "bge", "bgt", "bso", "bns", "bdnz", "bdnzt", "bdnzf", "bdz", "bdzt",
    "bdzf", "bne",
];

const PPC_CALL: &[&str] = &["bl", "bla", "blrl", "bctrl", "sc", "trap"];

const PPC_RETURN: &[&str] = &["blr", "rfi", "rfid"];

const PPC_NOP: &[&str] = &["nop", "sync", "lwsync", "ptesync", "eieio", "isync"];

pub(super) fn ppc_mapped(mnem: &str) -> bool {
    let base = ppc_base_mnem(mnem);
    is_ppc_copy(base)
        || is_ppc_load(base)
        || is_ppc_store(base)
        || is_ppc_alu(base, IrOp::Add)
        || is_ppc_alu(base, IrOp::Sub)
        || is_ppc_alu(base, IrOp::Mul)
        || is_ppc_alu(base, IrOp::Div)
        || is_ppc_alu(base, IrOp::And)
        || is_ppc_alu(base, IrOp::Or)
        || is_ppc_alu(base, IrOp::Xor)
        || is_ppc_alu(base, IrOp::Shl)
        || is_ppc_alu(base, IrOp::Shr)
        || is_ppc_cmp(base)
        || ppc_is_branch(mnem)
        || ppc_is_cbranch(mnem)
        || ppc_is_call(mnem)
        || ppc_is_ret(mnem)
        || is_ppc_nop(base)
}
