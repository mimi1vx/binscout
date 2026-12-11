//! `lift_aarch64` covers A64 mnemonics as printed by the disassembler (which
//! folds common aliases: `movz`/`movn`/`orr`-with-zero print as `mov`,
//! `orn`/`not` print as `mvn`, `adds`-with-zero-dest prints as `cmn`,
//! `sbc`-with-zero prints as `ngc`, `madd`-with-zero prints as `mul`,
//! `csinc`-with-zero prints as `cset`, `ubfm`/`sbfm`/`bfm` always print as
//! `lsl`/`lsr`/`asr`/`sxtb`/`ubfx`/`bfi`/..., `lslv`/`lsrv`/`asrv`/`rorv`
//! print as `lsl`/`lsr`/`asr`/`ror`, and `dmb`/`dsb` carry their option in
//! the operands, not the mnemonic):
//!
//! - `COPY`: `mov`, `movz`, `movn`, `movk`, `mvn`, `movi`, `dup`, `smov`,
//!   `umov`, `adr`, `adrp`, `ext`, `tbl`, `tbx`, `uzp1`/`uzp2`, `trn1`/
//!   `trn2`, `zip1`/`zip2`, `rev`/`rev16`/`rev32`/`rev64`, `rbit`,
//!   `csel`/`csinc`/`csinv`/`csneg` (plus `cinc`/`cset`/`cinv`/`csetm`/
//!   `cneg` spellings), `fcsel`, `uxtb`/`uxth`/`sxtb`/`sxth`/`sxtw`,
//!   `ubfx`/`sbfx`/`ubfiz`/`sbfiz`/`bfc`/`bfi`/`bfxil`, `extr`, `clz`,
//!   `cls`, `cnt`, `abs`, `sqabs`, narrowing `xtn`/`xtn2`/`sqxtn`/
//!   `sqxtn2`/`sqxtun`/`sqxtun2`/`uqxtn`/`uqxtn2`, FP `fmov`/`fabs`,
//!   `scvtf`/`ucvtf`, `fcvt`/`fcvtl`/`fcvtn`/`fcvtxn`/`fcvtns`/`fcvtnu`/
//!   `fcvtps`/`fcvtpu`/`fcvtms`/`fcvtmu`/`fcvtas`/`fcvtau`/`fcvtzs`/
//!   `fcvtzu`/`fjcvtzs`/`bfcvt`, `frint*`, min/max selects (`fmax`/`fmin`/
//!   `fmaxnm`/`fminnm`/`smax`/`smin`/`umax`/`umin` and `p`/`v` forms),
//!   `frecpe`/`frecps`/`frecpx`/`frsqrte`/`frsqrts`, atomic swaps
//!   (`swp*`, store half unmodeled), atomic max/min (`ldsmax*`/
//!   `ldsmin*`/`ldumax*`/`ldumin*`, store half unmodeled).
//! - `LOAD`: `ldr`, `ldp`, `ldpsw`, `ldur`, `ldrb`, `ldrh`, `ldrsb`,
//!   `ldrsh`, `ldrsw`, unscaled `ldurb`-`ldursw`, unprivileged
//!   `ldtr`-`ldtrsw`, acquire/exclusive `ldar*`/`ldaxr*`/`ldxr*`/`ldlar*`/
//!   `ldapr*`/`ldapur*`, `ldnp`, SIMD `ld1`-`ld4`/`ld1r`-`ld4r`,
//!   pointer-authenticated `ldraa`/`ldrab`. `STORE`: `str`, `stp`, `stur`,
//!   `strb`, `strh`, unscaled `sturb`/`sturh`, unprivileged `sttr*`,
//!   release/exclusive `stlr*`/`stxr*`/`stllr*`/`stlur*`, `stnp`, SIMD
//!   `st1`-`st4`, store-only atomics (`stadd*`, `stclr*`, `stset*`,
//!   `steor*`, `stsmax*`, `stsmin*`, `stumax*`, `stumin*`; read-modify-write
//!   folded to STORE, ALU part unmodeled).
//! - `ADD`: `add`, `adds`, `adc`, `adcs`, FP `fadd`/`faddp`, `fcadd`, `addv`, `saddlv`/`uaddlv`, `saddlp`/`sadalp`/
//!   `uaddlp`/`uadalp`, `addp`, long `saddl`/`saddw`/`uaddl`/`uaddw` (+`2`),
//!   halving `shadd`/`uhadd`/`srhadd`/`urhadd`, saturating `sqadd`/
//!   `uqadd`/`suqadd`/`usqadd`, `saba`/`uaba`, narrowing `addhn`/
//!   `raddhn` (+`2`), atomic `ldadd*`. `SUB`: `sub`, `subs`, `sbc`,
//!   `sbcs`, `neg`, `negs`, `ngc`, `ngcs`, `fsub`, `fneg`, `sqneg`,
//!   `fabd`, long `ssubl`/`ssubw`/`usubl`/`usubw` (+`2`), halving
//!   `shsub`/`uhsub`, saturating `sqsub`/`uqsub`, `sabd`/`uabd`,
//!   narrowing `subhn`/`rsubhn` (+`2`), `sabdl`/`uabdl` (+`2`), `subp`/
//!   `subps`. `MUL`: `mul`, `madd`, `msub`, `mneg`, `mla`, `mls`,
//!   `smaddl`/`smsubl`/`umaddl`/`umsubl`, `smnegl`/`umnegl`, `smull`,
//!   `smulh`, `umull`, `umulh` (+`2`/`l2` long forms, `smlal`/`smlsl`/
//!   `umlsl` families), FP `fmul`/`fmulx`, `fmla`/`fmls`/`fmlal`/`fmlsl`/
//!   `fcmla` (+`2`), `fmadd`/`fmsub`/`fnmadd`/`fnmsub`/`fnmul`,
//!   polynomial `pmul`/`pmull`/`pmull2`, dot products `sdot`/`udot`,
//!   saturating `sqdmulh`/`sqrdmulh`/`sqdmull`/`sqdmlal`/`sqdmlsl`/
//!   `sqrdmlah`/`sqrdmlsh` (+`2`). `DIV`: `sdiv`, `udiv`, `fdiv`.
//!   `AND`: `and`, `ands`, `bic`, `bics`, atomic `ldclr*`. `OR`: `orr`,
//!   `orn`, bitwise selects `bsl`/`bit`/`bif`, atomic `ldset*`. `XOR`:
//!   `eor`, `eon`, `mvni`, `eor3`, `bcax`, `rax1`, `xar`, AES
//!   (`aese`/`aesd`/`aesmc`/`aesimc`), SHA-1/SHA-2/SHA-512
//!   (`sha1c`/`sha1h`/`sha1m`/`sha1p`/`sha1su0`/`sha1su1`/`sha256h`/
//!   `sha256h2`/`sha256su0`/`sha256su1`/`sha512h`/`sha512h2`/`sha512su0`/
//!   `sha512su1`), SM3/SM4 (`sm3tt1a`-`sm3ss1`, `sm4e`/`sm4ekey`), CRC
//!   (`crc32b`/`crc32h`/`crc32w`/`crc32x` and `cb`/`ch`/`cw`/`cx`),
//!   atomic `ldeor*` (crypto folded to XOR). `SHL`: `lsl`, `lslv`, `shl`,
//!   `sshl`/`ushl`/`srshl`/`urshl`/`sqrshl`/`uqrshl`, saturating
//!   `sqshl`/`uqshl`/`sqshlu`, `sli`, long `shll`/`sshll`/`ushll` (+`2`).
//!   `SHR`: `lsr`, `lsrv`, `asr`, `asrv`, `ror`, `rorv`, `ushr`/`sshr`/
//!   `urshr`/`srshr`, accumulate `usra`/`ssra`/`ursra`/`srsra`, `sri`,
//!   narrowing `shrn`/`rshrn`/`sqshrn`/`sqrshrn`/`sqshrun`/`sqrshrun`/
//!   `uqshrn`/`uqrshrn` (+`2`).
//! - `CMP`: `cmp`, `cmn`, `tst`, `ccmn`, `ccmp`, `cmtst`, FP `fcmp`/
//!   `fcmpe`/`fccmp`/`fccmpe`, vector `cmeq`/`cmgt`/`cmge`/`cmle`/
//!   `cmlt`/`cmhi`/`cmhs`/`cmtst`, FP `fcmeq`/`fcmge`/`fcmgt`/`fcmle`/
//!   `fcmlt`/`facge`/`facgt`, compare-and-swap `cas*` (conditional store
//!   unmodeled). `BRANCH`: direct `b`, indirect `br`/`braa`/`brab`/
//!   `braaz`/`brabz` (indirect keeps operands).
//!   `CBRANCH`: `cbz`, `cbnz`, `tbz`, `tbnz`, `b.<cond>`, `bc.<cond>`.
//!   `CALL`: direct `bl`, indirect `blr`/`blraa`/`blrab`/`blraaz`/
//!   `blrabz` (indirect keeps operands) plus `svc`,
//!   `hvc`, `smc`. `RETURN`: `ret`, `eret`, `retaa`/`retab`/
//!   `eretaa`/`eretab`. `NOP`: `nop`, `hint`,
//!   `dmb`, `dsb`, `isb`, `brk`, `hlt`, barriers `sb`/`ssbb`/`pssbb`,
//!   `clrex`, waits/events `wfe`/`wfi`/`sev`/`sevl`/`yield`,
//!   `esb`/`csdb`/`psb`/`tsb`, prefetches `prfm`/`prfum`, `sys`/`sysl`,
//!   flag sets `rmif`/`setf8`/`setf16`, `dcps1`-`dcps3`/`drps`. Still
//!   unmapped by design: `mrs`/`msr` (system registers), `udf`, remaining
//!   pointer authentication (sign/auth/strip, `retaasppc`-family), MTE tags.

use crate::arch::Arch;
use crate::decode::disasm::{
    ARM_CBRANCH, ARM_RETURN, Insn, control_flow, is_arm_call, is_arm_cbranch, is_arm_return,
    resolve_adrp_pair,
};

use super::coverage::{CoverageStatus, FamilyCoverage, NOP_NOTE, fam, phi_family};
use super::effects::arm_sets_flags;
use super::{IrEffects, IrInsn, IrOp, control_rows, first_out_rest_in, unlifted};

pub(super) fn aarch64_families() -> Vec<FamilyCoverage> {
    use CoverageStatus::{Implemented, Partial};
    vec![
        fam(
            IrOp::Copy,
            Implemented,
            ARM_COPY,
            &[],
            Some(
                "conditional selects, min/max selects, saturating narrowing, and crypto-adjacent permutations approximated as COPY",
            ),
        ),
        fam(
            IrOp::Load,
            Implemented,
            ARM_LOAD,
            &[],
            Some("acquire/exclusive/pair/SIMD loads carry no ordering effects"),
        ),
        fam(
            IrOp::Store,
            Implemented,
            ARM_STORE,
            &[],
            Some(
                "release/exclusive/pair/SIMD stores carry no ordering effects; store-only atomics fold the ALU part away",
            ),
        ),
        fam(
            IrOp::Add,
            Implemented,
            ARM_ADD,
            &[],
            Some("only adds/adcs record sets_flags; FP/SIMD/atomic forms report none"),
        ),
        fam(
            IrOp::Sub,
            Implemented,
            ARM_SUB,
            &[],
            Some("only subs/sbcs/negs/ngcs record sets_flags; FP/SIMD forms report none"),
        ),
        fam(IrOp::Mul, Implemented, ARM_MUL, &[], None),
        fam(IrOp::Div, Implemented, ARM_DIV, &[], None),
        fam(IrOp::And, Implemented, ARM_AND, &[], None),
        fam(IrOp::Or, Implemented, ARM_OR, &[], None),
        fam(
            IrOp::Xor,
            Partial,
            ARM_XOR,
            &[],
            Some(
                "AES/SHA/SM3/SM4 rounds, CRC, and atomic xor folded to XOR; exact transforms unmodeled",
            ),
        ),
        fam(IrOp::Shl, Implemented, ARM_SHL, &[], None),
        fam(
            IrOp::Shr,
            Partial,
            ARM_SHR,
            &[],
            Some("ror/rorv are rotates, approximated as shifts; narrowing shifts drop lanes"),
        ),
        fam(
            IrOp::Cmp,
            Partial,
            ARM_CMP,
            &[],
            Some(
                "integer/FP compares record sets_flags; vector compares and compare-and-swap report none; compare-and-swap drops the conditional store",
            ),
        ),
        fam(
            IrOp::Branch,
            Implemented,
            &["b", "br", "braa", "brab", "braaz", "brabz"],
            &[],
            Some("indirect forms keep operands without target"),
        ),
        fam(
            IrOp::CBranch,
            Implemented,
            ARM_CBRANCH,
            ARM_CBRANCH_PATTERNS,
            None,
        ),
        fam(
            IrOp::Call,
            Implemented,
            &[
                "bl", "blr", "blraa", "blrab", "blraaz", "blrabz", "svc", "hvc", "smc",
            ],
            &[],
            Some("indirect bl/blr keep operands without target"),
        ),
        fam(IrOp::Return, Implemented, ARM_RETURN, &[], None),
        phi_family(),
        fam(IrOp::Nop, Implemented, ARM_NOP, &[], Some(NOP_NOTE)),
    ]
}

/// Lift one AArch64 instruction.
#[must_use]
pub fn lift_aarch64(insn: &Insn) -> Vec<IrInsn> {
    if let Some(cf) = control_flow(Arch::Aarch64, insn) {
        return control_rows(insn, cf);
    }
    let mnem = insn.mnem.as_str();
    let (op, inputs, outputs, target) = match mnem {
        s if is_arm_copy(s) => first_out_rest_in(insn, IrOp::Copy),
        s if is_arm_load(s) => first_out_rest_in(insn, IrOp::Load),
        s if is_arm_store(s) => (IrOp::Store, insn.ops.clone(), Vec::new(), None),
        s if is_arm_alu(s, IrOp::Add) => first_out_rest_in(insn, IrOp::Add),
        s if is_arm_alu(s, IrOp::Sub) => first_out_rest_in(insn, IrOp::Sub),
        s if is_arm_alu(s, IrOp::Mul) => first_out_rest_in(insn, IrOp::Mul),
        s if is_arm_alu(s, IrOp::Div) => first_out_rest_in(insn, IrOp::Div),
        s if is_arm_alu(s, IrOp::And) => first_out_rest_in(insn, IrOp::And),
        s if is_arm_alu(s, IrOp::Or) => first_out_rest_in(insn, IrOp::Or),
        s if is_arm_alu(s, IrOp::Xor) => first_out_rest_in(insn, IrOp::Xor),
        s if is_arm_alu(s, IrOp::Shl) => first_out_rest_in(insn, IrOp::Shl),
        s if is_arm_alu(s, IrOp::Shr) => first_out_rest_in(insn, IrOp::Shr),
        s if ARM_CMP.contains(&s) => (IrOp::Cmp, insn.ops.clone(), Vec::new(), None),
        s if is_arm_nop(s) => (IrOp::Nop, Vec::new(), Vec::new(), None),
        _ => return unlifted(insn),
    };
    let sets_flags = matches!(op, IrOp::Add | IrOp::Sub | IrOp::Cmp) && arm_sets_flags(mnem);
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

/// Lift one AArch64 instruction with its immediate predecessor, if any.
///
/// When `prev` ends where `insn` begins and the two form an
/// adrp+add/ldr pair resolving to a final address, the second row's
/// `target` carries that address; otherwise the row is identical to
/// [`lift_aarch64`]. Nonadjacent or unresolvable pairs keep current
/// behavior exactly.
#[must_use]
pub fn lift_aarch64_with_prev(insn: &Insn, prev: Option<&Insn>) -> Vec<IrInsn> {
    let mut rows = lift_aarch64(insn);
    if let [row] = rows.as_mut_slice()
        && row.target.is_none()
        && let Some(first) = prev
        && first.addr.wrapping_add(u64::from(first.size)) == insn.addr
        && let Some(resolved) = resolve_adrp_pair(first, insn)
    {
        row.target = Some(resolved);
    }
    rows
}

fn is_arm_copy(s: &str) -> bool {
    ARM_COPY.contains(&s)
}

fn is_arm_load(s: &str) -> bool {
    ARM_LOAD.contains(&s)
}

fn is_arm_store(s: &str) -> bool {
    ARM_STORE.contains(&s)
}

fn is_arm_alu(s: &str, op: IrOp) -> bool {
    match op {
        IrOp::Add => ARM_ADD.contains(&s),
        IrOp::Sub => ARM_SUB.contains(&s),
        IrOp::Mul => ARM_MUL.contains(&s),
        IrOp::Div => ARM_DIV.contains(&s),
        IrOp::And => ARM_AND.contains(&s),
        IrOp::Or => ARM_OR.contains(&s),
        IrOp::Xor => ARM_XOR.contains(&s),
        IrOp::Shl => ARM_SHL.contains(&s),
        IrOp::Shr => ARM_SHR.contains(&s),
        _ => false,
    }
}

fn is_arm_nop(s: &str) -> bool {
    ARM_NOP.contains(&s)
}

const ARM_COPY: &[&str] = &[
    "mov",
    "movz",
    "movn",
    "movk",
    "adr",
    "adrp",
    "mvn",
    "movi",
    "dup",
    "smov",
    "umov",
    "ext",
    "tbl",
    "tbx",
    "uzp1",
    "uzp2",
    "trn1",
    "trn2",
    "zip1",
    "zip2",
    "rev",
    "rev16",
    "rev32",
    "rev64",
    "rbit",
    "csel",
    "csinc",
    "csinv",
    "csneg",
    "cinc",
    "cset",
    "cinv",
    "csetm",
    "cneg",
    "fcsel",
    "uxtb",
    "uxth",
    "sxtb",
    "sxth",
    "sxtw",
    "ubfx",
    "sbfx",
    "ubfiz",
    "sbfiz",
    "bfc",
    "bfi",
    "bfxil",
    "extr",
    "clz",
    "cls",
    "cnt",
    "abs",
    "sqabs",
    "xtn",
    "xtn2",
    "sqxtn",
    "sqxtn2",
    "sqxtun",
    "sqxtun2",
    "uqxtn",
    "uqxtn2",
    "fmov",
    "fabs",
    "scvtf",
    "ucvtf",
    "fcvt",
    "fcvtl",
    "fcvtl2",
    "fcvtn",
    "fcvtn2",
    "fcvtxn",
    "fcvtxn2",
    "fcvtns",
    "fcvtnu",
    "fcvtps",
    "fcvtpu",
    "fcvtms",
    "fcvtmu",
    "fcvtas",
    "fcvtau",
    "fcvtzs",
    "fcvtzu",
    "fjcvtzs",
    "bfcvt",
    "frintn",
    "frintp",
    "frintm",
    "frintz",
    "frinta",
    "frintx",
    "frinti",
    "frint32x",
    "frint32z",
    "frint64x",
    "frint64z",
    "fmax",
    "fmin",
    "fmaxnm",
    "fminnm",
    "fmaxp",
    "fmaxnmp",
    "fminp",
    "fminnmp",
    "fmaxv",
    "fmaxnmv",
    "fminv",
    "fminnmv",
    "smax",
    "smin",
    "umax",
    "umin",
    "smaxp",
    "sminp",
    "umaxp",
    "uminp",
    "smaxv",
    "sminv",
    "umaxv",
    "uminv",
    "frecpe",
    "frecps",
    "frecpx",
    "frsqrte",
    "frsqrts",
    "swp",
    "swpl",
    "swpa",
    "swpal",
    "swpb",
    "swplb",
    "swpab",
    "swpalb",
    "swph",
    "swplh",
    "swpah",
    "swpalh",
    "ldsmax",
    "ldsmaxl",
    "ldsmaxa",
    "ldsmaxal",
    "ldsmaxh",
    "ldsmaxlh",
    "ldsmaxah",
    "ldsmaxalh",
    "ldsmaxb",
    "ldsmaxlb",
    "ldsmaxab",
    "ldsmaxalb",
    "ldsmin",
    "ldsminl",
    "ldsmina",
    "ldsminal",
    "ldsminh",
    "ldsminlh",
    "ldsminah",
    "ldsminalh",
    "ldsminb",
    "ldsminlb",
    "ldsminab",
    "ldsminalb",
    "ldumax",
    "ldumaxl",
    "ldumaxa",
    "ldumaxal",
    "ldumaxh",
    "ldumaxlh",
    "ldumaxah",
    "ldumaxalh",
    "ldumaxb",
    "ldumaxlb",
    "ldumaxab",
    "ldumaxalb",
    "ldumin",
    "lduminl",
    "ldumina",
    "lduminal",
    "lduminh",
    "lduminlh",
    "lduminah",
    "lduminalh",
    "lduminb",
    "lduminlb",
    "lduminab",
    "lduminalb",
];

const ARM_LOAD: &[&str] = &[
    "ldr", "ldp", "ldpsw", "ldur", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldurb", "ldurh",
    "ldursb", "ldursh", "ldursw", "ldtr", "ldtrb", "ldtrh", "ldtrsb", "ldtrsh", "ldtrsw", "ldar",
    "ldarb", "ldarh", "ldaxr", "ldaxrb", "ldaxrh", "ldaxp", "ldxr", "ldxrb", "ldxrh", "ldxp",
    "ldlar", "ldlarb", "ldlarh", "ldapr", "ldaprh", "ldaprb", "ldapur", "ldapurb", "ldapurh",
    "ldapursb", "ldapursh", "ldapursw", "ldnp", "ld1", "ld2", "ld3", "ld4", "ld1r", "ld2r", "ld3r",
    "ld4r", "ldraa", "ldrab",
];

const ARM_STORE: &[&str] = &[
    "str", "stp", "stur", "strb", "strh", "sturb", "sturh", "sttr", "sttrb", "sttrh", "stlr",
    "stlrb", "stlrh", "stxr", "stxrb", "stxrh", "stxp", "stlxr", "stlxrb", "stlxrh", "stllr",
    "stllrb", "stllrh", "stlur", "stlurb", "stlurh", "stnp", "st1", "st2", "st3", "st4", "stadd",
    "staddl", "staddh", "staddlh", "staddb", "staddlb", "stclr", "stclrl", "stclrh", "stclrlh",
    "stclrb", "stclrlb", "stset", "stsetl", "stseth", "stsetlh", "stsetb", "stsetlb", "steor",
    "steorl", "steorh", "steorlh", "steorb", "steorlb", "stsmax", "stsmaxl", "stsmaxh", "stsmaxlh",
    "stsmaxb", "stsmaxlb", "stsmin", "stsminl", "stsminh", "stsminlh", "stsminb", "stsminlb",
    "stumax", "stumaxl", "stumaxh", "stumaxlh", "stumaxb", "stumaxlb", "stumin", "stuminl",
    "stuminh", "stuminlh", "stuminb", "stuminlb",
];

const ARM_ADD: &[&str] = &[
    "add", "adds", "adc", "adcs", "fadd", "faddp", "fcadd", "addv", "saddlv", "uaddlv", "saddlp",
    "sadalp", "uaddlp", "uadalp", "addp", "saddl", "saddl2", "uaddl", "uaddl2", "saddw", "saddw2",
    "uaddw", "uaddw2", "shadd", "uhadd", "srhadd", "urhadd", "sqadd", "uqadd", "suqadd", "usqadd",
    "saba", "uaba", "sabal", "sabal2", "uabal", "uabal2", "addhn", "addhn2", "raddhn", "raddhn2",
    "ldadd", "ldaddl", "ldadda", "ldaddal", "ldaddh", "ldaddlh", "ldaddah", "ldaddalh", "ldaddb",
    "ldaddlb", "ldaddab", "ldaddalb",
];

const ARM_SUB: &[&str] = &[
    "sub", "subs", "sbc", "sbcs", "neg", "negs", "ngc", "ngcs", "fsub", "fneg", "sqneg", "fabd",
    "ssubl", "ssubl2", "usubl", "usubl2", "ssubw", "ssubw2", "usubw", "usubw2", "shsub", "uhsub",
    "sqsub", "uqsub", "sabd", "uabd", "subhn", "subhn2", "rsubhn", "rsubhn2", "sabdl", "sabdl2",
    "uabdl", "uabdl2", "subp", "subps",
];

const ARM_MUL: &[&str] = &[
    "mul", "madd", "msub", "mneg", "mla", "mls", "smaddl", "smsubl", "umaddl", "umsubl", "smnegl",
    "umnegl", "smull", "smulh", "umull", "umulh", "smull2", "umull2", "umlal", "umlal2", "smlal",
    "smlal2", "smlsl", "smlsl2", "umlsl", "umlsl2", "sqdmulh", "sqrdmulh", "sqdmull", "sqdmull2",
    "sqdmlal", "sqdmlal2", "sqdmlsl", "sqdmlsl2", "sqrdmlah", "sqrdmlsh", "fmul", "fmulx", "fmla",
    "fmls", "fmlal", "fmlal2", "fmlsl", "fmlsl2", "fcmla", "fmadd", "fmsub", "fnmadd", "fnmsub",
    "fnmul", "pmul", "pmull", "pmull2", "sdot", "udot",
];

const ARM_DIV: &[&str] = &["sdiv", "udiv", "fdiv"];

const ARM_AND: &[&str] = &[
    "and", "ands", "bic", "bics", "ldclr", "ldclrl", "ldclra", "ldclral", "ldclrh", "ldclrlh",
    "ldclrah", "ldclralh", "ldclrb", "ldclrlb", "ldclrab", "ldclralb",
];

const ARM_OR: &[&str] = &[
    "orr", "orn", "bsl", "bit", "bif", "ldset", "ldsetl", "ldseta", "ldsetal", "ldseth", "ldsetlh",
    "ldsetah", "ldsetalh", "ldsetb", "ldsetlb", "ldsetab", "ldsetalb",
];

const ARM_XOR: &[&str] = &[
    "eor",
    "eon",
    "mvni",
    "eor3",
    "bcax",
    "rax1",
    "xar",
    "aese",
    "aesd",
    "aesmc",
    "aesimc",
    "sha1c",
    "sha1h",
    "sha1m",
    "sha1p",
    "sha1su0",
    "sha1su1",
    "sha256h",
    "sha256h2",
    "sha256su0",
    "sha256su1",
    "sha512h",
    "sha512h2",
    "sha512su0",
    "sha512su1",
    "sm3tt1a",
    "sm3tt1b",
    "sm3tt2a",
    "sm3tt2b",
    "sm3partw1",
    "sm3partw2",
    "sm3ss1",
    "sm4e",
    "sm4ekey",
    "crc32b",
    "crc32h",
    "crc32w",
    "crc32x",
    "crc32cb",
    "crc32ch",
    "crc32cw",
    "crc32cx",
    "ldeor",
    "ldeorl",
    "ldeora",
    "ldeoral",
    "ldeorh",
    "ldeorlh",
    "ldeorah",
    "ldeoralh",
    "ldeorb",
    "ldeorlb",
    "ldeorab",
    "ldeoralb",
];

const ARM_SHL: &[&str] = &[
    "lsl", "lslv", "shl", "sshl", "ushl", "srshl", "urshl", "sqrshl", "uqrshl", "sqshl", "uqshl",
    "sqshlu", "sli", "shll", "shll2", "sshll", "sshll2", "ushll", "ushll2",
];

const ARM_SHR: &[&str] = &[
    "lsr",
    "lsrv",
    "asr",
    "asrv",
    "ror",
    "rorv",
    "ushr",
    "sshr",
    "urshr",
    "srshr",
    "usra",
    "ssra",
    "ursra",
    "srsra",
    "sri",
    "shrn",
    "shrn2",
    "rshrn",
    "rshrn2",
    "sqshrn",
    "sqshrn2",
    "sqrshrn",
    "sqrshrn2",
    "sqshrun",
    "sqshrun2",
    "sqrshrun",
    "sqrshrun2",
    "uqshrn",
    "uqshrn2",
    "uqrshrn",
    "uqrshrn2",
];

const ARM_CMP: &[&str] = &[
    "cmp", "cmn", "tst", "ccmn", "ccmp", "cmtst", "fcmp", "fcmpe", "fccmp", "fccmpe", "cmeq",
    "cmgt", "cmge", "cmle", "cmlt", "cmhi", "cmhs", "fcmeq", "fcmge", "fcmgt", "fcmle", "fcmlt",
    "facge", "facgt", "cas", "casl", "casa", "casal", "casb", "caslb", "casab", "casalb", "cash",
    "caslh", "casah", "casalh", "casp", "caspl", "caspa", "caspal",
];

/// Non-literal AArch64 members: `b.<cond>` / `bc.<cond>` match the
/// [`crate::decode::disasm::is_arm_cbranch`] prefix rule, so they publish as patterns, not mnemonics.
const ARM_CBRANCH_PATTERNS: &[&str] = &["b.<cond>", "bc.<cond>"];

const ARM_NOP: &[&str] = &[
    "nop", "hint", "dmb", "dsb", "isb", "brk", "hlt", "sb", "ssbb", "pssbb", "clrex", "wfe", "wfi",
    "sev", "sevl", "yield", "esb", "csdb", "psb", "tsb", "prfm", "prfum", "sys", "sysl", "rmif",
    "setf8", "setf16", "dcps1", "dcps2", "dcps3", "drps",
];

pub(super) fn aarch64_mapped(mnem: &str) -> bool {
    is_arm_copy(mnem)
        || is_arm_load(mnem)
        || is_arm_store(mnem)
        || is_arm_alu(mnem, IrOp::Add)
        || is_arm_alu(mnem, IrOp::Sub)
        || is_arm_alu(mnem, IrOp::Mul)
        || is_arm_alu(mnem, IrOp::Div)
        || is_arm_alu(mnem, IrOp::And)
        || is_arm_alu(mnem, IrOp::Or)
        || is_arm_alu(mnem, IrOp::Xor)
        || is_arm_alu(mnem, IrOp::Shl)
        || is_arm_alu(mnem, IrOp::Shr)
        || ARM_CMP.contains(&mnem)
        || matches!(
            mnem,
            "b" | "br"
                | "braa"
                | "brab"
                | "braaz"
                | "brabz"
                | "bl"
                | "blr"
                | "blraa"
                | "blrab"
                | "blraaz"
                | "blrabz"
        )
        || is_arm_cbranch(mnem)
        || is_arm_call(mnem)
        || is_arm_return(mnem)
        || is_arm_nop(mnem)
}
