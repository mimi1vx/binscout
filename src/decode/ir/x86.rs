//! `lift_x86` covers both 32- and 64-bit x86 (same mnemonic table; only the
//! decoder differs). The `rep`/`repe`/`repne`/`lock` prefixes are stripped by
//! the disassembler, so prefixed string/atomic operations lift as their core
//! mnemonic (`rep movsb` lifts as `movsb`):
//!
//! - `COPY`: `mov`, `movsx`, `movsxd`, `movzx`, `movabs`, `movbe`, `xchg`,
//!   `leave`, `enter`, `cbw`/`cwde`/`cdqe`/`cdq`/`cqo`, `bswap`, all 16
//!   `cmovcc`/`setcc` forms, `movs`/`movsb`/`movsw`/`movsd`/`movsq`, scalar
//!   and packed SSE/AVX moves (`movss`, `movaps`, `movups`, `movdqa`,
//!   `vmovaps`, ...), shuffles and unpacks (`shufps`, `pshufb`, `unpcklps`,
//!   `vshufps`, ...), inserts/extracts/broadcasts/converts (`pinsrw`,
//!   `vextractps`, `vbroadcastss`, `vpmovsxbw`, ...), `bextr`/`pdep`/`pext`,
//!   x87 `fld1`/`fabs`/`fxch`/`fcmovcc`/`fnstsw`, `rdtsc`/`rdtscp`/`rdpmc`,
//!   `rdrand`/`rdseed`, `xgetbv`.
//! - `LOAD`: `pop`, `popa`, `popad`, `popf`/`popfd`/`popfq`, `lods*`,
//!   `xlat`, `in`/`ins*`, `movntdqa`, x87 `fld`/`fild`/`fbld`/`fldenv`/
//!   `fldcw`, `frstor`/`fxrstor`/`xrstor` (x87 stack/control effects
//!   unmodeled).
//! - `STORE`: `push`, `pusha`, `pushad`, `pushf`/`pushfd`/`pushfq`,
//!   `stos*`, `out`/`outs*`, nontemporal `movnt*`/`vmovnt*`, x87
//!   `fst`/`fstp`/`fist*`/`fbstp`/`fnstcw`/`fnstenv`/`fnsave`/`fxsave`/
//!   `xsave`.
//! - `ADD`: `add`, `adc`, `adcx`, `adox`, `lea` (address math, not a load),
//!   `inc`, x87 `fadd`/`faddp`/`fiadd`, packed `addps`/`addpd`/`addss`/
//!   `addsd`/`paddb`-`paddq`/`haddps`/`phaddw` plus `v`-prefixed AVX forms.
//!   `SUB`: `sub`, `sbb`, `dec`, `neg`, x87 `fsub`/`fsubp`/`fsubr`/
//!   `fisub`/`fisubr`, packed `subps`/`psubb`-`psubq`/`hsubps`/`phsubw` plus
//!   AVX, `psadbw`/`mpsadbw` (+`v` forms). `MUL`: `mul`, `imul`, `mulx`,
//!   x87 `fmul`/`fmulp`/`fimul`, packed `mulps`/`pmullw`/`pmulld`/
//!   `pmuludq`/`pmulhw`/`pmaddwd` plus AVX, and 48 FMA `vfmadd*`/`vfmsub*`/
//!   `vfnmadd*`/`vfnmsub*` forms. `DIV`: `div`, `idiv`, x87
//!   `fdiv`/`fdivp`/`fdivr`/`fidiv`/`fidivr`, packed `divps` plus AVX.
//!   `AND`: `and`, `pand`/`vpand`, `pandn`/`vpandn`, `andps`/`andpd`/
//!   `vandps`/`vandpd`, `andn`, `blsi`/`blsr`/`bzhi`. `OR`: `or`,
//!   `por`/`vpor`, `orps`/`orpd`/`vorps`/`vorpd`. `XOR`: `xor`, `pxor`/
//!   `vpxor`, `not`, `xorps`/`xorpd`/`vxorps`/`vxorpd`, `blsmsk`, AES
//!   (`aesenc`, `aesenclast`, `aesdec`, `aesdeclast`, `aeskeygenassist`,
//!   `aesimc`), `pclmulqdq` (all four imm-folded spellings), SHA
//!   (`sha1msg1`, `sha1msg2`, `sha1nexte`, `sha1rnds4`, `sha256rnds2`,
//!   `sha256msg1`, `sha256msg2`), `crc32` (crypto folded to XOR).
//!   `SHL`: `shl`, `sal`, `shld`, `shlx`, `psllw`/`pslld`/`psllq`/
//!   `pslldq` plus AVX. `SHR`: `shr`, `sar`, plus rotates `rol`, `ror`,
//!   `rcl`, `rcr` (approximated as shifts; exact bit motion is out of
//!   scope), `shrd`, `sarx`/`shrx`/`rorx`, `psrlw`/`psrld`/`psrlq`/
//!   `psrldq`, `psraw`/`psrad` plus AVX, `palignr`/`vpalignr`.
//! - `CMP`: `cmp`, `test`, string `cmps*`/`scas*`, `comiss`/`comisd`/
//!   `ucomiss`/`ucomisd` (+`v` forms), `vtestps`/`vtestpd`/`vptest`,
//!   imm-folded `cmp<cc>ps`/`pd`/`ss`/`sd` and `vcmp<cc>*` pseudo-ops
//!   (`cmpeqps`, `vcmpltps`, ...), x87 `fcom`/`fcomp`/`fcompp`/`fucom*`/
//!   `fcomi*`/`fucomi*`/`ftst`/`fxam`/`ficom`/`ficomp`, `pcmpeqb`-`pcmpgtq`
//!   (+`v` forms), `pcmpestri`/`pcmpistri` (+`m` forms), `phminposuw`/
//!   `vphminposuw`.
//! - `BRANCH`: direct `jmp` (indirect keeps operands, no target).
//!   `CBRANCH`: all `jcc` forms plus `jcxz`/`jecxz`/`jrcxz` and
//!   `loop`/`loope`/`loopne`. `CALL`: `call`, `syscall`, `sysenter`, `int`,
//!   `int3`. `RETURN`: `ret`, `retn`, `retf`, `iret`, `iretd`, `iretq`,
//!   `sysret`, `sysexit`.
//! - `NOP`: `nop`, `pause`, `hlt`, `fwait`, `endbr32`, `endbr64`, fences
//!   (`mfence`, `lfence`, `sfence`), `clflush`/`clflushopt`/`clwb`, `emms`,
//!   `femms`, `prefetch*`, flag-only `clc`/`stc`/`cmc`/`cld`/`std`/`cli`/
//!   `sti`/`clac`/`stac`/`lahf`/`sahf`, `monitor`/`mwait`, `vzeroupper`/
//!   `vzeroall`, x87 `fnop`/`ffree`/`fdecstp`/`fincstp`/`fnclex`/`fninit`.
//!   Still unmapped by design: `cpuid`, `popcnt`/`tzcnt`/`lzcnt`/`bsf`/
//!   `bsr` (bit counts/scans), `cmpxchg`/`xadd` (conditional/atomic RMW),
//!   `ud2`, x87 transcendentals.

use crate::arch::Arch;
use crate::decode::disasm::{
    Insn, X86_CALL, X86_JCC, X86_RETURN, control_flow, is_x86_call, is_x86_jcc, is_x86_return,
};

use super::coverage::{CoverageStatus, FamilyCoverage, NOP_NOTE, fam, phi_family};
use super::effects::x86_sets_flags;
use super::{IrEffects, IrInsn, IrOp, control_rows, unlifted};

pub(super) fn x86_families() -> Vec<FamilyCoverage> {
    use CoverageStatus::{Implemented, Partial};
    vec![
        fam(
            IrOp::Copy,
            Implemented,
            X86_COPY,
            &[],
            Some(
                "xchg swaps both operands; leave/enter copy the frame pointer; cmovcc/setcc conditions, SIMD lanes/shuffles, and x87 stack effects unmodeled",
            ),
        ),
        fam(
            IrOp::Load,
            Implemented,
            X86_LOAD,
            &[],
            Some(
                "pop lifts as LOAD; single-slot pop/popf record sp_delta, popa/popad as multi-slot constants; x87 control/state loads approximated as LOAD",
            ),
        ),
        fam(
            IrOp::Store,
            Implemented,
            X86_STORE,
            &[],
            Some(
                "push lifts as STORE; single-slot push/pushf record sp_delta, pusha/pushad as multi-slot constants; x87 control/state stores approximated as STORE",
            ),
        ),
        fam(
            IrOp::Add,
            Implemented,
            X86_ADD,
            &[],
            Some(
                "lea lifts as address math, not a load; only integer add/adc/inc record sets_flags, FP/SIMD forms report none",
            ),
        ),
        fam(
            IrOp::Sub,
            Implemented,
            X86_SUB,
            &[],
            Some(
                "only integer sub/sbb/dec/neg record sets_flags; FP/SIMD forms report none; carry-in reads unmodeled",
            ),
        ),
        fam(IrOp::Mul, Implemented, X86_MUL, &[], None),
        fam(IrOp::Div, Implemented, X86_DIV, &[], None),
        fam(IrOp::And, Implemented, X86_AND, &[], None),
        fam(IrOp::Or, Implemented, X86_OR, &[], None),
        fam(
            IrOp::Xor,
            Partial,
            X86_XOR,
            &[],
            Some(
                "not folds bitwise complement to XOR; AES/SHA/carryless-multiply rounds and crc32 folded to XOR, exact transforms unmodeled",
            ),
        ),
        fam(IrOp::Shl, Implemented, X86_SHL, &[], None),
        fam(
            IrOp::Shr,
            Partial,
            X86_SHR,
            &[],
            Some(
                "rol/ror/rcl/rcr/shlx/shrx/sarx/rorx approximated as shifts; exact bit motion out of scope",
            ),
        ),
        fam(
            IrOp::Cmp,
            Partial,
            X86_CMP,
            X86_CMP_PATTERNS,
            Some(
                "integer/EFLAGS compares (cmp/test/bt/cmps/scas, comiss/vtest/fcomi families) record sets_flags; x87-condition and mask writers report none; imm-folded cmp<cc>/vcmp<cc> pseudo-ops match by pattern",
            ),
        ),
        fam(
            IrOp::Branch,
            Implemented,
            &["jmp"],
            &[],
            Some("indirect forms keep operands without target"),
        ),
        fam(IrOp::CBranch, Implemented, X86_JCC, &[], None),
        fam(
            IrOp::Call,
            Implemented,
            X86_CALL,
            &[],
            Some(
                "indirect calls keep operands without target; call records sp_delta, traps (syscall/int/...) report none",
            ),
        ),
        fam(
            IrOp::Return,
            Implemented,
            X86_RETURN,
            &[],
            Some(
                "operand-free ret/retn record sp_delta; ret-with-immediate and far/privileged returns report none",
            ),
        ),
        phi_family(),
        fam(IrOp::Nop, Implemented, X86_NOP, &[], Some(NOP_NOTE)),
    ]
}

/// Lift one x86 (32- or 64-bit) instruction.
///
/// Mode-agnostic by design (one table for both modes): flag effects are
/// complete here, but slot-sized `sp_delta` values are assigned by
/// [`lift`](super::lift), which owns the arch context.
#[must_use]
pub fn lift_x86(insn: &Insn) -> Vec<IrInsn> {
    if let Some(cf) = control_flow(Arch::X86_64, insn) {
        return control_rows(insn, cf);
    }
    let mnem = insn.mnem.as_str();
    // Read-modify-write with a single operand reads as well as writes.
    let alu_out_in = |insn: &Insn| -> (Vec<String>, Vec<String>) {
        match insn.ops.as_slice() {
            [] => (Vec::new(), Vec::new()),
            [dst] => (vec![dst.clone()], vec![dst.clone()]),
            [dst, rest @ ..] => (vec![dst.clone()], rest.to_vec()),
        }
    };
    let (op, inputs, outputs, target) = match mnem {
        s if is_x86_copy(s) => {
            let (outputs, inputs) = match insn.ops.as_slice() {
                [] => (Vec::new(), Vec::new()),
                // xchg swaps both operands.
                [a, b] if s == "xchg" => (vec![a.clone(), b.clone()], vec![b.clone(), a.clone()]),
                [single] => (vec![single.clone()], Vec::new()),
                [dst, rest @ ..] => (vec![dst.clone()], rest.to_vec()),
            };
            (IrOp::Copy, inputs, outputs, None)
        }
        s if is_x86_load(s) => (IrOp::Load, Vec::new(), insn.ops.clone(), None),
        s if is_x86_store(s) => (IrOp::Store, insn.ops.clone(), Vec::new(), None),
        s if is_x86_alu(s, IrOp::Add) => {
            let (outputs, inputs) = alu_out_in(insn);
            (IrOp::Add, inputs, outputs, None)
        }
        s if is_x86_alu(s, IrOp::Sub) => {
            let (outputs, inputs) = alu_out_in(insn);
            (IrOp::Sub, inputs, outputs, None)
        }
        s if is_x86_alu(s, IrOp::Mul) => {
            let (outputs, inputs) = alu_out_in(insn);
            (IrOp::Mul, inputs, outputs, None)
        }
        s if is_x86_alu(s, IrOp::Div) => {
            let (outputs, inputs) = alu_out_in(insn);
            (IrOp::Div, inputs, outputs, None)
        }
        s if is_x86_alu(s, IrOp::And) => {
            let (outputs, inputs) = alu_out_in(insn);
            (IrOp::And, inputs, outputs, None)
        }
        s if is_x86_alu(s, IrOp::Or) => {
            let (outputs, inputs) = alu_out_in(insn);
            (IrOp::Or, inputs, outputs, None)
        }
        s if is_x86_alu(s, IrOp::Xor) => {
            let (outputs, inputs) = alu_out_in(insn);
            (IrOp::Xor, inputs, outputs, None)
        }
        s if is_x86_alu(s, IrOp::Shl) => {
            let (outputs, inputs) = alu_out_in(insn);
            (IrOp::Shl, inputs, outputs, None)
        }
        s if is_x86_alu(s, IrOp::Shr) => {
            let (outputs, inputs) = alu_out_in(insn);
            (IrOp::Shr, inputs, outputs, None)
        }
        s if is_x86_cmp(s) => (IrOp::Cmp, insn.ops.clone(), Vec::new(), None),
        s if is_x86_nop(s) => (IrOp::Nop, Vec::new(), Vec::new(), None),
        _ => return unlifted(insn),
    };
    let sets_flags = matches!(op, IrOp::Add | IrOp::Sub | IrOp::Cmp) && x86_sets_flags(mnem);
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

fn is_x86_copy(s: &str) -> bool {
    X86_COPY.contains(&s)
}

fn is_x86_load(s: &str) -> bool {
    X86_LOAD.contains(&s)
}

fn is_x86_store(s: &str) -> bool {
    X86_STORE.contains(&s)
}

fn is_x86_alu(s: &str, op: IrOp) -> bool {
    match op {
        IrOp::Add => X86_ADD.contains(&s),
        IrOp::Sub => X86_SUB.contains(&s),
        IrOp::Mul => X86_MUL.contains(&s),
        IrOp::Div => X86_DIV.contains(&s),
        IrOp::And => X86_AND.contains(&s),
        IrOp::Or => X86_OR.contains(&s),
        IrOp::Xor => X86_XOR.contains(&s),
        // Rotates approximate to shifts; exact bit motion is out of scope for M3.
        IrOp::Shl => X86_SHL.contains(&s),
        IrOp::Shr => X86_SHR.contains(&s),
        _ => false,
    }
}

/// Whether `s` is an x86 compare: the literal table plus iced-x86's
/// imm-folded pseudo-ops (`cmpeqps`, `vcmpltps`, ...), which never print in
/// their generic `cmpps`/`vcmpps` form. The `cmp`/`vcmp` prefix with a lane
/// width suffix only ever matches compares; `cmpxchg` and the string
/// `cmps*` forms do not end in a width and stay literal-only.
fn is_x86_cmp(s: &str) -> bool {
    if X86_CMP.contains(&s) {
        return true;
    }
    let t = s.strip_prefix('v').unwrap_or(s);
    t.starts_with("cmp") && ["ps", "pd", "ss", "sd"].iter().any(|w| t.ends_with(w))
}

fn is_x86_nop(s: &str) -> bool {
    X86_NOP.contains(&s)
}

/// Shared dispatch/coverage tables: the `is_x86_*` predicates consult these,
/// and [`coverage`](super::coverage::coverage) publishes the same slices, so the machine-readable
/// report cannot drift from the lifters.
const X86_COPY: &[&str] = &[
    "mov",
    "movsx",
    "movsxd",
    "movzx",
    "movabs",
    "movbe",
    "xchg",
    "leave",
    "enter",
    "cbw",
    "cwde",
    "cdqe",
    "cdq",
    "cqo",
    "bswap",
    "cmovo",
    "cmovno",
    "cmovb",
    "cmovae",
    "cmove",
    "cmovne",
    "cmovbe",
    "cmova",
    "cmovs",
    "cmovns",
    "cmovp",
    "cmovnp",
    "cmovl",
    "cmovge",
    "cmovle",
    "cmovg",
    "seto",
    "setno",
    "setb",
    "setae",
    "sete",
    "setne",
    "setbe",
    "seta",
    "sets",
    "setns",
    "setp",
    "setnp",
    "setl",
    "setge",
    "setle",
    "setg",
    "movs",
    "movsb",
    "movsw",
    "movsd",
    "movsq",
    "movss",
    "movaps",
    "movups",
    "movapd",
    "movupd",
    "movdqa",
    "movdqu",
    "movd",
    "movq",
    "movlps",
    "movlpd",
    "movhps",
    "movhpd",
    "movlhps",
    "movhlps",
    "movmskps",
    "movmskpd",
    "lddqu",
    "shufps",
    "shufpd",
    "pshufb",
    "pshufd",
    "pshufhw",
    "pshuflw",
    "unpcklps",
    "unpcklpd",
    "unpckhps",
    "unpckhpd",
    "punpcklbw",
    "punpcklwd",
    "punpckldq",
    "punpcklqdq",
    "punpckhbw",
    "punpckhwd",
    "punpckhdq",
    "punpckhqdq",
    "pinsrw",
    "pextrw",
    "bextr",
    "pdep",
    "pext",
    "vmovaps",
    "vmovups",
    "vmovapd",
    "vmovupd",
    "vmovdqa",
    "vmovdqu",
    "vmovss",
    "vmovsd",
    "vmovd",
    "vmovq",
    "vmovlps",
    "vmovlpd",
    "vmovhps",
    "vmovhpd",
    "vshufps",
    "vshufpd",
    "vpshufb",
    "vpshufd",
    "vpshufhw",
    "vpshuflw",
    "vunpcklps",
    "vunpcklpd",
    "vunpckhps",
    "vunpckhpd",
    "vpunpcklbw",
    "vpunpcklwd",
    "vpunpckldq",
    "vpunpcklqdq",
    "vpunpckhbw",
    "vpunpckhwd",
    "vpunpckhdq",
    "vpunpckhqdq",
    "vpermps",
    "vpermd",
    "vpermq",
    "vpermilps",
    "vpermilpd",
    "vperm2f128",
    "vinsertps",
    "vextractps",
    "vinsertf128",
    "vextractf128",
    "vpinsrb",
    "vpinsrw",
    "vpinsrd",
    "vpinsrq",
    "vpextrb",
    "vpextrw",
    "vpextrd",
    "vpextrq",
    "vbroadcastss",
    "vbroadcastsd",
    "vpbroadcastb",
    "vpbroadcastw",
    "vpbroadcastd",
    "vpbroadcastq",
    "vpmovsxbw",
    "vpmovsxbd",
    "vpmovsxbq",
    "vpmovsxwd",
    "vpmovsxwq",
    "vpmovsxdq",
    "vpmovzxbw",
    "vpmovzxbd",
    "vpmovzxbq",
    "vpmovzxwd",
    "vpmovzxwq",
    "vpmovzxdq",
    "vpsignb",
    "vpsignw",
    "vpsignd",
    "psignb",
    "psignw",
    "psignd",
    "fld1",
    "fldl2t",
    "fldl2e",
    "fldpi",
    "fldlg2",
    "fldln2",
    "fldz",
    "fabs",
    "fsqrt",
    "fxch",
    "frndint",
    "fnstsw",
    "fcmovb",
    "fcmove",
    "fcmovbe",
    "fcmovu",
    "fcmovnb",
    "fcmovne",
    "fcmovnbe",
    "fcmovnu",
    "rdtsc",
    "rdtscp",
    "rdpmc",
    "rdrand",
    "rdseed",
    "xgetbv",
];

const X86_LOAD: &[&str] = &[
    "pop", "popa", "popad", "popf", "popfd", "popfq", "lods", "lodsb", "lodsw", "lodsd", "lodsq",
    "xlat", "in", "insb", "insw", "insd", "movntdqa", "fld", "fild", "fbld", "fldenv", "fldcw",
    "frstor", "fxrstor", "xrstor",
];

const X86_STORE: &[&str] = &[
    "push", "pusha", "pushad", "pushf", "pushfd", "pushfq", "stos", "stosb", "stosw", "stosd",
    "stosq", "out", "outsb", "outsw", "outsd", "movntps", "movntpd", "movntdq", "movnti",
    "vmovntps", "vmovntpd", "vmovntdq", "fst", "fstp", "fist", "fistp", "fisttp", "fbstp",
    "fnstcw", "fnstenv", "fnsave", "fxsave", "xsave",
];

const X86_ADD: &[&str] = &[
    "add", "adc", "adcx", "adox", "lea", "inc", "fadd", "faddp", "fiadd", "addps", "addpd",
    "addss", "addsd", "vaddps", "vaddpd", "vaddss", "vaddsd", "paddb", "paddw", "paddd", "paddq",
    "vpaddb", "vpaddw", "vpaddd", "vpaddq", "haddps", "haddpd", "vhaddps", "vhaddpd", "phaddw",
    "phaddd",
];

const X86_SUB: &[&str] = &[
    "sub", "sbb", "dec", "neg", "fchs", "fsub", "fsubp", "fsubr", "fisub", "fisubr", "subps",
    "subpd", "subss", "subsd", "vsubps", "vsubpd", "vsubss", "vsubsd", "psubb", "psubw", "psubd",
    "psubq", "vpsubb", "vpsubw", "vpsubd", "vpsubq", "hsubps", "hsubpd", "vhsubps", "vhsubpd",
    "phsubw", "phsubd", "psadbw", "mpsadbw", "vpsadbw", "vmpsadbw",
];

const X86_MUL: &[&str] = &[
    "mul",
    "imul",
    "mulx",
    "fmul",
    "fmulp",
    "fimul",
    "mulps",
    "mulpd",
    "mulss",
    "mulsd",
    "vmulps",
    "vmulpd",
    "vmulss",
    "vmulsd",
    "pmullw",
    "pmulld",
    "vpmullw",
    "vpmulld",
    "pmuldq",
    "vpmuldq",
    "pmuludq",
    "vpmuludq",
    "pmulhw",
    "pmulhuw",
    "vpmulhw",
    "vpmulhuw",
    "pmaddwd",
    "vpmaddwd",
    "vfmadd132ps",
    "vfmadd132pd",
    "vfmadd132ss",
    "vfmadd132sd",
    "vfmadd213ps",
    "vfmadd213pd",
    "vfmadd213ss",
    "vfmadd213sd",
    "vfmadd231ps",
    "vfmadd231pd",
    "vfmadd231ss",
    "vfmadd231sd",
    "vfmsub132ps",
    "vfmsub132pd",
    "vfmsub132ss",
    "vfmsub132sd",
    "vfmsub213ps",
    "vfmsub213pd",
    "vfmsub213ss",
    "vfmsub213sd",
    "vfmsub231ps",
    "vfmsub231pd",
    "vfmsub231ss",
    "vfmsub231sd",
    "vfnmadd132ps",
    "vfnmadd132pd",
    "vfnmadd132ss",
    "vfnmadd132sd",
    "vfnmadd213ps",
    "vfnmadd213pd",
    "vfnmadd213ss",
    "vfnmadd213sd",
    "vfnmadd231ps",
    "vfnmadd231pd",
    "vfnmadd231ss",
    "vfnmadd231sd",
    "vfnmsub132ps",
    "vfnmsub132pd",
    "vfnmsub132ss",
    "vfnmsub132sd",
    "vfnmsub213ps",
    "vfnmsub213pd",
    "vfnmsub213ss",
    "vfnmsub213sd",
    "vfnmsub231ps",
    "vfnmsub231pd",
    "vfnmsub231ss",
    "vfnmsub231sd",
];

const X86_DIV: &[&str] = &[
    "div", "idiv", "fdiv", "fdivp", "fdivr", "fidiv", "fidivr", "divps", "divpd", "divss", "divsd",
    "vdivps", "vdivpd", "vdivss", "vdivsd",
];

const X86_AND: &[&str] = &[
    "and", "pand", "vpand", "pandn", "vpandn", "andps", "andpd", "vandps", "vandpd", "andn",
    "blsi", "blsr", "bzhi", "btr",
];

const X86_OR: &[&str] = &["or", "por", "vpor", "orps", "orpd", "vorps", "vorpd", "bts"];

const X86_XOR: &[&str] = &[
    "xor",
    "pxor",
    "vpxor",
    "not",
    "xorps",
    "xorpd",
    "vxorps",
    "vxorpd",
    "blsmsk",
    "btc",
    "aesenc",
    "aesenclast",
    "aesdec",
    "aesdeclast",
    "aeskeygenassist",
    "aesimc",
    "pclmullqlqdq",
    "pclmulhqlqdq",
    "pclmullqhqdq",
    "pclmulhqhqdq",
    "sha1nexte",
    "sha1msg1",
    "sha1msg2",
    "sha1rnds4",
    "sha256rnds2",
    "sha256msg1",
    "sha256msg2",
    "crc32",
];

const X86_SHL: &[&str] = &[
    "shl", "sal", "shld", "shlx", "psllw", "pslld", "psllq", "pslldq", "vpsllw", "vpslld",
    "vpsllq", "vpslldq",
];

const X86_SHR: &[&str] = &[
    "shr", "sar", "rol", "ror", "rcl", "rcr", "shrd", "shrx", "sarx", "rorx", "psrlw", "psrld",
    "psrlq", "psrldq", "vpsrlw", "vpsrld", "vpsrlq", "vpsrldq", "psraw", "psrad", "vpsraw",
    "vpsrad", "palignr", "vpalignr",
];

const X86_CMP: &[&str] = &[
    "cmp",
    "test",
    "bt",
    "cmps",
    "cmpsb",
    "cmpsw",
    "cmpsd",
    "cmpsq",
    "scas",
    "scasb",
    "scasw",
    "scasd",
    "scasq",
    "comiss",
    "comisd",
    "ucomiss",
    "ucomisd",
    "vcomiss",
    "vcomisd",
    "vucomiss",
    "vucomisd",
    "vtestps",
    "vtestpd",
    "vptest",
    "fcom",
    "fcomp",
    "fcompp",
    "fucom",
    "fucomp",
    "fucompp",
    "fcomi",
    "fcomip",
    "fucomi",
    "fucomip",
    "ftst",
    "fxam",
    "ficom",
    "ficomp",
    "pcmpeqb",
    "pcmpeqw",
    "pcmpeqd",
    "pcmpeqq",
    "vpcmpeqb",
    "vpcmpeqw",
    "vpcmpeqd",
    "vpcmpeqq",
    "pcmpgtb",
    "pcmpgtw",
    "pcmpgtd",
    "pcmpgtq",
    "vpcmpgtb",
    "vpcmpgtw",
    "vpcmpgtd",
    "vpcmpgtq",
    "pcmpestri",
    "pcmpestrm",
    "pcmpistri",
    "pcmpistrm",
    "phminposuw",
    "vphminposuw",
];

/// Imm-folded x86 compare pseudo-ops: iced-x86 folds the immediate predicate
/// into the mnemonic (`cmpeqps`, `vcmpltps`, ...), so these publish as
/// patterns with the same `<cond>` placeholder style as AArch64 `b.<cond>`.
const X86_CMP_PATTERNS: &[&str] = &[
    "cmp<cond>ps",
    "cmp<cond>pd",
    "cmp<cond>ss",
    "cmp<cond>sd",
    "vcmp<cond>ps",
    "vcmp<cond>pd",
    "vcmp<cond>ss",
    "vcmp<cond>sd",
];

const X86_NOP: &[&str] = &[
    "nop",
    "pause",
    "hlt",
    "fwait",
    "endbr32",
    "endbr64",
    "mfence",
    "lfence",
    "sfence",
    "clflush",
    "clflushopt",
    "clwb",
    "emms",
    "femms",
    "prefetchnta",
    "prefetcht0",
    "prefetcht1",
    "prefetcht2",
    "prefetchw",
    "clc",
    "stc",
    "cmc",
    "cld",
    "std",
    "cli",
    "sti",
    "clac",
    "stac",
    "lahf",
    "sahf",
    "monitor",
    "mwait",
    "vzeroupper",
    "vzeroall",
    "fnop",
    "ffree",
    "fdecstp",
    "fincstp",
    "fnclex",
    "fninit",
];

pub(super) fn x86_mapped(mnem: &str) -> bool {
    is_x86_copy(mnem)
        || is_x86_load(mnem)
        || is_x86_store(mnem)
        || is_x86_alu(mnem, IrOp::Add)
        || is_x86_alu(mnem, IrOp::Sub)
        || is_x86_alu(mnem, IrOp::Mul)
        || is_x86_alu(mnem, IrOp::Div)
        || is_x86_alu(mnem, IrOp::And)
        || is_x86_alu(mnem, IrOp::Or)
        || is_x86_alu(mnem, IrOp::Xor)
        || is_x86_alu(mnem, IrOp::Shl)
        || is_x86_alu(mnem, IrOp::Shr)
        || is_x86_cmp(mnem)
        || mnem == "jmp"
        || is_x86_jcc(mnem)
        || is_x86_call(mnem)
        || is_x86_return(mnem)
        || is_x86_nop(mnem)
}
