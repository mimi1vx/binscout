use crate::arch::Arch;
use crate::decode::disasm::{ARM_CONDS, Insn};

use super::IrOp;
use super::arm32::{ARM32_CMP, arm_base_mnem, is_arm32_alu};

/// Whether x86 `mnem` writes EFLAGS in the common integer case.
///
/// Call only with a mnemonic that already lifted as Add/Sub/Cmp: plain
/// integer `add`/`adc`/`adcx`/`adox`/`inc`, `sub`/`sbb`/`dec`/`neg`,
/// integer and string compares and tests, `bt`, and the EFLAGS-writing FP
/// compares (`comiss*`, `ucomiss*`, `vtestps`/`vtestpd`, `vptest`,
/// `fcomi*`). `lea`, x87 FPU-condition writers, packed mask writers, and
/// the imm-folded `cmp<cc>`/`vcmp<cc>` pseudo-ops report false.
pub(super) fn x86_sets_flags(mnem: &str) -> bool {
    matches!(
        mnem,
        "add"
            | "adc"
            | "adcx"
            | "adox"
            | "inc"
            | "sub"
            | "sbb"
            | "dec"
            | "neg"
            | "cmp"
            | "test"
            | "bt"
            | "cmps"
            | "cmpsb"
            | "cmpsw"
            | "cmpsd"
            | "cmpsq"
            | "scas"
            | "scasb"
            | "scasw"
            | "scasd"
            | "scasq"
            | "comiss"
            | "comisd"
            | "ucomiss"
            | "ucomisd"
            | "vcomiss"
            | "vcomisd"
            | "vucomiss"
            | "vucomisd"
            | "vtestps"
            | "vtestpd"
            | "vptest"
            | "fcomi"
            | "fcomip"
            | "fucomi"
            | "fucomip"
    )
}

/// Whether an AArch64 `mnem` writes NZCV in the common integer case.
///
/// Call only with a mnemonic that already lifted as Add/Sub/Cmp: the
/// `s`-suffixed integer forms (`adds`, `adcs`, `subs`, `sbcs`, `negs`,
/// `ngcs`) and the scalar compares (`cmp`, `cmn`, `tst`, `ccmp`,
/// `ccmn`, `cmtst`, `fcmp`, `fcmpe`, `fccmp`, `fccmpe`). Plain
/// `add`/`sub`, FP/SIMD ALU, vector compares, and compare-and-swap
/// report false.
pub(super) fn arm_sets_flags(mnem: &str) -> bool {
    matches!(
        mnem,
        "adds"
            | "adcs"
            | "subs"
            | "sbcs"
            | "negs"
            | "ngcs"
            | "cmp"
            | "cmn"
            | "tst"
            | "ccmp"
            | "ccmn"
            | "cmtst"
            | "fcmp"
            | "fcmpe"
            | "fccmp"
            | "fccmpe"
    )
}

/// Whether an ARM32/Thumb `base`+full-mnemonic pair writes NZCV: any
/// compare base (`cmp`/`cmn`/`tst`/`teq`), or an add/sub base with the
/// flag `s` suffix (`adds`, `subs.w`, ...).
///
/// Mirrors [`split_arm_mnem`](super::arm32::split_arm_mnem): one `.w`/`.n` width suffix and one guarded
/// condition suffix peel first, then the trailing `s` must leave exactly
/// `base`, so `svc`/`mrs`/`teq` keep their own meaning.
pub(super) fn arm32_sets_flags(base: &str, full: &str) -> bool {
    if ARM32_CMP.contains(&base) {
        return true;
    }
    if !(is_arm32_alu(base, IrOp::Add) || is_arm32_alu(base, IrOp::Sub)) {
        return false;
    }
    let w = full
        .strip_suffix(".w")
        .or_else(|| full.strip_suffix(".n"))
        .unwrap_or(full);
    let core = if w.len() > 2 {
        let (prefix, suffix) = w.split_at(w.len() - 2);
        if ARM_CONDS.contains(&suffix) && arm_base_mnem(prefix) {
            prefix
        } else {
            w
        }
    } else {
        w
    };
    core.strip_suffix('s').is_some_and(|p| p == base)
}

/// Signed stack-pointer delta in bytes for `arch`+`insn`, if the effect is
/// a single known slot move.
///
/// x86 only: `push`/`pop`/`pushf*`/`popf*` move one slot (-/+8 on x86-64,
/// -/+4 on x86-32), `pusha`/`popa` move 16 and `pushad`/`popad` 32,
/// `call` pushes one return slot, and operand-free `ret`/`retn` pop one.
/// Everything else reports `None`: `ret` with an immediate (extra
/// argument pop), far/privileged returns, traps, and all ARM mnemonics
/// (multi-register push/pop need register-list decoding; `bl`/`ret` are
/// link-register moves with no SP effect).
pub(super) fn sp_delta_for(arch: Arch, insn: &Insn) -> Option<i64> {
    if matches!(arch, Arch::Riscv32 | Arch::Riscv64) {
        // Frame alloc/dealloc: `addi sp, sp, <imm>` and `c.addi16sp`.
        // Immediates print decimal in both operand spellings.
        return match (insn.mnem.as_str(), insn.ops.as_slice()) {
            ("addi", [dst, src, imm]) if dst == "sp" && src == "sp" => imm.parse::<i64>().ok(),
            ("c.addi16sp", [dst, imm]) if dst == "sp" => imm.parse::<i64>().ok(),
            _ => None,
        };
    }
    if arch == Arch::Mips32 {
        // Frame alloc/dealloc: `addiu $sp, $sp, <imm>`, printed `-0x10`
        // or `0x...` style (never plain decimal).
        return match (insn.mnem.as_str(), insn.ops.as_slice()) {
            ("addiu", [dst, src, imm]) if dst == "$sp" && src == "$sp" => parse_mips_imm(imm),
            _ => None,
        };
    }
    if matches!(arch, Arch::Ppc32 | Arch::Ppc64) {
        // Frame alloc/dealloc: `stwu r1, <imm>(r1)` stores the old stack
        // pointer and updates `r1` in one word; the immediate prints
        // `-0x10(r1)`/`0x10(r1)` hex with a `(r1)` base.
        return match (insn.mnem.as_str(), insn.ops.as_slice()) {
            ("stwu", [dst, slot]) if dst == "r1" => parse_ppc_stwu_imm(slot),
            _ => None,
        };
    }
    if !matches!(arch, Arch::X86_64 | Arch::X86_32) {
        return None;
    }
    let slot: i64 = if arch == Arch::X86_64 { 8 } else { 4 };
    match insn.mnem.as_str() {
        "push" | "pushf" | "pushfd" | "pushfq" => Some(-slot),
        "pop" | "popf" | "popfd" | "popfq" => Some(slot),
        "pusha" => Some(-16),
        "popa" => Some(16),
        "pushad" => Some(-32),
        "popad" => Some(32),
        "call" => Some(-slot),
        "ret" | "retn" if insn.ops.is_empty() => Some(slot),
        _ => None,
    }
}

/// Parse a rabbitizer MIPS immediate: `-0x10`/`0x5` hex or plain decimal
/// (`syscall` codes, shift amounts).
fn parse_mips_imm(s: &str) -> Option<i64> {
    if let Some(hex) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        i64::from_str_radix(hex, 16).ok().map(|v| -v)
    } else if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

/// Parse a powerpc `stwu` stack immediate: `-0x10(r1)`/`0x10(r1)` hex
/// with a `(r1)` base. Anything else is `None`.
fn parse_ppc_stwu_imm(op: &str) -> Option<i64> {
    let (imm, base) = op.split_once('(')?;
    if base != "r1)" {
        return None;
    }
    if let Some(hex) = imm.strip_prefix("-0x").or_else(|| imm.strip_prefix("-0X")) {
        i64::from_str_radix(hex, 16).ok().map(|v| -v)
    } else if let Some(hex) = imm.strip_prefix("0x").or_else(|| imm.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        imm.parse::<i64>().ok()
    }
}
