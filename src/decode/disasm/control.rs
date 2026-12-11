use super::{Arch, Insn};

/// Control-flow effect of one decoded instruction, without lifting.
///
/// Decode-layer fact (see [`control_flow`]): how the instruction moves
/// control, plus its direct target when the decoder resolves one.
/// Indirect forms report `None` for the target and keep their operands in
/// [`Insn::ops`]; fallthrough instructions (including unmapped mnemonics)
/// report `None` for the whole classification, never a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFlow {
    /// Unconditional direct branch with its target when resolved.
    Branch(Option<u64>),
    /// Conditional direct branch with its target when resolved.
    CBranch(Option<u64>),
    /// Direct call with its target when resolved.
    Call(Option<u64>),
    /// Function return; never carries a target.
    Return,
}

/// Classify the control-flow effect of one instruction, without lifting.
///
/// Returns the control operation plus its direct target for branches,
/// calls, and returns, or `None` when the instruction falls through.
/// Same outcome as the lifters restricted to their control arms, with no
/// allocation: only the small control tables are consulted, never the
/// full data-movement/ALU tables. Hot walker paths call this instead of
/// lifting.
#[must_use]
pub fn control_flow(arch: Arch, insn: &Insn) -> Option<ControlFlow> {
    match arch {
        Arch::X86_64 | Arch::X86_32 => {
            let mnem = insn.mnem.as_str();
            if mnem == "jmp" {
                Some(ControlFlow::Branch(insn.branch_target))
            } else if is_x86_jcc(mnem) {
                Some(ControlFlow::CBranch(insn.branch_target))
            } else if is_x86_call(mnem) {
                Some(ControlFlow::Call(insn.branch_target))
            } else if is_x86_return(mnem) {
                Some(ControlFlow::Return)
            } else {
                None
            }
        }
        Arch::Aarch64 => {
            let mnem = insn.mnem.as_str();
            if matches!(mnem, "b" | "br" | "braa" | "brab" | "braaz" | "brabz") {
                Some(ControlFlow::Branch(insn.branch_target))
            } else if is_arm_cbranch(mnem) {
                Some(ControlFlow::CBranch(insn.branch_target))
            } else if matches!(mnem, "bl" | "blr" | "blraa" | "blrab" | "blraaz" | "blrabz") {
                Some(ControlFlow::Call(insn.branch_target))
            } else if is_arm_call(mnem) {
                Some(ControlFlow::Call(None))
            } else if is_arm_return(mnem) {
                Some(ControlFlow::Return)
            } else {
                None
            }
        }
        Arch::Arm32 | Arch::Thumb => {
            let (base, cond) = split_arm_control_mnem(&insn.mnem);
            // Same guards and outcomes as the lifters' `pc`-write rule.
            if !is_arm32_store(base)
                && !is_arm32_branch(base)
                && !is_arm32_ldm(base)
                && arm32_dest_is_pc(insn)
            {
                if base == "mov" && !cond {
                    return Some(ControlFlow::Return);
                } else if cond {
                    return Some(ControlFlow::CBranch(None));
                } else {
                    return Some(ControlFlow::Branch(insn.branch_target));
                }
            }
            if is_arm32_ldm(base) && ops_contain_pc(insn) {
                if cond {
                    return Some(ControlFlow::CBranch(None));
                } else {
                    return Some(ControlFlow::Return);
                }
            }
            match base {
                "b" if cond => Some(ControlFlow::CBranch(insn.branch_target)),
                "b" => Some(ControlFlow::Branch(insn.branch_target)),
                "bl" | "blx" => Some(ControlFlow::Call(insn.branch_target)),
                "bx" if !cond && insn.ops.as_slice() == ["lr"] => Some(ControlFlow::Return),
                "bx" if cond => Some(ControlFlow::CBranch(None)),
                "bx" => Some(ControlFlow::Branch(insn.branch_target)),
                "cbz" | "cbnz" => Some(ControlFlow::CBranch(insn.branch_target)),
                "tbb" | "tbh" => Some(ControlFlow::Branch(None)),
                _ if is_arm32_call(base) => Some(ControlFlow::Call(None)),
                _ => None,
            }
        }
        Arch::Riscv32 | Arch::Riscv64 => {
            let mnem = insn.mnem.as_str();
            // Same guards and outcomes as the lifters' jump arms.
            if riscv_is_ret(mnem, insn) || mnem == "ret" {
                Some(ControlFlow::Return)
            } else if is_riscv_cbranch(mnem) {
                Some(ControlFlow::CBranch(insn.branch_target))
            } else if is_riscv_call(mnem, insn) {
                Some(ControlFlow::Call(insn.branch_target))
            } else if is_riscv_jump(mnem) {
                Some(ControlFlow::Branch(insn.branch_target))
            } else {
                None
            }
        }
        Arch::Mips32 => {
            let mnem = insn.mnem.as_str();
            // Same guards and outcomes as the lifters' jump arms; the
            // zero-zero `beq` reads as unconditional before the CBranch
            // table claims it.
            if mips_is_ret(mnem, insn) {
                Some(ControlFlow::Return)
            } else if mips_is_uncond_branch(mnem, insn) {
                Some(ControlFlow::Branch(insn.branch_target))
            } else if is_mips_cbranch(mnem) {
                Some(ControlFlow::CBranch(insn.branch_target))
            } else if is_mips_call(mnem, insn) {
                Some(ControlFlow::Call(insn.branch_target))
            } else if is_mips_jump(mnem, insn) {
                Some(ControlFlow::Branch(insn.branch_target))
            } else {
                None
            }
        }
        Arch::Ppc32 | Arch::Ppc64 => {
            let mnem = insn.mnem.as_str();
            // Same guards and outcomes as the lifters' control arms.
            if ppc_is_ret(mnem) {
                Some(ControlFlow::Return)
            } else if ppc_is_branch(mnem) {
                Some(ControlFlow::Branch(insn.branch_target))
            } else if ppc_is_cbranch(mnem) {
                Some(ControlFlow::CBranch(insn.branch_target))
            } else if ppc_is_call(mnem) {
                Some(ControlFlow::Call(insn.branch_target))
            } else {
                None
            }
        }
    }
}

/// x86 conditional-branch mnemonics (`jcc` plus `jcxz`/`jecxz`/`jrcxz`
/// and `loop`/`loope`/`loopne`).
pub(crate) const X86_JCC: &[&str] = &[
    "jo", "jno", "jb", "jnae", "jc", "jnb", "jae", "jnc", "je", "jz", "jne", "jnz", "jbe", "jna",
    "jnbe", "ja", "js", "jns", "jp", "jpe", "jnp", "jpo", "jl", "jnge", "jnl", "jge", "jle", "jng",
    "jnle", "jg", "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne",
];

/// x86 call mnemonics, including traps that mirror `int3`.
pub(crate) const X86_CALL: &[&str] = &["call", "syscall", "sysenter", "int", "int3"];

/// x86 return mnemonics.
pub(crate) const X86_RETURN: &[&str] = &[
    "ret", "retn", "retf", "iret", "iretd", "iretq", "sysret", "sysexit",
];

/// Whether `s` is an x86 conditional branch.
pub(crate) fn is_x86_jcc(s: &str) -> bool {
    X86_JCC.contains(&s)
}

/// Whether `s` is an x86 call.
pub(crate) fn is_x86_call(s: &str) -> bool {
    X86_CALL.contains(&s)
}

/// Whether `s` is an x86 return.
pub(crate) fn is_x86_return(s: &str) -> bool {
    X86_RETURN.contains(&s)
}

/// AArch64 conditional-branch mnemonics with operands (`cbz`/`cbnz`/
/// `tbz`/`tbnz`); `b.<cond>`/`bc.<cond>` match by prefix (see
/// [`is_arm_cbranch`]).
pub(crate) const ARM_CBRANCH: &[&str] = &["cbz", "cbnz", "tbz", "tbnz"];

/// AArch64 call mnemonics without operands (traps).
pub(crate) const ARM_CALL: &[&str] = &["svc", "hvc", "smc"];

/// AArch64 return mnemonics.
pub(crate) const ARM_RETURN: &[&str] = &["ret", "eret", "retaa", "retab", "eretaa", "eretab"];

/// Whether `s` is an AArch64 conditional branch.
pub(crate) fn is_arm_cbranch(s: &str) -> bool {
    ARM_CBRANCH.contains(&s) || s.starts_with("b.") || s.starts_with("bc.")
}

/// Whether `s` is an AArch64 call.
pub(crate) fn is_arm_call(s: &str) -> bool {
    ARM_CALL.contains(&s)
}

/// Whether `s` is an AArch64 return.
pub(crate) fn is_arm_return(s: &str) -> bool {
    ARM_RETURN.contains(&s)
}

/// ARM32 call mnemonics (traps).
pub(crate) const ARM32_CALL: &[&str] = &["svc", "hvc", "smc"];

/// ARM32 store mnemonics, for the `pc`-write exclusion (see
/// [`is_arm32_store`]).
pub(crate) const ARM32_STORE: &[&str] = &[
    "str", "strb", "strh", "strd", "stm", "stmia", "stmdb", "stmda", "push", "strt", "strbt",
    "strht", "strex", "strexb", "strexh", "strexd",
];

/// Whether `s` is an ARM32 call.
pub(crate) fn is_arm32_call(s: &str) -> bool {
    ARM32_CALL.contains(&s)
}

/// Whether `s` is an ARM32 branch mnemonic handled by the explicit
/// control-flow arms (never a `pc`-writing data instruction).
pub(crate) fn is_arm32_branch(s: &str) -> bool {
    matches!(
        s,
        "b" | "bl" | "blx" | "bx" | "cbz" | "cbnz" | "tbb" | "tbh"
    ) || is_arm32_call(s)
}

/// Whether `s` is a load-multiple covered by the `pop`/`ldm`-with-`pc`
/// return rule (`ldm` and its `ia`/`db`/`da` addressing-mode spellings).
pub(crate) fn is_arm32_ldm(s: &str) -> bool {
    s == "pop" || s == "ldm" || s == "ldmia" || s == "ldmdb" || s == "ldmda"
}

/// Whether `s` is an ARM32 store (see [`ARM32_STORE`]).
pub(crate) fn is_arm32_store(s: &str) -> bool {
    ARM32_STORE.contains(&s)
}

/// Whether any operand names `pc` (return-via-`pop`/`ldm` check).
pub(crate) fn ops_contain_pc(insn: &Insn) -> bool {
    insn.ops
        .iter()
        .any(|o| o.split(|c: char| !c.is_alphanumeric()).any(|w| w == "pc"))
}

/// Whether the first operand names `pc` as the written destination.
///
/// Operands split on commas, so `ldr pc, [pc, #-4]` arrives with `ops[0]`
/// exactly `pc`; the match is on the first alphanumeric word for stray
/// writeback/bracket punctuation. Only the destination position counts: a
/// `pc` base in a later operand (`ldr r0, [pc, #4]`) is a literal load.
pub(crate) fn arm32_dest_is_pc(insn: &Insn) -> bool {
    insn.ops.first().is_some_and(|o| {
        o.split(|c: char| !c.is_alphanumeric())
            .find(|w| !w.is_empty())
            == Some("pc")
    })
}

/// Condition suffixes for [`split_arm_control_mnem`], matching the
/// decoder's `ConditionCode` names (`hs`/`lo`, never the `cs`/`cc`
/// aliases).
pub(crate) const ARM_CONDS: [&str; 14] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

/// Whether `s` is an ARM32 control base for [`split_arm_control_mnem`]:
/// the explicit branch/call words, plus `mov` (return-via-`pc`) and the
/// load-multiples (return-via-`pop`/`ldm`-with-`pc`).
fn is_arm32_control_base(s: &str) -> bool {
    matches!(
        s,
        "b" | "bl"
            | "blx"
            | "bx"
            | "cbz"
            | "cbnz"
            | "tbb"
            | "tbh"
            | "svc"
            | "hvc"
            | "smc"
            | "mov"
            | "pop"
            | "ldm"
            | "ldmia"
            | "ldmdb"
            | "ldmda"
    )
}

/// Reduce an ARMv7 mnemonic to its control base plus whether it carries a
/// condition code, for control classification only.
///
/// Strips one `.w`/`.n` width suffix, then one condition suffix (`eq`..`le`,
/// only when the remainder is a control base so `teq`/`bics` survive), then
/// one flag `s` (same guard, so `mrs`/`svc` survive). The full lifters'
/// split guards on any known data base; for control classification a
/// data-base split can only produce a non-control base anyway, so outcomes
/// are identical while this stays free of lift tables.
fn split_arm_control_mnem(mnem: &str) -> (&str, bool) {
    let base = mnem
        .strip_suffix(".w")
        .or_else(|| mnem.strip_suffix(".n"))
        .unwrap_or(mnem);
    if base.len() > 2 {
        let (prefix, suffix) = base.split_at(base.len() - 2);
        if ARM_CONDS.contains(&suffix) && is_arm32_control_base(prefix) {
            return (prefix, true);
        }
    }
    if let Some(prefix) = base.strip_suffix('s')
        && is_arm32_control_base(prefix)
    {
        return (prefix, false);
    }
    (base, false)
}

/// RISC-V call mnemonics without link operands (traps and pseudo-calls).
pub(crate) const RISCV_CALL: &[&str] = &["c.jal", "call", "tail", "ecall", "ebreak", "c.ebreak"];

/// RISC-V conditional-branch mnemonics.
pub(crate) const RISCV_CBRANCH: &[&str] = &[
    "beq", "bne", "blt", "bge", "bltu", "bgeu", "c.beqz", "c.bnez",
];

/// Base register of an `imm(rs1)` memory operand, if it has that shape.
pub(crate) fn riscv_mem_base(slot: &str) -> Option<&str> {
    slot.split_once('(')?.1.strip_suffix(')')
}

/// Whether a RISC-V jump writes a link register (`ra`/`t0`): the call
/// forms of `jal`/`jalr`. Compressed `c.jal` has no destination operand
/// and always links `ra`, so it is matched statically instead.
pub(crate) fn riscv_writes_link(insn: &Insn) -> bool {
    matches!(insn.ops.first().map(String::as_str), Some("ra" | "t0"))
}

/// Whether a RISC-V indirect jump is a return: `jalr x0, 0(ra)` and its
/// `jr`/`c.jr`/`c.jalr` spellings (what objdump prints as `ret`).
pub(crate) fn riscv_is_ret(mnem: &str, insn: &Insn) -> bool {
    if mnem == "ret" {
        return true;
    }
    if !matches!(mnem, "jalr" | "jr" | "c.jalr" | "c.jr") {
        return false;
    }
    match insn.ops.as_slice() {
        [rd, slot] => rd == "zero" && riscv_mem_base(slot) == Some("ra"),
        [rs1] => mnem == "c.jr" && rs1 == "ra",
        _ => false,
    }
}

/// Whether `mnem` is a RISC-V jump mnemonic handled by the explicit
/// control-flow arms (never a link-writing call or a return).
pub(crate) fn is_riscv_jump(mnem: &str) -> bool {
    matches!(mnem, "jal" | "jalr" | "jr" | "c.jalr" | "c.jr" | "c.j")
}

/// Whether `mnem` is a RISC-V call: the static trap/pseudo forms, or a
/// link-writing `jal`/`jalr`/`c.jalr`.
pub(crate) fn is_riscv_call(mnem: &str, insn: &Insn) -> bool {
    RISCV_CALL.contains(&mnem)
        || (matches!(mnem, "jal" | "jalr" | "c.jalr") && riscv_writes_link(insn))
}

/// Whether `mnem` is a RISC-V conditional branch.
pub(crate) fn is_riscv_cbranch(s: &str) -> bool {
    RISCV_CBRANCH.contains(&s)
}

/// MIPS32 conditional-branch mnemonics.
pub(crate) const MIPS_CBRANCH: &[&str] = &[
    "beq", "bne", "blez", "bgtz", "beql", "bnel", "blezl", "bgtzl", "bltz", "bgez", "bltzl",
    "bgezl", "bc1f", "bc1t", "bc1fl", "bc1tl",
];

/// MIPS32 call mnemonics: `jal`, link branches, and traps.
pub(crate) const MIPS_CALL: &[&str] = &[
    "jal", "bgezal", "bgezall", "bltzal", "bltzall", "syscall", "break", "teq", "tge", "tgeu",
    "tlt", "tltu", "tne", "teqi", "tgei", "tgeiu", "tlti", "tltiu", "tnei",
];

/// Whether a MIPS32 jump is a return: `jr $ra`, `jalr $zero, $ra`, or the
/// exception return `eret`.
pub(crate) fn mips_is_ret(mnem: &str, insn: &Insn) -> bool {
    if mnem == "eret" {
        return true;
    }
    if mnem == "jr" {
        return insn.ops.as_slice() == ["$ra"];
    }
    if mnem == "jalr" {
        return insn.ops.as_slice() == ["$zero", "$ra"];
    }
    false
}

/// Whether `mnem` is an unconditional MIPS32 branch by operand: only the
/// zero-zero `beq` (what the `b` pseudo prints as with pseudos off).
pub(crate) fn mips_is_uncond_branch(mnem: &str, insn: &Insn) -> bool {
    if mnem != "beq" {
        return false;
    }
    matches!(insn.ops.as_slice(), [rs, rt, _] if rs == "$zero" && rt == "$zero")
}

/// Whether `insn` is a `jalr` writing `$zero`: no link is written, so the
/// `ra`-targeting shape is a return and any other target is an indirect
/// jump rather than a call.
pub(crate) fn is_mips_jalr_branch_shape(insn: &Insn) -> bool {
    matches!(insn.ops.as_slice(), [rd, _] if rd == "$zero")
}

/// Whether `mnem` is a MIPS32 jump handled by the branch arm
/// (never a link-writing call or a return).
pub(crate) fn is_mips_jump(mnem: &str, insn: &Insn) -> bool {
    match mnem {
        "j" | "jr" => true,
        "jalr" => is_mips_jalr_branch_shape(insn),
        _ => false,
    }
}

/// Whether `mnem` is a MIPS32 call: the static trap/link forms, or a
/// link-writing `jalr`.
pub(crate) fn is_mips_call(mnem: &str, insn: &Insn) -> bool {
    MIPS_CALL.contains(&mnem) || (mnem == "jalr" && !is_mips_jalr_branch_shape(insn))
}

/// Whether `mnem` is a MIPS32 conditional branch.
pub(crate) fn is_mips_cbranch(s: &str) -> bool {
    MIPS_CBRANCH.contains(&s)
}

/// Condition bases of the powerpc `simplified` branch mnemonics (link `l`,
/// absolute `a`, `lr`/`ctr`, and `+`/`-` hints stripped by the control
/// helpers; see [`ppc_control_core`]).
pub(crate) const PPC_CBRANCH_BASES: &[&str] = &[
    "blt", "ble", "beq", "bge", "bgt", "bso", "bns", "bdnz", "bdnzt", "bdnzf", "bdz", "bdzt",
    "bdzf", "bne",
];

/// Strip one `+`/`-` branch-prediction hint.
pub(crate) fn ppc_strip_hint(mnem: &str) -> &str {
    mnem.strip_suffix(['+', '-']).unwrap_or(mnem)
}

/// Core of a branch mnemonic after stripping hint, absolute `a`, link
/// `l`, and `lr`/`ctr` suffixes: `(core, has_link)`, or `None` when the
/// shape is not a branch form. `blr`/`blrl`/`bctr`/`bctrl` and the `b`/
/// `bl`/`ba`/`bla` unconditional forms are handled by the exact matches
/// in the callers, never here.
pub(crate) fn ppc_control_core(mnem: &str) -> Option<(&str, bool)> {
    let s = ppc_strip_hint(mnem);
    // Indirect `lr` forms: `beqlr` (no link) vs `beqlrl` (link).
    if let Some(core) = s.strip_suffix("lrl") {
        return Some((core, true));
    }
    if let Some(core) = s.strip_suffix("lr") {
        return Some((core, false));
    }
    // Indirect `ctr` forms: `beqctr` vs `beqctrl`.
    if let Some(core) = s.strip_suffix("ctrl") {
        return Some((core, true));
    }
    if let Some(core) = s.strip_suffix("ctr") {
        return Some((core, false));
    }
    // Direct forms: optional absolute `a`, then optional link `l`.
    let s = s.strip_suffix('a').unwrap_or(s);
    if let Some(core) = s.strip_suffix('l') {
        return Some((core, true));
    }
    Some((s, false))
}

/// Whether `mnem` is an unconditional PowerPC return: exactly `blr`
/// (branch to LR, no link) or the interrupt returns `rfi`/`rfid`.
pub(crate) fn ppc_is_ret(mnem: &str) -> bool {
    matches!(ppc_strip_hint(mnem), "blr" | "rfi" | "rfid")
}

/// Whether `mnem` is an unconditional PowerPC branch: `b`/`ba` direct or
/// `bctr` indirect (each with an optional hint, no link).
pub(crate) fn ppc_is_branch(mnem: &str) -> bool {
    matches!(ppc_strip_hint(mnem), "b" | "ba" | "bctr")
}

/// Whether `mnem` is a conditional PowerPC branch: a `bc`-family
/// condition, `lr`, or `ctr` form without link (direct forms carry
/// `branch_target`; indirect forms keep operands).
pub(crate) fn ppc_is_cbranch(mnem: &str) -> bool {
    if ppc_is_ret(mnem) || ppc_is_branch(mnem) || ppc_is_call(mnem) {
        return false;
    }
    let Some((core, link)) = ppc_control_core(mnem) else {
        return false;
    };
    if link {
        return false;
    }
    core == "bc" || PPC_CBRANCH_BASES.contains(&core)
}

/// Whether `mnem` is a PowerPC call: unconditional-link `bl`/`bla`,
/// indirect-link `blrl`/`bctrl`, link-suffixed conditionals (`bnel`,
/// `bltl`, `bnelrl`, `beqctrl`, `bcctrl`, `bclrl`), or traps (`sc`,
/// `tw*`, `td*`, `trap`, mirror x86 `int3`).
pub(crate) fn ppc_is_call(mnem: &str) -> bool {
    let s = ppc_strip_hint(mnem);
    if matches!(s, "bl" | "bla" | "blrl" | "bctrl" | "sc" | "trap") {
        return true;
    }
    if s == "tw" || s == "td" || s.starts_with("twi") || s.starts_with("tdi") {
        return true;
    }
    if s.starts_with("tw") || s.starts_with("td") {
        // `tweq`, `twgti`, `tdge`, ... (simplified_tw/twi/td/tdi aliases).
        return true;
    }
    let Some((core, link)) = ppc_control_core(mnem) else {
        return false;
    };
    link && (core == "bc" || PPC_CBRANCH_BASES.contains(&core))
}
