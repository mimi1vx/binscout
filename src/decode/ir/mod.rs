//! M3 IR: minimal P-code-inspired lift over [`Insn`].
//!
//! One machine instruction lifts to one [`IrInsn`]. The `Vec` return reserves
//! multi-op expansion (e.g. `push` as adjust-plus-store); M3 always emits a
//! single element. Operands reuse the disassembler's strings verbatim and
//! `target` carries direct branch/call destinations from
//! [`Insn::branch_target`]; x86 rows also carry the decoder-typed
//! [`Operand`] vec cloned from [`Insn::operands`] (reg/imm/mem, empty for
//! other arches), so the first const-prop/stack-slot consumers read typed
//! facts without parsing strings. Flag and stack-pointer effects are scoped:
//! integer add/sub/cmp record [`IrEffects::sets_flags`] and x86
//! push/pop/call/operand-free-ret record [`IrEffects::sp_delta`];
//! everything else reports none (see [`IrEffects`] for the bounds).
//!
//! [`IrOp::Phi`] is never emitted by these lifters; M4 synthesizes it at CFG
//! merges. Unknown mnemonics become [`IrOp::Nop`] with `warning` set instead
//! of failing, so analysis can proceed over partial lifts.
//!
//! # ISA coverage
//!
//! # Warning semantics
//!
//! Lifting never fails: a mnemonic outside all tables (e.g. x86 `cpuid`,
//! ARM `mrs`) lifts to [`IrOp::Nop`] with `warning` set to
//! `"unlifted '<mnem>'; emitted NOP"`. `warning` is `None` for every mapped
//! mnemonic, so `warning.is_some()` exactly marks approximate coverage.
//! Downstream passes treat unlifted instructions as fall-through (`Seq`),
//! never as control flow.
//!
//! JSON pairs `addr` with `addr_hex` and `target` with `target_hex`
//! (see [`crate::protocol::addr_hex`]).

mod aarch64;
mod arm32;
mod constprop;
mod coverage;
mod effects;
mod mips;
mod ppc;
mod riscv;
mod x86;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

use crate::arch::Arch;
use crate::decode::disasm::{ControlFlow, Insn, Operand};

use effects::sp_delta_for;

pub use crate::decode::disasm::{Operand as IrOperand, stack_slot};

pub use aarch64::{lift_aarch64, lift_aarch64_with_prev};
pub use arm32::{lift_arm32, lift_arm32_with_prev};
pub use constprop::{ConstTarget, resolve_const_indirect};
pub use coverage::{
    COVERAGE_LIMITATIONS, Coverage, CoverageStatus, FallbackCoverage, FamilyCoverage, coverage,
};
pub use mips::{lift_mips, lift_mips_with_prev};
pub use ppc::lift_ppc;
pub use riscv::{lift_riscv, lift_riscv_with_prev};
pub use x86::lift_x86;

/// Minimal P-code-inspired operation set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IrOp {
    /// Register-to-register or memory-to-register copy.
    Copy,
    /// Memory read.
    Load,
    /// Memory write.
    Store,
    /// Addition.
    Add,
    /// Subtraction.
    Sub,
    /// Multiplication.
    Mul,
    /// Division.
    Div,
    /// Bitwise AND.
    And,
    /// Bitwise OR.
    Or,
    /// Bitwise XOR.
    Xor,
    /// Logical left shift.
    Shl,
    /// Logical right shift.
    Shr,
    /// Comparison (integer forms record flag writes; see [`IrEffects`]).
    Cmp,
    /// Unconditional direct branch.
    Branch,
    /// Conditional direct branch.
    CBranch,
    /// Direct call.
    Call,
    /// Function return.
    Return,
    /// Merge value, synthesized at CFG joins (never lifted).
    Phi,
    /// Unmapped or effect-free operation.
    Nop,
}

impl IrOp {
    /// Uppercase opcode name (`COPY`, `LOAD`, ...).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Copy => "COPY",
            Self::Load => "LOAD",
            Self::Store => "STORE",
            Self::Add => "ADD",
            Self::Sub => "SUB",
            Self::Mul => "MUL",
            Self::Div => "DIV",
            Self::And => "AND",
            Self::Or => "OR",
            Self::Xor => "XOR",
            Self::Shl => "SHL",
            Self::Shr => "SHR",
            Self::Cmp => "CMP",
            Self::Branch => "BRANCH",
            Self::CBranch => "CBRANCH",
            Self::Call => "CALL",
            Self::Return => "RETURN",
            Self::Phi => "PHI",
            Self::Nop => "NOP",
        }
    }

    /// Whether this op transfers control.
    #[must_use]
    pub fn is_control(self) -> bool {
        matches!(
            self,
            Self::Branch | Self::CBranch | Self::Call | Self::Return
        )
    }
}

/// Scoped per-instruction flag/stack effects over [`IrInsn`].
///
/// The [`IrOp`] set stays unchanged: effects ride along as data so existing
/// consumers keep working. Only the first scope is modeled:
/// [`IrEffects::sets_flags`] for integer add/sub/cmp and
/// [`IrEffects::sp_delta`] for x86 push/pop/call/operand-free-ret.
///
/// Still unmodeled: FP/SIMD/vector ALU flag writes (`fadd`, `addps`,
/// `paddb`, ... report no flags although they lift as `Add`), `lea`
/// (address math, never flags), x87 FPU-condition writers (`fcom`,
/// `ftst`, `fxam`, `ficom`, packed mask writers like `pcmpeqb`, and the
/// imm-folded `cmp<cc>`/`vcmp<cc>` pseudo-ops, which target the FPU status
/// word or a mask register instead of EFLAGS/NZCV), flag reads
/// (`adc`/`sbb`/`rsc` carry-in, `cmovcc`/`setcc` conditions), preserved
/// bits (`inc`/`dec` keep CF yet report `sets_flags`), ARM saturating `Q`
/// effects (`qadd`/`qsub`), `ret` with an immediate (extra argument pop),
/// far/privileged returns (`retf`, `iret*`) and traps
/// (`syscall`/`sysenter`/`int`, `svc`/`hvc`/`smc`), ARM multi-register
/// push/pop (the delta needs register-list decoding, so they report
/// `None`), AArch64 `bl`/`blr`/`ret` (link-register moves, no SP effect),
/// and calling-convention frame effects (`enter`/`leave`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IrEffects {
    /// Whether the instruction writes condition flags in the common
    /// integer case: x86 EFLAGS or ARM NZCV.
    ///
    /// True only for the curated integer writers (x86 `add`/`adc`/`sub`/
    /// `sbb`/`inc`/`dec`/`neg`/`cmp`/`test`/`bt`, string compares, and the
    /// EFLAGS-writing FP compares `comiss*`/`vtest*`/`vptest`/`fcomi*`;
    /// AArch64 `adds`/`adcs`/`subs`/`sbcs`/`negs`/`ngcs` and
    /// `cmp`/`cmn`/`tst`/`ccmp`/`ccmn`/`cmtst`/`fcmp*`; ARM32/Thumb
    /// compares and `s`-suffixed add/sub). Every other mnemonic reports
    /// false, including FP/SIMD ALU forms that lift as `Add`/`Sub`/`Cmp`.
    pub sets_flags: bool,
    /// Signed stack-pointer delta in bytes (`None` means no effect or an
    /// unmodeled one).
    ///
    /// Only x86 reports values: `push`/`pop`/`pushf*`/`popf*` move one
    /// slot (-/+8 on x86-64, -/+4 on x86-32), `pusha`/`popa` move 16 and
    /// `pushad`/`popad` 32, `call` pushes one return slot, and
    /// operand-free `ret`/`retn` pop one. Assigned by [`lift`], which owns
    /// the arch context: [`lift_x86`] is mode-agnostic by design (one
    /// table for both x86 modes), so its direct rows carry flags only.
    pub sp_delta: Option<i64>,
}

/// One lifted IR operation.
///
/// JSON pairs `addr` with `addr_hex` and `target` with `target_hex`
/// (see [`crate::protocol::addr_hex`]); old rows without the twins still
/// deserialize. Rows written before effects existed (no `effects` key)
/// also still deserialize, defaulting to no modeled effects. Rows
/// written before structured operands existed (no `operands` key) still
/// deserialize, defaulting to an empty vec; the field is omitted from
/// JSON when empty so old goldens keep passing.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IrInsn {
    /// Address of the source machine instruction.
    pub addr: u64,
    /// Lifted operation.
    pub op: IrOp,
    /// Input operands (disassembler strings).
    pub inputs: Vec<String>,
    /// Output operands (disassembler strings).
    pub outputs: Vec<String>,
    /// Absolute target for direct branches/calls, if any.
    pub target: Option<u64>,
    /// Set when the mnemonic had no mapping and `op` fell back to [`IrOp::Nop`].
    pub warning: Option<String>,
    /// Scoped flag/stack effects (see [`IrEffects`]).
    ///
    /// Defaults to no modeled effects so pre-effect rows still decode.
    #[serde(default)]
    pub effects: IrEffects,
    /// Decoder-typed operands cloned from [`Insn::operands`] (x86 only;
    /// empty for other arches and for hand-built rows).
    ///
    /// Defaults to empty so pre-operand rows still decode; omitted from
    /// JSON when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operands: Vec<Operand>,
}

impl Serialize for IrInsn {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut len = 8;
        if !self.operands.is_empty() {
            len += 1;
        }
        let mut st = serializer.serialize_struct("IrInsn", len)?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("addr_hex", &crate::protocol::addr_hex(self.addr))?;
        st.serialize_field("op", &self.op)?;
        st.serialize_field("inputs", &self.inputs)?;
        st.serialize_field("outputs", &self.outputs)?;
        st.serialize_field("target", &self.target)?;
        st.serialize_field("target_hex", &self.target.map(crate::protocol::addr_hex))?;
        st.serialize_field("warning", &self.warning)?;
        st.serialize_field("effects", &self.effects)?;
        if !self.operands.is_empty() {
            st.serialize_field("operands", &self.operands)?;
        } else {
            st.skip_field("operands")?;
        }
        st.end()
    }
}

/// Lift one instruction for its architecture.
///
/// Flag effects come from the per-arch lifters; stack-slot magnitudes need
/// the mode, so `sp_delta` is assigned here where the arch is known
/// (see [`IrEffects::sp_delta`]).
#[must_use]
pub fn lift(arch: Arch, insn: &Insn) -> Vec<IrInsn> {
    let mut rows = match arch {
        Arch::X86_64 | Arch::X86_32 => lift_x86(insn),
        Arch::Aarch64 => lift_aarch64(insn),
        Arch::Arm32 | Arch::Thumb => lift_arm32(insn),
        Arch::Riscv32 | Arch::Riscv64 => lift_riscv(insn),
        Arch::Mips32 => lift_mips(insn),
        Arch::Ppc32 | Arch::Ppc64 => lift_ppc(insn),
    };
    if let [row] = rows.as_mut_slice()
        && row.warning.is_none()
    {
        row.effects.sp_delta = sp_delta_for(arch, insn);
    }
    rows
}

/// Lift a decoded range, preserving order.
///
/// AArch64 pairs thread the immediate predecessor so an `adrp`+`add`/`ldr`
/// second row carries its resolved address (see
/// [`lift_aarch64_with_prev`]); ARM32/Thumb pairs thread it so a
/// `movw`+`movt` second row carries its resolved address (see
/// [`lift_arm32_with_prev`]); MIPS32 pairs thread it so a `lui` pair
/// second row carries its exact address (see [`lift_mips_with_prev`]);
/// RISC-V pairs thread it so an `auipc`+`addi`/`addiw`/`lw`/`ld`/`sw`
/// second row carries its resolved address (see
/// [`lift_riscv_with_prev`]); every other arch lifts each
/// instruction independently.
#[must_use]
pub fn lift_range(arch: Arch, insns: &[Insn]) -> Vec<IrInsn> {
    let lift_prev: fn(&Insn, Option<&Insn>) -> Vec<IrInsn> = match arch {
        Arch::Aarch64 => lift_aarch64_with_prev,
        Arch::Arm32 | Arch::Thumb => lift_arm32_with_prev,
        Arch::Mips32 => lift_mips_with_prev,
        Arch::Riscv32 | Arch::Riscv64 => lift_riscv_with_prev,
        _ => return insns.iter().flat_map(|i| lift(arch, i)).collect(),
    };
    let mut out = Vec::new();
    for (idx, insn) in insns.iter().enumerate() {
        let prev = idx.checked_sub(1).and_then(|p| insns.get(p));
        let mut rows = lift_prev(insn, prev);
        if let [row] = rows.as_mut_slice()
            && row.warning.is_none()
        {
            row.effects.sp_delta = sp_delta_for(arch, insn);
        }
        out.extend(rows);
    }
    out
}

/// Whether `mnem` has a lift mapping for `arch`.
///
/// Anything else lifts to fallback [`IrOp::Nop`] with a warning instead of
/// failing, so `!is_mapped(..)` exactly predicts `warning.is_some()` on the
/// lifted row. ARM32/Thumb reduce the mnemonic through suffix stripping
/// first, so conditioned/suffixed forms (`addeq`, `bl.w`) count as mapped.
#[must_use]
pub fn is_mapped(arch: Arch, mnem: &str) -> bool {
    match arch {
        Arch::X86_64 | Arch::X86_32 => x86::x86_mapped(mnem),
        Arch::Aarch64 => aarch64::aarch64_mapped(mnem),
        Arch::Arm32 | Arch::Thumb => arm32::arm32_mapped(mnem),
        Arch::Riscv32 | Arch::Riscv64 => riscv::riscv_mapped(mnem),
        Arch::Mips32 => mips::mips_mapped(mnem),
        Arch::Ppc32 | Arch::Ppc64 => ppc::ppc_mapped(mnem),
    }
}

pub(super) fn first_out_rest_in(
    insn: &Insn,
    op: IrOp,
) -> (IrOp, Vec<String>, Vec<String>, Option<u64>) {
    match insn.ops.as_slice() {
        [] => (op, Vec::new(), Vec::new(), None),
        [dst, rest @ ..] => (op, rest.to_vec(), vec![dst.clone()], None),
    }
}

/// Direct branch/call keeps only `target`; indirect keeps the operands.
fn direct_or_indirect(insn: &Insn, op: IrOp) -> (IrOp, Vec<String>, Vec<String>, Option<u64>) {
    match insn.branch_target {
        Some(t) => (op, Vec::new(), Vec::new(), Some(t)),
        None => (op, insn.ops.clone(), Vec::new(), None),
    }
}

/// One control row from a decode-layer classification, without consulting
/// the data tables.
pub(super) fn control_rows(insn: &Insn, cf: ControlFlow) -> Vec<IrInsn> {
    let (op, inputs, outputs, target) = match cf {
        ControlFlow::Branch(_) => direct_or_indirect(insn, IrOp::Branch),
        ControlFlow::Call(_) => direct_or_indirect(insn, IrOp::Call),
        ControlFlow::CBranch(t) => (IrOp::CBranch, insn.ops.clone(), Vec::new(), t),
        ControlFlow::Return => (IrOp::Return, Vec::new(), Vec::new(), None),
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

pub(super) fn unlifted(insn: &Insn) -> Vec<IrInsn> {
    vec![IrInsn {
        addr: insn.addr,
        op: IrOp::Nop,
        inputs: Vec::new(),
        outputs: Vec::new(),
        target: None,
        warning: Some(format!("unlifted '{}'; emitted NOP", insn.mnem)),
        effects: IrEffects::default(),
        operands: insn.operands.clone(),
    }]
}
