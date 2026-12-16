//! Native decompiler pipeline lift → frame → ABI → SSA → simplify → types →
//! structure → emit, for x86_32, x86_64, and aarch64.

pub mod abi;
pub mod emit;
pub mod frame;
pub mod func;
pub mod interp;
pub mod ir;
pub mod lift;
pub mod protos;
pub mod simplify;
pub mod ssa;
pub mod structure;
pub mod types;

use crate::arch::{Arch, arch_name};
use crate::engine::analysis::{Analysis, Function};
use crate::engine::decompile::abi::{CallConv, annotate_calls, default_conv};
use crate::engine::decompile::emit::{Decompiled, emit_lifted, emit_ssa, emit_structured};
use crate::engine::decompile::frame::recover_frame;
use crate::engine::decompile::func::lift_function;
use crate::engine::decompile::ir::{BinOp, CallTarget, Expr, Stmt, Var};
use crate::engine::decompile::protos::Proto;
use crate::engine::decompile::simplify::simplify;
use crate::engine::decompile::ssa::build_ssa;
use crate::engine::decompile::types::{Webs, infer};
use crate::format::loader::BinaryFormat;

/// Outcome status of decompiling one function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecompileStatus {
    /// Decompilation finished without loss.
    Complete,
    /// Decompilation finished with some loss or fallback.
    Partial,
    /// Decompilation is not supported for this function.
    Unsupported,
}

impl DecompileStatus {
    /// Worse of two statuses: Complete < Partial < Unsupported.
    pub fn worst(self, other: Self) -> Self {
        fn rank(s: DecompileStatus) -> u8 {
            match s {
                DecompileStatus::Complete => 0,
                DecompileStatus::Partial => 1,
                DecompileStatus::Unsupported => 2,
            }
        }
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// Pipeline stage spending against a [`Budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    /// Lift machine code to the intermediate representation.
    Lift,
    /// Recover the stack frame.
    Frame,
    /// Apply the calling convention.
    Abi,
    /// Build SSA form.
    Ssa,
    /// Simplify SSA.
    Simplify,
    /// Infer types.
    Types,
    /// Recover structured control flow.
    Structure,
    /// Emit decompiled output.
    Emit,
}

impl Stage {
    fn as_str(self) -> &'static str {
        match self {
            Stage::Lift => "lift",
            Stage::Frame => "frame",
            Stage::Abi => "abi",
            Stage::Ssa => "ssa",
            Stage::Simplify => "simplify",
            Stage::Types => "types",
            Stage::Structure => "structure",
            Stage::Emit => "emit",
        }
    }
}

/// Resource counted against a [`Limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// Instructions lifted or visited.
    Insns,
    /// Basic blocks processed.
    Blocks,
    /// SSA values created or visited.
    Values,
    /// Structuring iterations.
    StructIters,
}

impl Resource {
    fn as_str(self) -> &'static str {
        match self {
            Resource::Insns => "insns",
            Resource::Blocks => "blocks",
            Resource::Values => "values",
            Resource::StructIters => "struct_iters",
        }
    }
}

/// Per-function work limits for one decompilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum instructions.
    pub max_insns: usize,
    /// Maximum basic blocks.
    pub max_blocks: usize,
    /// Maximum SSA values.
    pub max_values: usize,
    /// Maximum structuring iterations.
    pub max_struct_iters: usize,
}

/// Default per-function work limits.
pub const DEFAULT_LIMITS: Limits = Limits {
    max_insns: 20_000,
    max_blocks: 4_096,
    max_values: 200_000,
    max_struct_iters: 10_000,
};

impl Default for Limits {
    fn default() -> Self {
        DEFAULT_LIMITS
    }
}

/// A [`Budget`] spend that exceeded its [`Limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetExceeded {
    /// Stage that exceeded its limit.
    pub stage: Stage,
    /// Resource that exceeded its limit.
    pub resource: Resource,
    /// Limit that was exceeded.
    pub limit: usize,
}

impl std::fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "decompile budget exceeded at stage {}: {} limit {}",
            self.stage.as_str(),
            self.resource.as_str(),
            self.limit
        )
    }
}

impl std::error::Error for BudgetExceeded {}

fn idx(resource: Resource) -> usize {
    match resource {
        Resource::Insns => 0,
        Resource::Blocks => 1,
        Resource::Values => 2,
        Resource::StructIters => 3,
    }
}

/// Per-function accounting against [`Limits`], one counter per [`Resource`].
#[derive(Debug, Clone)]
pub struct Budget {
    limits: Limits,
    used: [usize; 4],
}

impl Budget {
    /// Budget starting from zero usage under `limits`.
    pub fn new(limits: Limits) -> Self {
        Budget {
            limits,
            used: [0; 4],
        }
    }

    /// Add `n` (saturating) to `resource`; Err once the total exceeds its limit.
    pub fn spend(
        &mut self,
        stage: Stage,
        resource: Resource,
        n: usize,
    ) -> Result<(), BudgetExceeded> {
        let i = idx(resource);
        self.used[i] = self.used[i].saturating_add(n);
        let limit = match resource {
            Resource::Insns => self.limits.max_insns,
            Resource::Blocks => self.limits.max_blocks,
            Resource::Values => self.limits.max_values,
            Resource::StructIters => self.limits.max_struct_iters,
        };
        if self.used[i] > limit {
            Err(BudgetExceeded {
                stage,
                resource,
                limit,
            })
        } else {
            Ok(())
        }
    }

    /// Amount spent so far on `resource`.
    pub fn used(&self, resource: Resource) -> usize {
        self.used[idx(resource)]
    }
}

/// Limits with every field multiplied by 4 (saturating), for one retry.
fn scaled_limits(limits: Limits) -> Limits {
    Limits {
        max_insns: limits.max_insns.saturating_mul(4),
        max_blocks: limits.max_blocks.saturating_mul(4),
        max_values: limits.max_values.saturating_mul(4),
        max_struct_iters: limits.max_struct_iters.saturating_mul(4),
    }
}

/// Push one warning per unlifted instruction; Partial when there is any.
fn unlifted_warnings(unlifted: &[(u64, String)], warnings: &mut Vec<String>) -> DecompileStatus {
    if unlifted.is_empty() {
        return DecompileStatus::Complete;
    }
    for (addr, mnem) in unlifted {
        warnings.push(format!("unlifted '{mnem}' at {addr:#x}"));
    }
    DecompileStatus::Partial
}

/// Signature text of emitted `lines`, or empty when there are none.
fn signature_of(lines: &[emit::DecompLine]) -> String {
    lines
        .first()
        .map(|line| line.text.clone())
        .unwrap_or_default()
}

/// Stack bytes a lifted `ret N` cleans beyond the return address, if any.
fn ret_pop(f: &crate::engine::decompile::func::LiftedFunc) -> Option<u16> {
    let (sp_reg, slot) = match f.arch {
        Arch::X86_32 => ("esp", 4u64),
        Arch::X86_64 => ("rsp", 8u64),
        _ => return None,
    };
    let const_of = |expr: &Expr| match expr {
        Expr::Const { value, .. } => Some(*value),
        _ => None,
    };
    let is_sp = |expr: &Expr| matches!(expr, Expr::Var(Var::Reg { name, .. }) if name == sp_reg);
    for block in f.blocks.values() {
        for insn in &block.insns {
            if !insn
                .stmts
                .iter()
                .any(|stmt| matches!(stmt, Stmt::Return { .. }))
            {
                continue;
            }
            for stmt in &insn.stmts {
                let Stmt::Assign {
                    dst: Var::Reg { name, .. },
                    src:
                        Expr::Bin {
                            op: BinOp::Add,
                            a,
                            b,
                            ..
                        },
                } = stmt
                else {
                    continue;
                };
                if name != sp_reg {
                    continue;
                }
                let added = if is_sp(a) {
                    const_of(b)
                } else if is_sp(b) {
                    const_of(a)
                } else {
                    None
                };
                if let Some(added) = added
                    && added > slot
                    && let Ok(pop) = u16::try_from(added - slot)
                {
                    return Some(pop);
                }
            }
        }
    }
    None
}

/// Convention of one lifted function: a 32-bit `ret N` makes it stdcall.
fn own_conv(
    arch: Arch,
    format: BinaryFormat,
    f: &crate::engine::decompile::func::LiftedFunc,
) -> CallConv {
    if f.arch == Arch::X86_32 {
        return ret_pop(f).map_or(CallConv::Cdecl32, |pop| CallConv::Stdcall32 { pop });
    }
    default_conv(arch, format)
}

/// Cleaned stack bytes of the callee at `target` in `analysis`, if it is a
/// known function whose `ret N` lifts with `N > 0`.
fn callee_pop_of(arch: Arch, analysis: &Analysis, target: u64, limits: Limits) -> Option<u16> {
    let func = analysis.functions.get(&target)?;
    let mut budget = Budget::new(limits);
    let lifted = lift_function(arch, func, &mut budget).ok()??;
    ret_pop(&lifted)
}

/// Partial result after a budget failure: re-lift once at 4x limits and
/// emit the pre-SSA form when that fits.
fn budget_fallback(
    arch: Arch,
    format: BinaryFormat,
    func: &Function,
    entry: u64,
    limits: Limits,
    exceeded: BudgetExceeded,
) -> Decompiled {
    let mut warnings = vec![exceeded.to_string()];
    let mut budget = Budget::new(scaled_limits(limits));
    match lift_function(arch, func, &mut budget) {
        Ok(Some(lifted)) => {
            let _ = unlifted_warnings(&lifted.unlifted, &mut warnings);
            let lines = emit_lifted(&lifted);
            Decompiled {
                entry,
                arch: arch_name(arch).to_owned(),
                conv: Some(own_conv(arch, format, &lifted)),
                status: DecompileStatus::Partial,
                signature: signature_of(&lines),
                lines,
                warnings,
            }
        }
        _ => Decompiled {
            entry,
            arch: arch_name(arch).to_owned(),
            conv: None,
            status: DecompileStatus::Partial,
            signature: String::new(),
            lines: Vec::new(),
            warnings,
        },
    }
}

/// Resolve prototypes for `entry` and every direct call target in `ssa`,
/// collecting one warning per invalid `proto:` comment.
fn resolve_protos(
    ssa: &crate::engine::decompile::ssa::SsaFunc,
    entry: u64,
    protos: &dyn Fn(u64) -> Option<Result<Proto, String>>,
    warnings: &mut Vec<String>,
) -> std::collections::BTreeMap<u64, Proto> {
    let mut addrs = std::collections::BTreeSet::from([entry]);
    for block in ssa.blocks.values() {
        for insn in &block.insns {
            for stmt in &insn.stmts {
                if let Stmt::Call {
                    target: CallTarget::Direct(target),
                    ..
                } = stmt
                {
                    addrs.insert(*target);
                }
            }
        }
    }
    let mut resolved = std::collections::BTreeMap::new();
    for addr in addrs {
        match protos(addr) {
            Some(Ok(proto)) => {
                resolved.insert(addr, proto);
            }
            Some(Err(error)) => {
                warnings.push(format!("invalid proto comment at {addr:#x}: {error}"));
            }
            None => {}
        }
    }
    resolved
}

/// The decompilation pipeline without the panic safety net.
fn decompile_inner(
    arch: Arch,
    format: BinaryFormat,
    analysis: &Analysis,
    func: &Function,
    entry: u64,
    limits: Limits,
    protos: &dyn Fn(u64) -> Option<Result<Proto, String>>,
) -> Decompiled {
    let mut budget = Budget::new(limits);
    let mut lifted = match lift_function(arch, func, &mut budget) {
        Ok(Some(lifted)) => lifted,
        Ok(None) => {
            return Decompiled {
                entry,
                arch: arch_name(arch).to_owned(),
                conv: None,
                status: DecompileStatus::Unsupported,
                signature: String::new(),
                lines: Vec::new(),
                warnings: vec![format!("unsupported arch: {}", arch_name(arch))],
            };
        }
        Err(exceeded) => return budget_fallback(arch, format, func, entry, limits, exceeded),
    };

    let conv = own_conv(arch, format, &lifted);
    let pop_cache = std::cell::RefCell::new(std::collections::HashMap::new());
    let callee_pop = |target: u64| -> Option<u16> {
        if let Some(pop) = pop_cache.borrow().get(&target) {
            return *pop;
        }
        let pop = callee_pop_of(arch, analysis, target, limits);
        pop_cache.borrow_mut().insert(target, pop);
        pop
    };
    let frame = match recover_frame(&mut lifted, &mut budget, &callee_pop) {
        Ok(frame) => frame,
        Err(exceeded) => return budget_fallback(arch, format, func, entry, limits, exceeded),
    };
    annotate_calls(&mut lifted, conv, &callee_pop);
    let mut ssa = match build_ssa(lifted, conv, &mut budget) {
        Ok(ssa) => ssa,
        Err(exceeded) => return budget_fallback(arch, format, func, entry, limits, exceeded),
    };
    let mut proto_warnings = Vec::new();
    let proto_map = resolve_protos(&ssa, entry, protos, &mut proto_warnings);
    if let Err(exceeded) = simplify(&mut ssa, &mut budget, &proto_map) {
        return budget_fallback(arch, format, func, entry, limits, exceeded);
    }
    let webs = Webs::build(&ssa);
    let types = match infer(&ssa, &webs, &mut budget, &proto_map) {
        Ok(types) => types,
        Err(exceeded) => return budget_fallback(arch, format, func, entry, limits, exceeded),
    };

    let mut warnings = ssa.warnings.clone();
    warnings.extend(proto_warnings);
    let mut status = DecompileStatus::Complete;
    status = status.worst(unlifted_warnings(&ssa.unlifted, &mut warnings));
    // Structuring is the last chance to spend budget before emission: on
    // exhaustion the flat emitter stays as the fallback, marked Partial.
    let lines = match crate::engine::decompile::structure::structure(&ssa, &mut budget) {
        Ok((node, struct_warnings)) => {
            warnings.extend(struct_warnings);
            emit_structured(&ssa, &node, &webs, &types)
        }
        Err(exceeded) => {
            warnings.push(exceeded.to_string());
            status = status.worst(DecompileStatus::Partial);
            emit_ssa(&ssa, &webs, &types)
        }
    };
    if !frame.consistent {
        warnings.push("stack pointer not tracked; stack slots may be wrong".to_owned());
    }
    Decompiled {
        entry,
        arch: arch_name(arch).to_owned(),
        conv: Some(conv),
        status,
        signature: signature_of(&lines),
        lines,
        warnings,
    }
}

/// Extra inputs to [`cache_key`] that are not part of the analysis itself.
pub struct KeyInputs<'a> {
    /// Callee display names (or `None`), sorted by address.
    pub callee_names: &'a [(u64, Option<String>)],
    /// Raw `proto:` comment text at the entry and callees, sorted by address.
    pub protos: &'a [(u64, String)],
    /// Per-function work limits the decompile ran under.
    pub limits: Limits,
}

/// Validity key for a cached decompile of `entry`: changes whenever any input that can change the unresolved output changes.
///
/// The function's own display name is not part of the key (names resolve at
/// render time); callee names are, because builtin prototypes are looked up
/// by callee name and change argument counts and types.
#[must_use]
pub fn cache_key(content_hash: u64, analysis: &Analysis, entry: u64, inputs: &KeyInputs) -> u64 {
    use xxhash_rust::xxh3::xxh3_64;
    fn put_u64(buf: &mut Vec<u8>, v: u64) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    fn put_len(buf: &mut Vec<u8>, len: usize) {
        put_u64(buf, u64::try_from(len).unwrap_or(u64::MAX));
    }
    fn put_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
        put_len(buf, bytes.len());
        buf.extend_from_slice(bytes);
    }
    let mut buf: Vec<u8> = Vec::new();
    put_u64(&mut buf, content_hash);
    put_u64(&mut buf, crate::engine::analysis::ANALYSIS_REVISION);
    put_u64(&mut buf, entry);
    let func = analysis.functions.get(&entry);
    put_len(&mut buf, func.map_or(0, |f| f.blocks.len()));
    if let Some(func) = func {
        for block in func.blocks.values() {
            put_u64(&mut buf, block.start);
            put_len(&mut buf, block.insns.len());
            for insn in &block.insns {
                put_bytes(&mut buf, &insn.bytes);
            }
        }
    }
    put_len(&mut buf, inputs.callee_names.len());
    for (addr, name) in inputs.callee_names {
        put_u64(&mut buf, *addr);
        match name {
            None => buf.push(0),
            Some(name) => {
                buf.push(1);
                put_bytes(&mut buf, name.as_bytes());
            }
        }
    }
    put_len(&mut buf, inputs.protos.len());
    for (addr, proto) in inputs.protos {
        put_u64(&mut buf, *addr);
        put_bytes(&mut buf, proto.as_bytes());
    }
    for v in [
        inputs.limits.max_insns,
        inputs.limits.max_blocks,
        inputs.limits.max_values,
        inputs.limits.max_struct_iters,
    ] {
        put_len(&mut buf, v);
    }
    xxh3_64(&buf)
}

/// Decompile the function at `entry` in `analysis`, never panicking.
///
/// Returns `None` only when `analysis` has no function at `entry`. The
/// result carries unresolved name tokens; callers run
/// [`Decompiled::resolve_names`] on it.
///
/// `protos(addr)` supplies the known prototype of the function at `addr`
/// (the decompiled function itself and each direct call target), or
/// `Some(Err(..))` for an unparseable override, which is then ignored
/// with a warning.
pub fn decompile_function(
    arch: Arch,
    format: BinaryFormat,
    analysis: &Analysis,
    entry: u64,
    limits: Limits,
    protos: &dyn Fn(u64) -> Option<Result<Proto, String>>,
) -> Option<Decompiled> {
    let func = analysis.functions.get(&entry)?;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        decompile_inner(arch, format, analysis, func, entry, limits, protos)
    }));
    match result {
        Ok(decompiled) => Some(decompiled),
        Err(payload) => {
            let message = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_owned()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic".to_owned()
            };
            Some(Decompiled {
                entry,
                arch: arch_name(arch).to_owned(),
                conv: None,
                status: DecompileStatus::Partial,
                signature: String::new(),
                lines: Vec::new(),
                warnings: vec![format!("internal decompiler error: {message}")],
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spend_within_limit_ok() {
        let limits = Limits {
            max_insns: 10,
            ..DEFAULT_LIMITS
        };
        let mut budget = Budget::new(limits);
        assert_eq!(budget.spend(Stage::Lift, Resource::Insns, 10), Ok(()));
        assert_eq!(budget.used(Resource::Insns), 10);
    }

    #[test]
    fn spend_over_limit_errs() {
        let limits = Limits {
            max_insns: 10,
            ..DEFAULT_LIMITS
        };
        let mut budget = Budget::new(limits);
        assert_eq!(budget.spend(Stage::Lift, Resource::Insns, 10), Ok(()));
        assert_eq!(
            budget.spend(Stage::Lift, Resource::Insns, 1),
            Err(BudgetExceeded {
                stage: Stage::Lift,
                resource: Resource::Insns,
                limit: 10,
            })
        );
    }

    #[test]
    fn resources_are_independent() {
        let limits = Limits {
            max_insns: 10,
            ..DEFAULT_LIMITS
        };
        let mut budget = Budget::new(limits);
        assert_eq!(budget.spend(Stage::Lift, Resource::Insns, 10), Ok(()));
        assert!(budget.spend(Stage::Lift, Resource::Insns, 1).is_err());
        assert_eq!(budget.spend(Stage::Ssa, Resource::Values, 5), Ok(()));
    }

    #[test]
    fn worst_orders() {
        assert_eq!(
            DecompileStatus::Complete.worst(DecompileStatus::Partial),
            DecompileStatus::Partial
        );
        assert_eq!(
            DecompileStatus::Unsupported.worst(DecompileStatus::Complete),
            DecompileStatus::Unsupported
        );
        assert_eq!(
            DecompileStatus::Partial.worst(DecompileStatus::Partial),
            DecompileStatus::Partial
        );
    }

    #[test]
    fn status_serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&DecompileStatus::Partial).unwrap(),
            "\"partial\""
        );
    }

    #[test]
    fn display_text() {
        let exceeded = BudgetExceeded {
            stage: Stage::Lift,
            resource: Resource::Insns,
            limit: 10,
        };
        assert_eq!(
            exceeded.to_string(),
            "decompile budget exceeded at stage lift: insns limit 10"
        );
    }

    #[test]
    fn key_changes() {
        let entry = 0x1000u64;
        let base = || {
            crate::engine::analysis::analyze_raw(&[0x90, 0xC3], entry, Arch::X86_64, Some(entry))
                .expect("analysis")
        };
        let names: Vec<(u64, Option<String>)> = vec![(0x2000, Some("callee".to_string()))];
        let protos: Vec<(u64, String)> = vec![(entry, "int f(int)".to_string())];
        let inputs = KeyInputs {
            callee_names: &names,
            protos: &protos,
            limits: DEFAULT_LIMITS,
        };
        let analysis = base();
        let key = cache_key(42, &analysis, entry, &inputs);
        assert_eq!(key, cache_key(42, &analysis, entry, &inputs));

        let other_names: Vec<(u64, Option<String>)> = vec![(0x2000, Some("other".to_string()))];
        let other_inputs = KeyInputs {
            callee_names: &other_names,
            protos: &protos,
            limits: DEFAULT_LIMITS,
        };
        assert_ne!(key, cache_key(42, &analysis, entry, &other_inputs));

        let other_protos: Vec<(u64, String)> = vec![(entry, "void f(void)".to_string())];
        let proto_inputs = KeyInputs {
            callee_names: &names,
            protos: &other_protos,
            limits: DEFAULT_LIMITS,
        };
        assert_ne!(key, cache_key(42, &analysis, entry, &proto_inputs));

        let limit_inputs = KeyInputs {
            callee_names: &names,
            protos: &protos,
            limits: Limits {
                max_insns: DEFAULT_LIMITS.max_insns + 1,
                ..DEFAULT_LIMITS
            },
        };
        assert_ne!(key, cache_key(42, &analysis, entry, &limit_inputs));

        let mut mutated = base();
        let func = mutated.functions.get_mut(&entry).expect("function");
        let block = func.blocks.values_mut().next().expect("block");
        block.insns[0].bytes[0] = 0x91;
        assert_ne!(key, cache_key(42, &mutated, entry, &inputs));
    }
}
