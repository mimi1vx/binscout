use super::MAX_NORETURN_ROUNDS;
use super::graph::{BasicBlock, Function};
use super::walk::function_owner;
use crate::arch::Arch;
use crate::decode::disasm::{ControlFlow, Insn, control_flow};
use std::collections::{BTreeMap, BTreeSet};

/// Control-flow effect of one instruction, from its M3 lift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Flow {
    Seq,
    Branch { target: Option<u64> },
    CBranch { target: Option<u64> },
    Call { target: Option<u64> },
    Ret,
}

impl Flow {
    pub(super) fn ends_block(self) -> bool {
        !matches!(self, Self::Seq)
    }
}

/// Control-flow effect of one instruction, without lifting (see
/// [`crate::decode::disasm::control_flow`]). Matches the decode-layer classifier
/// restricted to the control ops;
/// hot paths call this instead of lifting per instruction to skip the
/// IR allocation and the full mnemonic-table walk.
pub(super) fn flow_of(arch: Arch, insn: &Insn) -> Flow {
    match control_flow(arch, insn) {
        Some(ControlFlow::Branch(target)) => Flow::Branch { target },
        Some(ControlFlow::CBranch(target)) => Flow::CBranch { target },
        Some(ControlFlow::Call(target)) => Flow::Call { target },
        Some(ControlFlow::Return) => Flow::Ret,
        _ => Flow::Seq,
    }
}

/// Control instruction of `block`: the last row, except on MIPS32 where a
/// block ends with its branch's delay slot (see Pass B), so the branch —
/// second-to-last — carries the control flow. A trailing sequential row
/// that is not a delay slot has a sequential predecessor as well, so the
/// fallback reads the same flow there.
pub(super) fn block_control(arch: Arch, block: &BasicBlock) -> Option<&Insn> {
    let last = block.insns.last()?;
    if arch == Arch::Mips32 && block.insns.len() >= 2 && control_flow(arch, last).is_none() {
        block.insns.get(block.insns.len() - 2)
    } else {
        Some(last)
    }
}

/// Whether `name` is a known-noreturn import: `exit`, `abort`, `_exit`,
/// `__assert_fail`, `__stack_chk_fail`, `ExitProcess`, and similar across
/// glibc, msvcrt, kernel32, and libSystem.
///
/// Exact names only, plus one stripped leading underscore for the Mach-O
/// `_`-prefix convention (`_exit` calls `exit`, `___stack_chk_fail` calls
/// `__stack_chk_fail`). Substrings never match: `myexit` is not `exit`.
pub(super) fn is_noreturn_import(name: &str) -> bool {
    const NORETURN: &[&str] = &[
        "exit",
        "_exit",
        "_Exit",
        "abort",
        "quick_exit",
        "longjmp",
        "siglongjmp",
        "pthread_exit",
        "exit_group",
        "__assert_fail",
        "__assert_rtn",
        "__stack_chk_fail",
        "__fortify_fail",
        "_Unwind_Resume",
        "__cxa_throw",
        "__cxa_rethrow",
        "ExitProcess",
        "ExitThread",
        "TerminateProcess",
        "TerminateThread",
        "FatalExit",
        "os_fatal",
    ];
    if NORETURN.contains(&name) {
        return true;
    }
    name.strip_prefix('_')
        .is_some_and(|rest| NORETURN.contains(&rest))
}

/// Noreturn plan: which functions never return, which call fall-throughs
/// to cut, and which blocks those cuts orphan (see [`plan_noreturn`]).
pub(super) struct NoreturnPlan {
    /// Entries with no return-reachable exit.
    pub(super) noreturn: BTreeSet<u64>,
    /// `(func, block)` call sites whose fall-through edge is cut.
    pub(super) cuts: BTreeSet<(u64, u64)>,
    /// `(func, block)` pairs that become unreachable after the cuts.
    pub(super) prune: Vec<(u64, u64)>,
}

/// Shared context for [`end_facts`]: the noreturn set under
/// consideration plus the maps that resolve exits.
struct EndCtx<'a> {
    noreturn: &'a BTreeSet<u64>,
    owner: &'a dyn Fn(u64) -> Option<u64>,
    code: &'a BTreeSet<u64>,
    apply_cuts: bool,
}

/// Successors of one block end under a noreturn set.
///
/// `blocks` is the containing function's block map; `last` is its last
/// instruction ending at `end` with `flow`. Returns `(succs, cut,
/// poison)`: `succs` holds the in-function block starts control may
/// reach next; `cut` marks a call whose fall-through is severed (its
/// target never returns); `poison` marks a possible return or an exit
/// through unknown code (a `Return`, an unresolved jump, a truncated
/// path, or a jump out to a function that may return).
///
/// Unknown exits poison rather than diverge: only positive evidence (a
/// noreturn call or a tail jump to a noreturn function) ends a path
/// silently. `apply_cuts` selects the cut graph (`true`) or the uncut
/// graph (`false`, for delta pruning); poison is reported either way.
fn end_facts(
    blocks: &BTreeMap<u64, BasicBlock>,
    last: &Insn,
    end: u64,
    flow: Flow,
    ctx: &EndCtx,
) -> (Vec<u64>, bool, bool) {
    match flow {
        Flow::Ret => (Vec::new(), false, true),
        Flow::Seq => {
            if blocks.contains_key(&end) {
                (vec![end], false, false)
            } else {
                (Vec::new(), false, true)
            }
        }
        Flow::Branch { target: None } => (Vec::new(), false, true),
        Flow::Branch { target: Some(t) } => {
            if blocks.contains_key(&t) {
                (vec![t], false, false)
            } else if ctx.code.contains(&t)
                && (ctx.owner)(t).is_some_and(|g| ctx.noreturn.contains(&g))
            {
                (Vec::new(), false, false)
            } else {
                (Vec::new(), false, true)
            }
        }
        Flow::CBranch { target } => {
            let mut succs = Vec::new();
            let mut poison = false;
            match target {
                Some(t) if blocks.contains_key(&t) => succs.push(t),
                Some(t)
                    if ctx.code.contains(&t)
                        && (ctx.owner)(t).is_some_and(|g| ctx.noreturn.contains(&g)) => {}
                _ => poison = true,
            }
            if blocks.contains_key(&end) {
                succs.push(end);
            } else {
                poison = true;
            }
            (succs, false, poison)
        }
        Flow::Call { target } => {
            let import_nr = last.import.as_deref().is_some_and(is_noreturn_import);
            let callee = target.filter(|t| ctx.code.contains(t)).and_then(ctx.owner);
            let cut = import_nr || callee.is_some_and(|g| ctx.noreturn.contains(&g));
            if cut && ctx.apply_cuts {
                (Vec::new(), true, false)
            } else if blocks.contains_key(&end) {
                (vec![end], cut, false)
            } else {
                (Vec::new(), cut, true)
            }
        }
    }
}

/// Blocks reachable from the entry over `func`'s blocks, following
/// [`end_facts`] successors plus `inferred` edges with or without
/// noreturn cuts, and whether any reached block end poisons (a possible
/// return or unknown exit; pruning ignores the flag).
fn walk_function(
    func: &Function,
    flows: &BTreeMap<(u64, u64), Flow>,
    inferred: &BTreeMap<u64, Vec<u64>>,
    noreturn: &BTreeSet<u64>,
    owner: &dyn Fn(u64) -> Option<u64>,
    code: &BTreeSet<u64>,
    apply_cuts: bool,
) -> (BTreeSet<u64>, bool) {
    let ctx = EndCtx {
        noreturn,
        owner,
        code,
        apply_cuts,
    };
    let mut seen = BTreeSet::new();
    let mut poison = false;
    let mut stack = vec![func.entry];
    while let Some(b) = stack.pop() {
        if !seen.insert(b) {
            continue;
        }
        let Some(block) = func.blocks.get(&b) else {
            continue;
        };
        let Some(last) = block.insns.last() else {
            continue;
        };
        let flow = flows[&(func.entry, b)];
        let (mut succs, _cut, poisoned) = end_facts(&func.blocks, last, block.end(), flow, &ctx);
        poison |= poisoned;
        if let Some(extra) = inferred.get(&b) {
            succs.extend(extra.iter().copied());
        }
        stack.extend(succs.into_iter().filter(|s| !seen.contains(s)));
    }
    (seen, poison)
}

/// Inferred block edges per function: entry to `from_block` to targets.
///
/// Shared by the solver and pruning so both follow the same
/// same-function resolutions.
fn inferred_map(functions: &BTreeMap<u64, Function>) -> BTreeMap<u64, BTreeMap<u64, Vec<u64>>> {
    let mut map: BTreeMap<u64, BTreeMap<u64, Vec<u64>>> = BTreeMap::new();
    for (e, f) in functions {
        for (a, b) in f.inferred_edges() {
            map.entry(*e).or_default().entry(a).or_default().push(b);
        }
    }
    map
}

/// The noreturn fixpoint shared by [`plan_noreturn`] and
/// [`noreturn_verdicts`]: the seeded import-stub entries plus every
/// function no path from whose entry reaches a return or an unknown
/// exit (every terminating path instead ends in a call to a noreturn
/// target or a tail jump to one). Direct callers and tail jumps
/// propagate to a fixpoint bounded by [`MAX_NORETURN_ROUNDS`]; anything
/// unproven stays returning.
fn solve_noreturn(
    functions: &BTreeMap<u64, Function>,
    flows: &BTreeMap<(u64, u64), Flow>,
    seeds: &BTreeSet<u64>,
    entries: &[u64],
    code: &BTreeSet<u64>,
    inferred: &BTreeMap<u64, BTreeMap<u64, Vec<u64>>>,
) -> BTreeSet<u64> {
    let owner = |va: u64| function_owner(entries, va);
    // Reverse callgraph for dirty propagation: callee to callers. Only
    // direct-target calls matter here; import-noreturn sites are static.
    let mut callers: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for (e, f) in functions {
        for (b, block) in &f.blocks {
            if !matches!(flows[&(*e, *b)], Flow::Call { .. }) {
                continue;
            }
            let target = block.insns.last().and_then(|i| i.branch_target);
            if let Some(t) = target.filter(|t| code.contains(t))
                && let Some(g) = owner(t)
            {
                callers.entry(g).or_default().insert(*e);
            }
        }
    }
    let mut noreturn: BTreeSet<u64> = seeds
        .iter()
        .copied()
        .filter(|e| functions.contains_key(e))
        .collect();
    let mut dirty: BTreeSet<u64> = functions.keys().copied().collect();
    for _ in 0..MAX_NORETURN_ROUNDS {
        let mut fresh = Vec::new();
        for &e in &dirty {
            if noreturn.contains(&e) {
                continue;
            }
            let f = &functions[&e];
            let empty: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            let inf = inferred.get(&e).unwrap_or(&empty);
            let (_, poison) = walk_function(f, flows, inf, &noreturn, &owner, code, true);
            if !poison {
                fresh.push(e);
            }
        }
        if fresh.is_empty() {
            break;
        }
        dirty.clear();
        for e in fresh {
            noreturn.insert(e);
            if let Some(cs) = callers.get(&e) {
                dirty.extend(cs.iter().copied());
            }
        }
    }
    noreturn
}

/// Noreturn verdicts only: the fixpoint set, with no cut or pruning
/// walks. Persisted rebuilds run this over graphs that already exclude
/// cut fall-throughs and pruned blocks, so the verdicts reproduce a
/// fresh analysis without re-deriving its pruning decisions.
pub(super) fn noreturn_verdicts(
    functions: &BTreeMap<u64, Function>,
    flows: &BTreeMap<(u64, u64), Flow>,
    seeds: &BTreeSet<u64>,
) -> BTreeSet<u64> {
    let entries: Vec<u64> = functions.keys().copied().collect();
    let code: BTreeSet<u64> = functions
        .values()
        .flat_map(|f| f.blocks.keys().copied())
        .collect();
    let inferred = inferred_map(functions);
    solve_noreturn(functions, flows, seeds, &entries, &code, &inferred)
}

/// Find functions that never return, the call fall-throughs to cut, and
/// the blocks reachable only without those cuts.
///
/// A cut is only ever added on positive evidence (see
/// [`solve_noreturn`]). `flows` carries each block's end flow (stored
/// walker flows in fresh analysis), and verdicts only consult
/// cut-graph-reachable blocks, so pruning only drops blocks no
/// cut-graph path reaches.
///
/// Pruning uses the original entry list, which can include entries removed
/// from `functions` because they had no blocks. Inference uses surviving entries.
pub(super) fn plan_noreturn(
    functions: &BTreeMap<u64, Function>,
    flows: &BTreeMap<(u64, u64), Flow>,
    seeds: &BTreeSet<u64>,
    prune_owner: &dyn Fn(u64) -> Option<u64>,
) -> NoreturnPlan {
    let entries: Vec<u64> = functions.keys().copied().collect();
    let owner = |va: u64| function_owner(&entries, va);
    let code: BTreeSet<u64> = functions
        .values()
        .flat_map(|f| f.blocks.keys().copied())
        .collect();
    let inferred = inferred_map(functions);
    let noreturn = solve_noreturn(functions, flows, seeds, &entries, &code, &inferred);
    let ctx = EndCtx {
        noreturn: &noreturn,
        owner: &owner,
        code: &code,
        apply_cuts: true,
    };
    let mut cuts = BTreeSet::new();
    for (e, f) in functions {
        for (b, block) in &f.blocks {
            let Some(last) = block.insns.last() else {
                continue;
            };
            let (_, cut, _) = end_facts(&f.blocks, last, block.end(), flows[&(*e, *b)], &ctx);
            if cut {
                cuts.insert((*e, *b));
            }
        }
    }
    // Solver rounds skip proven functions, so recompute reachability with the final verdicts.
    let empty: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut prune = Vec::new();
    for (entry, f) in functions {
        let inf = inferred.get(entry).unwrap_or(&empty);
        let (uncut, _) = walk_function(f, flows, inf, &noreturn, prune_owner, &code, false);
        let (cut, _) = walk_function(f, flows, inf, &noreturn, prune_owner, &code, true);
        prune.extend(uncut.difference(&cut).map(|b| (*entry, *b)));
    }
    NoreturnPlan {
        noreturn,
        cuts,
        prune,
    }
}
