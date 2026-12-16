//! SSA construction: dominators, phi placement, and renaming.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::arch::Arch;
use crate::engine::decompile::abi::CallConv;
use crate::engine::decompile::func::LiftedFunc;
use crate::engine::decompile::ir::{CallTarget, Expr, LiftedInsn, Stmt, Var};
use crate::engine::decompile::{Budget, BudgetExceeded, Resource, Stage};

/// One basic block in SSA form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaBlock {
    /// Address of the block's first instruction.
    pub start: u64,
    /// Phi statements, and nothing else.
    pub phis: Vec<Stmt>,
    /// Renamed lifted instructions.
    pub insns: Vec<LiftedInsn>,
    /// Successor block starts within the function.
    pub succs: Vec<u64>,
    /// Predecessor block starts, ascending.
    pub preds: Vec<u64>,
}

/// A whole function in SSA form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaFunc {
    /// Architecture the function was lifted as.
    pub arch: Arch,
    /// Function entry address.
    pub entry: u64,
    /// Calling convention assumed for calls and the return value.
    pub conv: CallConv,
    /// SSA blocks keyed by start address.
    pub blocks: BTreeMap<u64, SsaBlock>,
    /// Immediate dominators; the entry has no entry.
    pub idom: BTreeMap<u64, u64>,
    /// SSA vars defined as call clobbers (value unknown after the call).
    pub clobbered: BTreeSet<Var>,
    /// `(address, mnemonic)` of every unlifted instruction.
    pub unlifted: Vec<(u64, String)>,
    /// Human-readable non-fatal notes from earlier stages.
    pub warnings: Vec<String>,
    /// Filled by simplify; empty here.
    pub params: Vec<Var>,
}

/// Base variable of `var`, unwrapping an existing SSA version if present.
fn base_var(var: &Var) -> Var {
    match var {
        Var::Ssa { base, .. } => (**base).clone(),
        other => other.clone(),
    }
}

/// `base` at `version`.
fn ssa_var(base: Var, version: u32) -> Var {
    Var::Ssa {
        base: Box::new(base),
        version,
    }
}

/// Current version of `base` on the renaming stack; 0 is the entry value.
fn current_version(current: &BTreeMap<Var, Vec<u32>>, base: &Var) -> u32 {
    current
        .get(base)
        .and_then(|versions| versions.last())
        .copied()
        .unwrap_or(0)
}

/// Rewrite every variable use in `expr` to its current version.
fn rewrite_expr(expr: &mut Expr, current: &BTreeMap<Var, Vec<u32>>) {
    match expr {
        Expr::Var(var) => {
            let base = base_var(var);
            let version = current_version(current, &base);
            *var = ssa_var(base, version);
        }
        Expr::Const { .. } => {}
        Expr::Load { addr, .. } => rewrite_expr(addr, current),
        Expr::Un { a, .. } | Expr::Ext { a, .. } | Expr::Trunc { a, .. } => {
            rewrite_expr(a, current)
        }
        Expr::Bin { a, b, .. } | Expr::Cmp { a, b, .. } | Expr::FlagsOf { a, b, .. } => {
            rewrite_expr(a, current);
            rewrite_expr(b, current);
        }
        Expr::CondOf { flags, .. } => rewrite_expr(flags, current),
        Expr::Select { cond, t, f, .. } => {
            rewrite_expr(cond, current);
            rewrite_expr(t, current);
            rewrite_expr(f, current);
        }
        Expr::Intrinsic { args, .. } => {
            for arg in args {
                rewrite_expr(arg, current);
            }
        }
    }
}

/// Assign the next version of `base` and push it on the version stack.
fn new_version(
    counters: &mut BTreeMap<Var, u32>,
    current: &mut BTreeMap<Var, Vec<u32>>,
    base: &Var,
    pushed: &mut Vec<Var>,
) -> u32 {
    let next = counters.entry(base.clone()).or_insert(0);
    *next += 1;
    let version = *next;
    current.entry(base.clone()).or_default().push(version);
    pushed.push(base.clone());
    version
}

/// Convert `f` to SSA form under `conv`.
///
/// # Errors
/// [`BudgetExceeded`] when a def or phi creation exceeds the value budget.
pub fn build_ssa(
    f: LiftedFunc,
    conv: CallConv,
    budget: &mut Budget,
) -> Result<SsaFunc, BudgetExceeded> {
    let LiftedFunc {
        arch,
        entry,
        blocks: lifted_blocks,
        unlifted,
        warnings,
    } = f;

    // Reachability: keep only blocks reachable from the entry.
    let mut reachable: BTreeSet<u64> = BTreeSet::new();
    if lifted_blocks.contains_key(&entry) {
        let mut queue = VecDeque::from([entry]);
        reachable.insert(entry);
        while let Some(start) = queue.pop_front() {
            for succ in &lifted_blocks[&start].succs {
                if lifted_blocks.contains_key(succ) && reachable.insert(*succ) {
                    queue.push_back(*succ);
                }
            }
        }
    }

    let succs_of = |blocks: &BTreeMap<u64, crate::engine::decompile::func::LiftedBlock>,
                    start: &u64|
     -> Vec<u64> {
        let mut succs: Vec<u64> = blocks[start]
            .succs
            .iter()
            .copied()
            .filter(|succ| reachable.contains(succ))
            .collect();
        succs.sort_unstable();
        succs.dedup();
        succs
    };

    // Dominators over the reachable CFG.
    let mut idom: BTreeMap<u64, u64> = BTreeMap::new();
    let mut preds: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let succ_map: BTreeMap<u64, Vec<u64>> = reachable
        .iter()
        .map(|start| (*start, succs_of(&lifted_blocks, start)))
        .collect();
    for start in &reachable {
        preds.entry(*start).or_default();
    }
    for (start, succs) in &succ_map {
        for succ in succs {
            preds.entry(*succ).or_default().push(*start);
        }
    }
    for block_preds in preds.values_mut() {
        block_preds.sort_unstable();
        block_preds.dedup();
    }
    if reachable.contains(&entry) {
        let mut graph = petgraph::graphmap::DiGraphMap::<u64, ()>::new();
        for start in &reachable {
            graph.add_node(*start);
        }
        for (start, succs) in &succ_map {
            for succ in succs {
                graph.add_edge(*start, *succ, ());
            }
        }
        let dominators = petgraph::algo::dominators::simple_fast(&graph, entry);
        for start in &reachable {
            if *start != entry
                && let Some(parent) = dominators.immediate_dominator(*start)
            {
                idom.insert(*start, parent);
            }
        }
    }

    // Dominance frontiers (Cooper-Harvey-Kennedy).
    let mut dominance_frontier: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for start in &reachable {
        dominance_frontier.entry(*start).or_default();
    }
    for &block in &reachable {
        let Some(block_preds) = preds.get(&block) else {
            continue;
        };
        if block_preds.len() < 2 && block != entry {
            continue;
        }
        let block_idom = idom.get(&block).copied();
        for &pred in block_preds {
            let mut runner = pred;
            loop {
                if Some(runner) == block_idom {
                    break;
                }
                dominance_frontier.entry(runner).or_default().insert(block);
                if runner == entry {
                    break;
                }
                match idom.get(&runner) {
                    Some(&parent) => runner = parent,
                    None => break,
                }
            }
        }
    }

    // Base vars each block defines.
    let mut defined_in: BTreeMap<Var, Vec<u64>> = BTreeMap::new();
    for start in &reachable {
        let block = &lifted_blocks[start];
        let mut defined_here: BTreeSet<Var> = BTreeSet::new();
        for insn in &block.insns {
            for stmt in &insn.stmts {
                match stmt {
                    Stmt::Assign { dst, .. } => {
                        defined_here.insert(base_var(dst));
                    }
                    Stmt::Call { ret, clobbers, .. } => {
                        if let Some(ret) = ret {
                            defined_here.insert(base_var(ret));
                        }
                        for clobber in clobbers {
                            defined_here.insert(base_var(clobber));
                        }
                    }
                    _ => {}
                }
            }
        }
        for var in defined_here {
            defined_in.entry(var).or_default().push(*start);
        }
    }

    // Phi placement: seed from defining blocks, chase dominance frontiers.
    // The implicit incoming edge needs a distinct phi slot, not a real CFG block.
    let mut initial_edge = u64::MAX;
    while reachable.contains(&initial_edge) {
        initial_edge -= 1;
    }
    let mut phis: BTreeMap<u64, Vec<Stmt>> = BTreeMap::new();
    for start in &reachable {
        phis.insert(*start, Vec::new());
    }
    for (var, defining) in &defined_in {
        let mut worklist: Vec<u64> = defining.clone();
        while let Some(x) = worklist.pop() {
            let Some(frontier) = dominance_frontier.get(&x) else {
                continue;
            };
            for &y in frontier.iter() {
                let block_phis = phis.entry(y).or_default();
                let has_phi = block_phis
                    .iter()
                    .any(|phi| matches!(phi, Stmt::Phi { dst, .. } if base_var(dst) == *var));
                if !has_phi {
                    budget.spend(Stage::Ssa, Resource::Values, 1)?;
                    let mut args: Vec<_> =
                        preds[&y].iter().map(|&pred| (pred, var.clone())).collect();
                    if y == entry {
                        args.push((initial_edge, ssa_var(var.clone(), 0)));
                    }
                    block_phis.push(Stmt::Phi {
                        dst: var.clone(),
                        args,
                    });
                    worklist.push(y);
                }
            }
        }
    }

    // Assemble blocks; phi args start as the base var and are filled below.
    let mut blocks: BTreeMap<u64, SsaBlock> = BTreeMap::new();
    for start in &reachable {
        let lifted = &lifted_blocks[start];
        blocks.insert(
            *start,
            SsaBlock {
                start: *start,
                phis: std::mem::take(phis.get_mut(start).expect("reachable block")),
                insns: lifted.insns.clone(),
                succs: succ_map[start].clone(),
                preds: preds[start].clone(),
            },
        );
    }

    // Dominator tree, children ascending.
    let mut children: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for start in &reachable {
        children.entry(*start).or_default();
    }
    for (&node, &parent) in &idom {
        children.entry(parent).or_default().push(node);
    }
    for child_list in children.values_mut() {
        child_list.sort_unstable();
    }

    // Renaming DFS over the dominator tree, iterative so deep trees
    // cannot overflow the call stack.
    enum Work {
        Enter(u64),
        Exit(Vec<Var>),
    }
    let mut counters: BTreeMap<Var, u32> = BTreeMap::new();
    let mut current: BTreeMap<Var, Vec<u32>> = BTreeMap::new();
    let mut clobbered: BTreeSet<Var> = BTreeSet::new();
    let mut snapshots: BTreeMap<u64, BTreeMap<Var, u32>> = BTreeMap::new();
    let mut stack: Vec<Work> = Vec::new();
    if reachable.contains(&entry) {
        stack.push(Work::Enter(entry));
    }
    while let Some(work) = stack.pop() {
        match work {
            Work::Exit(pushed) => {
                for var in pushed.iter().rev() {
                    if let Some(versions) = current.get_mut(var) {
                        versions.pop();
                        if versions.is_empty() {
                            current.remove(var);
                        }
                    }
                }
            }
            Work::Enter(start) => {
                let mut pushed: Vec<Var> = Vec::new();
                let succs = blocks[&start].succs.clone();
                {
                    let block = blocks.get_mut(&start).expect("reachable block");
                    for phi in &mut block.phis {
                        if let Stmt::Phi { dst, .. } = phi {
                            let base = base_var(dst);
                            let version =
                                new_version(&mut counters, &mut current, &base, &mut pushed);
                            *dst = ssa_var(base, version);
                        }
                    }
                    for insn in &mut block.insns {
                        for stmt in &mut insn.stmts {
                            match stmt {
                                Stmt::Assign { dst, src } => {
                                    rewrite_expr(src, &current);
                                    budget.spend(Stage::Ssa, Resource::Values, 1)?;
                                    let base = base_var(dst);
                                    let version = new_version(
                                        &mut counters,
                                        &mut current,
                                        &base,
                                        &mut pushed,
                                    );
                                    *dst = ssa_var(base, version);
                                }
                                Stmt::Store { addr, value, .. } => {
                                    rewrite_expr(addr, &current);
                                    rewrite_expr(value, &current);
                                }
                                Stmt::Call {
                                    target,
                                    args,
                                    ret,
                                    clobbers,
                                } => {
                                    if let CallTarget::Indirect(expr) = target {
                                        rewrite_expr(expr, &current);
                                    }
                                    for arg in args {
                                        rewrite_expr(arg, &current);
                                    }
                                    if let Some(ret_var) = ret {
                                        budget.spend(Stage::Ssa, Resource::Values, 1)?;
                                        let base = base_var(ret_var);
                                        let version = new_version(
                                            &mut counters,
                                            &mut current,
                                            &base,
                                            &mut pushed,
                                        );
                                        *ret_var = ssa_var(base, version);
                                    }
                                    for clobber in clobbers.iter_mut() {
                                        budget.spend(Stage::Ssa, Resource::Values, 1)?;
                                        let base = base_var(clobber);
                                        let version = new_version(
                                            &mut counters,
                                            &mut current,
                                            &base,
                                            &mut pushed,
                                        );
                                        *clobber = ssa_var(base, version);
                                        clobbered.insert(clobber.clone());
                                    }
                                }
                                Stmt::CBranch { cond, .. } => {
                                    rewrite_expr(cond, &current);
                                }
                                Stmt::IndirectJump { addr } => {
                                    rewrite_expr(addr, &current);
                                }
                                Stmt::Return { value } => match value {
                                    Some(expr) => rewrite_expr(expr, &current),
                                    None => {
                                        let base = Var::reg(conv.ret_reg(), conv.reg_bits());
                                        let version = current_version(&current, &base);
                                        *value = Some(Expr::Var(ssa_var(base, version)));
                                    }
                                },
                                Stmt::Branch { .. } | Stmt::Phi { .. } | Stmt::Unlifted { .. } => {}
                            }
                        }
                    }
                }

                // Snapshot end-of-block versions, then fill successors' phi
                // slots for this block.
                let snapshot: BTreeMap<Var, u32> = current
                    .iter()
                    .filter_map(|(var, versions)| {
                        versions.last().map(|&version| (var.clone(), version))
                    })
                    .collect();
                snapshots.insert(start, snapshot);
                for succ in &succs {
                    if let Some(succ_block) = blocks.get_mut(succ) {
                        for phi in &mut succ_block.phis {
                            if let Stmt::Phi { args, .. } = phi {
                                for (pred, var) in args.iter_mut() {
                                    if *pred == start {
                                        let base = base_var(var);
                                        let version = current_version(&current, &base);
                                        *var = ssa_var(base, version);
                                    }
                                }
                            }
                        }
                    }
                }

                stack.push(Work::Exit(pushed));
                if let Some(child_list) = children.get(&start) {
                    for &child in child_list.iter().rev() {
                        stack.push(Work::Enter(child));
                    }
                }
            }
        }
    }

    // A predecessor visited after its successor in dominator order has
    // not filled its slot yet; fill any such slot from its snapshot.
    for block in blocks.values_mut() {
        for phi in &mut block.phis {
            if let Stmt::Phi { args, .. } = phi {
                for (pred, var) in args.iter_mut() {
                    if !matches!(var, Var::Ssa { .. }) {
                        let base = base_var(var);
                        let version = snapshots
                            .get(pred)
                            .and_then(|snapshot| snapshot.get(&base))
                            .copied()
                            .unwrap_or(0);
                        *var = ssa_var(base, version);
                    }
                }
            }
        }
    }

    Ok(SsaFunc {
        arch,
        entry,
        conv,
        blocks,
        idom,
        clobbered,
        unlifted,
        warnings,
        params: Vec::new(),
    })
}
