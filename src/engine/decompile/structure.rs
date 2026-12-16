//! Control-flow structuring: recover if/else, while, do-while, &&/||, and
//! break/continue from the SSA CFG, falling back to goto where the flow is
//! irreducible.

use std::collections::{BTreeMap, BTreeSet};

use crate::engine::decompile::ir::{BinOp, Expr, Stmt, UnOp};
use crate::engine::decompile::ssa::SsaFunc;
use crate::engine::decompile::{Budget, BudgetExceeded, Resource, Stage};

/// Virtual exit block used for post-dominators.
const EXIT: u64 = u64::MAX;

/// One structured region of a function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// Non-terminator statements of one block (its terminator is consumed by the structure).
    Block(u64),
    /// A sequence of nodes in execution order.
    Seq(Vec<Node>),
    /// Conditional, optionally with an else branch.
    If {
        /// Condition expression.
        cond: Expr,
        /// Taken branch.
        then: Box<Node>,
        /// Else branch, if any.
        els: Option<Box<Node>>,
        /// Address of the controlling conditional terminator.
        addr: u64,
    },
    /// Loop tested before its body.
    While {
        /// Condition expression.
        cond: Expr,
        /// Loop body.
        body: Box<Node>,
        /// Address of the controlling terminator.
        addr: u64,
    },
    /// Loop tested after its body.
    DoWhile {
        /// Loop body.
        body: Box<Node>,
        /// Condition expression.
        cond: Expr,
        /// Address of the controlling terminator.
        addr: u64,
    },
    /// Infinite loop (`while (1)`).
    Loop {
        /// Loop body.
        body: Box<Node>,
        /// Address of the controlling terminator.
        addr: u64,
    },
    /// Exit the innermost loop.
    Break,
    /// Restart the innermost loop.
    Continue,
    /// Jump to a labelled block.
    Goto(u64),
    /// Label in front of a block.
    Label(u64),
    /// A terminator that stays as-is (Return, IndirectJump, Branch handled elsewhere).
    Term(u64),
}

/// A natural loop found in the CFG.
#[derive(Debug, Clone)]
struct LoopInfo {
    header: u64,
    body: BTreeSet<u64>,
    latches: BTreeSet<u64>,
    follow: Option<u64>,
}

/// How a loop is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopKind {
    While,
    DoWhile,
    Loop,
}

/// Innermost-loop context while structuring a loop body.
#[derive(Debug, Clone)]
struct LoopCtx {
    info: LoopInfo,
    kind: LoopKind,
    latch: Option<u64>,
}

/// Negate a boolean expression, inverting comparisons in place when possible.
fn negate(expr: Expr) -> Expr {
    match expr {
        Expr::Cmp { cc, a, b } => Expr::Cmp {
            cc: cc.negate(),
            a,
            b,
        },
        Expr::CondOf { cc, flags } => Expr::CondOf {
            cc: cc.negate(),
            flags,
        },
        Expr::Un {
            op: UnOp::LNot, a, ..
        } => *a,
        Expr::Const { value, bits } => Expr::c(u64::from(value == 0), bits),
        other => Expr::Un {
            op: UnOp::LNot,
            a: Box::new(other),
            bits: 1,
        },
    }
}

/// Condition oriented so it holds exactly when control goes to `target`.
fn orient(cond: Expr, taken: u64, target: u64) -> Expr {
    if taken == target { cond } else { negate(cond) }
}

/// Sequence children of `node`, or the node itself as a single child.
fn seq_children(node: Node) -> Vec<Node> {
    match node {
        Node::Seq(children) => children,
        other => vec![other],
    }
}

/// Last control statement of `block` and its instruction address, if any.
fn terminator(block: &crate::engine::decompile::ssa::SsaBlock) -> Option<(Stmt, u64)> {
    let insn = block.insns.last()?;
    let stmt = insn.stmts.last()?;
    match stmt {
        Stmt::Branch { .. }
        | Stmt::CBranch { .. }
        | Stmt::Return { .. }
        | Stmt::IndirectJump { .. } => Some((stmt.clone(), insn.addr)),
        _ => None,
    }
}

/// Recursive structuring state.
struct Structurer<'a> {
    f: &'a SsaFunc,
    budget: &'a mut Budget,
    ipdom: BTreeMap<u64, u64>,
    loops: BTreeMap<u64, LoopInfo>,
    emitted: BTreeSet<u64>,
    built_loops: BTreeSet<u64>,
    labeled: BTreeSet<u64>,
    warned_irreducible: BTreeSet<u64>,
    warned_multi_exit: BTreeSet<u64>,
    warnings: Vec<String>,
}

impl<'a> Structurer<'a> {
    fn new(f: &'a SsaFunc, budget: &'a mut Budget) -> Self {
        // Post-dominators: run dominators on the reversed CFG from a virtual
        // exit reachable from every block with no successors.
        let mut ipdom: BTreeMap<u64, u64> = BTreeMap::new();
        {
            let mut graph = petgraph::graphmap::DiGraphMap::<u64, ()>::new();
            graph.add_node(EXIT);
            for start in f.blocks.keys() {
                graph.add_node(*start);
            }
            for (start, block) in &f.blocks {
                if block.succs.is_empty() {
                    graph.add_edge(EXIT, *start, ());
                }
                for succ in &block.succs {
                    if f.blocks.contains_key(succ) {
                        graph.add_edge(*succ, *start, ());
                    }
                }
            }
            let dominators = petgraph::algo::dominators::simple_fast(&graph, EXIT);
            for start in f.blocks.keys() {
                ipdom.insert(
                    *start,
                    dominators.immediate_dominator(*start).unwrap_or(EXIT),
                );
            }
            ipdom.insert(EXIT, EXIT);
        }

        let mut s = Structurer {
            f,
            budget,
            ipdom,
            loops: BTreeMap::new(),
            emitted: BTreeSet::new(),
            built_loops: BTreeSet::new(),
            labeled: BTreeSet::new(),
            warned_irreducible: BTreeSet::new(),
            warned_multi_exit: BTreeSet::new(),
            warnings: Vec::new(),
        };
        s.find_loops();
        s
    }

    /// True when `a` dominates `b` (walking idom links from `b`).
    fn dominates(&self, a: u64, b: u64) -> bool {
        let mut cur = b;
        loop {
            if cur == a {
                return true;
            }
            match self.f.idom.get(&cur) {
                Some(&parent) => cur = parent,
                None => return false,
            }
        }
    }

    /// True when `a` post-dominates `b`.
    fn postdominates(&self, a: u64, b: u64) -> bool {
        let mut cur = b;
        loop {
            if cur == a {
                return true;
            }
            if cur == EXIT {
                return false;
            }
            cur = self.ipdom.get(&cur).copied().unwrap_or(EXIT);
        }
    }

    fn find_loops(&mut self) {
        // Back edges: successor dominates its predecessor.
        let mut latches: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        for (pred, block) in &self.f.blocks {
            for succ in &block.succs {
                if self.f.blocks.contains_key(succ) && self.dominates(*succ, *pred) {
                    latches.entry(*succ).or_default().insert(*pred);
                }
            }
        }
        for (header, header_latches) in latches {
            // Natural loop: header plus blocks reaching a latch without
            // passing through the header.
            let mut body: BTreeSet<u64> = BTreeSet::from([header]);
            let mut stack: Vec<u64> = header_latches.iter().copied().collect();
            while let Some(x) = stack.pop() {
                if body.insert(x) && x != header {
                    for pred in &self.f.blocks[&x].preds {
                        stack.push(*pred);
                    }
                }
            }
            let mut exits: BTreeSet<u64> = BTreeSet::new();
            for start in &body {
                for succ in &self.f.blocks[start].succs {
                    if !body.contains(succ) && self.f.blocks.contains_key(succ) {
                        exits.insert(*succ);
                    }
                }
            }
            // Prefer the smallest exit that post-dominates the header.
            let follow = exits
                .iter()
                .copied()
                .filter(|exit| self.postdominates(*exit, header))
                .min()
                .or_else(|| exits.iter().copied().min());
            self.loops.insert(
                header,
                LoopInfo {
                    header,
                    body,
                    latches: header_latches,
                    follow,
                },
            );
        }
    }

    fn warn_irreducible(&mut self, target: u64) {
        if self.warned_irreducible.insert(target) {
            self.warnings.push(format!(
                "irreducible control flow at {target:#x}: goto emitted"
            ));
        }
    }

    fn warn_multi_exit(&mut self, header: u64) {
        if self.warned_multi_exit.insert(header) {
            self.warnings
                .push(format!("multi-exit loop at {header:#x}: goto emitted"));
        }
    }

    /// A goto node to `target`, labelling the target and warning once.
    fn goto_node(&mut self, target: u64) -> Node {
        self.labeled.insert(target);
        self.warn_irreducible(target);
        Node::Goto(target)
    }

    /// A multi-exit goto out of the loop headed at `header`.
    fn multi_exit_node(&mut self, header: u64, target: u64) -> Node {
        self.labeled.insert(target);
        self.warn_multi_exit(header);
        Node::Goto(target)
    }

    fn push_block(&mut self, nodes: &mut Vec<Node>, addr: u64) {
        if self.emitted.insert(addr) {
            nodes.push(Node::Block(addr));
        }
    }

    /// `(cond, taken, fallthrough)` when `addr` holds only a CBranch.
    fn pure_cbranch(&self, addr: u64) -> Option<(Expr, u64, u64)> {
        let block = self.f.blocks.get(&addr)?;
        if !block.phis.is_empty() {
            return None;
        }
        let mut stmts = block.insns.iter().flat_map(|insn| &insn.stmts);
        let first = stmts.next()?;
        if stmts.next().is_some() {
            return None;
        }
        match first {
            Stmt::CBranch {
                cond,
                taken,
                fallthrough,
            } => Some((cond.clone(), *taken, *fallthrough)),
            _ => None,
        }
    }

    /// Region reached by an edge to `target` within a conditional whose
    /// follow (join) block is `follow`.
    fn region_for(
        &mut self,
        target: u64,
        follow: u64,
        stop: &BTreeSet<u64>,
        stack: &[LoopCtx],
    ) -> Result<Node, BudgetExceeded> {
        if target == EXIT {
            return Ok(Node::Seq(Vec::new()));
        }
        if let Some(ctx) = stack.last() {
            if ctx.info.follow == Some(target) {
                return Ok(Node::Break);
            }
            if target == ctx.info.header {
                return Ok(Node::Continue);
            }
        }
        if target == follow {
            return Ok(Node::Seq(Vec::new()));
        }
        if let Some(ctx) = stack.last()
            && !ctx.info.body.contains(&target)
        {
            // An exit other than the loop follow stays a goto.
            let header = ctx.info.header;
            return Ok(self.multi_exit_node(header, target));
        }
        if stop.contains(&target) {
            return Ok(Node::Seq(Vec::new()));
        }
        if let Some(ctx) = stack.last()
            && stack[..stack.len().saturating_sub(1)]
                .iter()
                .any(|c| c.info.follow == Some(target) || c.info.header == target)
        {
            let header = ctx.info.header;
            return Ok(self.multi_exit_node(header, target));
        }
        let mut new_stop = stop.clone();
        new_stop.insert(follow);
        self.build_seq(target, &new_stop, stack)
    }

    /// Absorb single-CBranch regions into `&&`/`||` conditions. Each absorbed
    /// block must have the absorbing block as its only predecessor, so no
    /// other edge can reach it past the merged test.
    fn absorb(
        &mut self,
        cur: u64,
        cond: Expr,
        taken: u64,
        fallthrough: u64,
        follow: u64,
    ) -> Result<(Expr, u64, u64), BudgetExceeded> {
        let mut merged = cond;
        let mut then_start = taken;
        let mut else_start = fallthrough;
        let mut then_absorber = cur;
        let mut else_absorber = cur;
        loop {
            let mut absorbed = false;
            // Then-region is a lone CBranch: fold it in with &&.
            if then_start != follow
                && then_start != EXIT
                && !self.emitted.contains(&then_start)
                && !self.loops.contains_key(&then_start)
                && self.f.blocks[&then_start].preds == [then_absorber]
                && let Some((c2, t2, f2)) = self.pure_cbranch(then_start)
            {
                let other = if f2 == else_start && t2 != else_start {
                    Some(t2)
                } else if t2 == else_start && f2 != else_start {
                    Some(f2)
                } else {
                    None
                };
                if let Some(other) = other {
                    self.budget
                        .spend(Stage::Structure, Resource::StructIters, 1)?;
                    let oriented = orient(c2, t2, other);
                    merged = Expr::Bin {
                        op: BinOp::LAnd,
                        a: Box::new(merged),
                        b: Box::new(oriented),
                        bits: 1,
                    };
                    self.emitted.insert(then_start);
                    then_absorber = then_start;
                    then_start = other;
                    absorbed = true;
                }
            }
            if absorbed {
                continue;
            }
            // Else-region is a lone CBranch: fold it in with ||.
            if else_start != follow
                && else_start != EXIT
                && else_start != then_start
                && !self.emitted.contains(&else_start)
                && !self.loops.contains_key(&else_start)
                && self.f.blocks[&else_start].preds == [else_absorber]
                && let Some((c2, t2, f2)) = self.pure_cbranch(else_start)
            {
                // The absorbed test holds exactly on its edge to the
                // then-region; the else-region becomes its other target.
                let pair = if t2 == then_start && f2 != then_start {
                    Some((f2, t2))
                } else if f2 == then_start && t2 != then_start {
                    Some((t2, f2))
                } else {
                    None
                };
                if let Some((other, matched)) = pair {
                    self.budget
                        .spend(Stage::Structure, Resource::StructIters, 1)?;
                    let oriented = orient(c2, t2, matched);
                    merged = Expr::Bin {
                        op: BinOp::LOr,
                        a: Box::new(merged),
                        b: Box::new(oriented),
                        bits: 1,
                    };
                    self.emitted.insert(else_start);
                    else_absorber = else_start;
                    else_start = other;
                    absorbed = true;
                }
            }
            if !absorbed {
                break;
            }
        }
        Ok((merged, then_start, else_start))
    }

    /// Build the If node for a CBranch at `cur`.
    #[allow(
        clippy::too_many_arguments,
        reason = "the branch edges, their join, and the region context are all load-bearing"
    )]
    fn build_if(
        &mut self,
        cur: u64,
        cond: &Expr,
        taken: u64,
        fallthrough: u64,
        follow: u64,
        addr: u64,
        stop: &BTreeSet<u64>,
        stack: &[LoopCtx],
    ) -> Result<Node, BudgetExceeded> {
        self.budget
            .spend(Stage::Structure, Resource::StructIters, 1)?;
        let (cond, then_start, else_start) =
            self.absorb(cur, cond.clone(), taken, fallthrough, follow)?;
        if else_start == follow {
            let then = self.region_for(then_start, follow, stop, stack)?;
            Ok(Node::If {
                cond,
                then: Box::new(then),
                els: None,
                addr,
            })
        } else if then_start == follow {
            let then = self.region_for(else_start, follow, stop, stack)?;
            Ok(Node::If {
                cond: negate(cond),
                then: Box::new(then),
                els: None,
                addr,
            })
        } else {
            let then = self.region_for(then_start, follow, stop, stack)?;
            let els = self.region_for(else_start, follow, stop, stack)?;
            Ok(Node::If {
                cond,
                then: Box::new(then),
                els: Some(Box::new(els)),
                addr,
            })
        }
    }

    /// Classify a loop and extract its test, when it has one.
    fn classify(&self, info: &LoopInfo) -> (LoopKind, Expr, u64) {
        let header_block = &self.f.blocks[&info.header];
        let header_term = terminator(header_block);
        let fallback_addr = header_term
            .as_ref()
            .map(|(_, addr)| *addr)
            .unwrap_or(info.header);
        // A test at the head with the body on one side and the follow on the
        // other. A self-edge at the head is a latch, not a body entry, so it
        // falls through to the do-while check below.
        if let Some((
            Stmt::CBranch {
                cond,
                taken,
                fallthrough,
            },
            addr,
        )) = &header_term
        {
            let taken_in = info.body.contains(taken) && *taken != info.header;
            let fall_in = info.body.contains(fallthrough) && *fallthrough != info.header;
            if taken_in && info.follow == Some(*fallthrough) {
                return (LoopKind::While, cond.clone(), *addr);
            }
            if fall_in && info.follow == Some(*taken) {
                return (LoopKind::While, negate(cond.clone()), *addr);
            }
        }
        if info.latches.len() == 1 {
            let latch = *info.latches.iter().next().expect("one latch");
            if let Some((
                Stmt::CBranch {
                    cond,
                    taken,
                    fallthrough,
                },
                addr,
            )) = terminator(&self.f.blocks[&latch])
            {
                let to_header = |t: u64| t == info.header;
                if (to_header(taken) && info.follow == Some(fallthrough))
                    || (to_header(fallthrough) && info.follow == Some(taken))
                {
                    let cond = orient(cond, taken, info.header);
                    return (LoopKind::DoWhile, cond, addr);
                }
            }
        }
        (LoopKind::Loop, Expr::c(1, 1), fallback_addr)
    }

    /// Build the structured node for the loop headed at `info.header`.
    fn build_loop(
        &mut self,
        info: &LoopInfo,
        stop: &BTreeSet<u64>,
        stack: &[LoopCtx],
    ) -> Result<Node, BudgetExceeded> {
        self.built_loops.insert(info.header);
        let (kind, cond, addr) = self.classify(info);
        self.budget
            .spend(Stage::Structure, Resource::StructIters, 1)?;
        let latch = (info.latches.len() == 1)
            .then(|| info.latches.iter().next().copied())
            .flatten();
        let ctx = LoopCtx {
            info: info.clone(),
            kind,
            latch,
        };
        let mut inner_stack = stack.to_vec();
        inner_stack.push(ctx);
        let mut inner_stop = stop.clone();
        if let Some(follow) = info.follow {
            inner_stop.insert(follow);
        }
        let body = match kind {
            LoopKind::While => {
                let entry = match terminator(&self.f.blocks[&info.header]) {
                    Some((
                        Stmt::CBranch {
                            taken, fallthrough, ..
                        },
                        _,
                    )) => {
                        if info.body.contains(&taken) && taken != info.header {
                            taken
                        } else {
                            fallthrough
                        }
                    }
                    _ => info.header,
                };
                let inner = self.build_seq(entry, &inner_stop, &inner_stack)?;
                self.emitted.insert(info.header);
                // A while condition cannot precede the header's side effects.
                if self.f.blocks[&info.header]
                    .insns
                    .iter()
                    .flat_map(|i| &i.stmts)
                    .any(|s| !matches!(s, Stmt::CBranch { .. }))
                {
                    let mut children = vec![
                        Node::Block(info.header),
                        Node::If {
                            cond: negate(cond),
                            then: Box::new(Node::Break),
                            els: None,
                            addr,
                        },
                    ];
                    children.extend(seq_children(inner));
                    return Ok(Node::Loop {
                        body: Box::new(Node::Seq(children)),
                        addr,
                    });
                }
                inner
            }
            LoopKind::DoWhile | LoopKind::Loop => {
                self.build_seq(info.header, &inner_stop, &inner_stack)?
            }
        };
        Ok(match kind {
            LoopKind::While => Node::While {
                cond,
                body: Box::new(body),
                addr,
            },
            LoopKind::DoWhile => Node::DoWhile {
                body: Box::new(body),
                cond,
                addr,
            },
            LoopKind::Loop => Node::Loop {
                body: Box::new(body),
                addr,
            },
        })
    }

    /// Structure the region starting at `start`, stopping at blocks in `stop`.
    fn build_seq(
        &mut self,
        start: u64,
        stop: &BTreeSet<u64>,
        stack: &[LoopCtx],
    ) -> Result<Node, BudgetExceeded> {
        let mut nodes: Vec<Node> = Vec::new();
        let mut cur = start;
        let cap = self.f.blocks.len() * 4 + 16;
        for _ in 0..cap {
            if cur == EXIT || stop.contains(&cur) {
                break;
            }
            let active = stack.iter().any(|c| c.info.header == cur);
            if !active && let Some(info) = self.loops.get(&cur).cloned() {
                if self.built_loops.contains(&cur) {
                    let node = self.goto_node(cur);
                    nodes.push(node);
                    break;
                }
                let follow = info.follow;
                let node = self.build_loop(&info, stop, stack)?;
                nodes.push(node);
                match follow {
                    Some(f) => cur = f,
                    None => break,
                }
                continue;
            }
            if self.emitted.contains(&cur) {
                let node = self.goto_node(cur);
                nodes.push(node);
                break;
            }
            let Some(block) = self.f.blocks.get(&cur).cloned() else {
                break;
            };
            match terminator(&block) {
                Some((
                    Stmt::CBranch {
                        cond,
                        taken,
                        fallthrough,
                    },
                    taddr,
                )) => {
                    if taken == fallthrough {
                        self.push_block(&mut nodes, cur);
                        if stop.contains(&taken) {
                            cur = taken;
                            continue;
                        }
                        if self.emitted.contains(&taken) {
                            let node = self.goto_node(taken);
                            nodes.push(node);
                            break;
                        }
                        cur = taken;
                        continue;
                    }
                    if let Some(ctx) = stack.last()
                        && ctx.kind == LoopKind::DoWhile
                        && ctx.latch == Some(cur)
                    {
                        // The latch test became the do-while condition.
                        self.push_block(&mut nodes, cur);
                        break;
                    }
                    let follow = self.ipdom.get(&cur).copied().unwrap_or(EXIT);
                    if let Some(ctx) = stack.last()
                        && ctx.kind == LoopKind::Loop
                        && ctx.latch == Some(cur)
                        && (taken == ctx.info.header || fallthrough == ctx.info.header)
                    {
                        // Back edge is consumed; the other edge leaves.
                        let other = if taken == ctx.info.header {
                            fallthrough
                        } else {
                            taken
                        };
                        self.push_block(&mut nodes, cur);
                        self.budget
                            .spend(Stage::Structure, Resource::StructIters, 1)?;
                        let oriented = orient(cond.clone(), taken, other);
                        let then = self.region_for(other, follow, stop, stack)?;
                        nodes.push(Node::If {
                            cond: oriented,
                            then: Box::new(then),
                            els: None,
                            addr: taddr,
                        });
                        break;
                    }
                    // A follow outside the innermost loop that is not the
                    // loop follow means competing exits: emit the test with
                    // goto exits and end this region.
                    let escapes = stack.last().is_some_and(|ctx| {
                        !ctx.info.body.contains(&follow)
                            && ctx.info.follow != Some(follow)
                            && follow != EXIT
                    });
                    let if_node =
                        self.build_if(cur, &cond, taken, fallthrough, follow, taddr, stop, stack)?;
                    self.push_block(&mut nodes, cur);
                    nodes.push(if_node);
                    if escapes {
                        break;
                    }
                    cur = follow;
                }
                Some((Stmt::Branch { target }, _)) => {
                    self.push_block(&mut nodes, cur);
                    if let Some(ctx) = stack.last() {
                        if ctx.info.follow == Some(target) {
                            nodes.push(Node::Break);
                            break;
                        }
                        if target == ctx.info.header {
                            if ctx.latch != Some(cur) {
                                nodes.push(Node::Continue);
                            }
                            break;
                        }
                        if stack[..stack.len().saturating_sub(1)]
                            .iter()
                            .any(|c| c.info.follow == Some(target) || c.info.header == target)
                        {
                            let header = ctx.info.header;
                            let node = self.multi_exit_node(header, target);
                            nodes.push(node);
                            break;
                        }
                    }
                    if stop.contains(&target) || target == EXIT {
                        cur = target;
                        continue;
                    }
                    if self.emitted.contains(&target) || self.built_loops.contains(&target) {
                        let node = self.goto_node(target);
                        nodes.push(node);
                        break;
                    }
                    cur = target;
                }
                Some((Stmt::Return { .. } | Stmt::IndirectJump { .. }, _)) => {
                    self.push_block(&mut nodes, cur);
                    nodes.push(Node::Term(cur));
                    break;
                }
                _ => {
                    self.push_block(&mut nodes, cur);
                    match block.succs.first() {
                        Some(&succ) => cur = succ,
                        None => break,
                    }
                }
            }
        }
        Ok(Node::Seq(nodes))
    }
}

/// Insert a `Label` in front of every labelled block in the tree.
fn insert_labels(node: &mut Node, labeled: &BTreeSet<u64>) {
    match node {
        Node::Seq(children) => {
            for child in children.iter_mut() {
                insert_labels(child, labeled);
            }
            for i in (0..children.len()).rev() {
                // Labels attach to the Block node; its Term sibling would
                // otherwise duplicate the label.
                let target = match &children[i] {
                    Node::Block(b) => Some(*b),
                    _ => None,
                };
                if let Some(t) = target
                    && labeled.contains(&t)
                {
                    let prev_is_label =
                        i > 0 && matches!(&children[i - 1], Node::Label(l) if *l == t);
                    if !prev_is_label {
                        children.insert(i, Node::Label(t));
                    }
                }
            }
        }
        Node::If { then, els, .. } => {
            insert_labels(then, labeled);
            wrap_label(then, labeled);
            if let Some(els) = els {
                insert_labels(els, labeled);
                wrap_label(els, labeled);
            }
        }
        Node::While { body, .. } | Node::DoWhile { body, .. } | Node::Loop { body, .. } => {
            insert_labels(body, labeled);
            wrap_label(body, labeled);
        }
        _ => {}
    }
}

fn wrap_label(node: &mut Box<Node>, labeled: &BTreeSet<u64>) {
    let target = match &**node {
        Node::Block(b) => Some(*b),
        _ => None,
    };
    if let Some(t) = target
        && labeled.contains(&t)
    {
        let old = std::mem::replace(&mut **node, Node::Seq(Vec::new()));
        **node = Node::Seq(vec![Node::Label(t), old]);
    }
}

/// Structure `f` into a [`Node`] tree, returning warnings for goto fallbacks.
///
/// # Errors
/// [`BudgetExceeded`] when a region reduction exceeds the structuring budget.
pub fn structure(f: &SsaFunc, budget: &mut Budget) -> Result<(Node, Vec<String>), BudgetExceeded> {
    let mut s = Structurer::new(f, budget);
    let stop = BTreeSet::from([EXIT]);
    let mut root = s.build_seq(f.entry, &stop, &[])?;
    let labeled = s.labeled.clone();
    insert_labels(&mut root, &labeled);
    Ok((root, s.warnings))
}
