use super::model::{Diagnostics, DiscoveryReason, Xref};
use super::noreturn::block_control;
use super::{MAX_CALL_DEPTH, MAX_SLICE_DEPTH};
use crate::arch::Arch;
use crate::decode::disasm::{ControlFlow, Insn, control_flow};
use crate::scan::strings::StringHit;
use petgraph::graphmap::DiGraphMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// One basic block: a maximal run with a single entry at `start`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicBlock {
    /// Address of the first instruction; the block's stable key.
    pub start: u64,
    /// Decoded instructions in address order.
    pub insns: Vec<Insn>,
}

impl BasicBlock {
    /// End address (one past the last instruction's last byte).
    #[must_use]
    pub fn end(&self) -> u64 {
        self.insns
            .last()
            .map(|i| i.addr.wrapping_add(u64::from(i.size)))
            .unwrap_or(self.start)
    }

    /// Stable ID: `block@{func_entry:#x}+{start:#x}`.
    #[must_use]
    pub fn id(&self, func_entry: u64) -> String {
        format!("block@{func_entry:#x}+{:#x}", self.start)
    }
}

/// One discovered function with its control-flow graph.
#[derive(Debug, Clone)]
pub struct Function {
    /// Function entry address; the stable key.
    pub entry: u64,
    /// Export, debug-info, symbol, stub-import, PLT (`sym@plt`), or thunk
    /// name when one resolves to `entry`.
    pub name: Option<String>,
    /// Basic blocks keyed by start address.
    pub blocks: BTreeMap<u64, BasicBlock>,
    pub(super) cfg: DiGraphMap<u64, ()>,
    /// Provenance-marked inferred block edges (`from_block -> to_block`)
    /// from resolved single-slot indirect jumps and guarded table entries.
    /// Direct edges stay in
    /// `cfg` (see [`Function::edges`]); inferred edges never become
    /// callgraph edges or new function entries.
    pub(super) inferred: BTreeSet<(u64, u64)>,
    /// How this entry was discovered, sorted and deduplicated.
    ///
    /// Evidence, not confidence: coexisting [`DiscoveryReason`]s record
    /// every seed path that reached this entry.
    pub reasons: BTreeSet<DiscoveryReason>,
    /// Decode-arch override for this function, if it differs from the
    /// project arch.
    ///
    /// Set when the entry decoded under an explicit [`crate::engine::analysis::SeedMode`], an
    /// ARM interworking seed (Thumb bit, mapping symbol, Thumb-function
    /// mark), or a mode-switch edge (direct `blx`, resolved `bx`).
    /// `None` means the project arch. Persisted per function so snapshot
    /// reload re-decodes identical bytes.
    pub decode_arch: Option<Arch>,
    /// Whether this function never returns: no path from the entry
    /// reaches a return or an unknown exit (see `plan_noreturn`).
    pub noreturn: bool,
}

impl Function {
    /// Stable ID: `func@{entry:#x}`.
    #[must_use]
    pub fn id(&self) -> String {
        format!("func@{:#x}", self.entry)
    }

    /// Total instructions across all blocks.
    #[must_use]
    pub fn insn_count(&self) -> usize {
        self.blocks.values().map(|b| b.insns.len()).sum()
    }

    /// Successor block starts of `block`, sorted.
    ///
    /// Sorted so fresh and snapshot-rebuilt analyses answer identically:
    /// graph neighbor order follows edge insertion, which differs between
    /// the walk (target before fallthrough) and the snapshot replay.
    #[must_use]
    pub fn successors(&self, block: u64) -> Vec<u64> {
        let mut succs: Vec<u64> = self.cfg.neighbors(block).collect();
        succs.sort_unstable();
        succs
    }

    /// Predecessor block starts of `block`.
    ///
    /// Reverse of [`Function::successors`] over the direct CFG only;
    /// inferred single-slot resolutions are covered separately through
    /// their provenance-marked [`crate::engine::analysis::XrefKind::InferredCode`] xrefs, so the
    /// backward slice needs no second edge set here.
    #[must_use]
    pub fn predecessors(&self, block: u64) -> Vec<u64> {
        self.cfg
            .neighbors_directed(block, petgraph::Direction::Incoming)
            .collect()
    }

    /// All CFG edges as sorted `(from_block, to_block)` pairs.
    ///
    /// Direct edges only; inferred single-slot resolutions live in
    /// [`Function::inferred_edges`]. Sorted for the same fresh/rebuilt
    /// determinism as [`Function::successors`].
    #[must_use]
    pub fn edges(&self) -> Vec<(u64, u64)> {
        let mut edges: Vec<(u64, u64)> = self.cfg.all_edges().map(|(a, b, _)| (a, b)).collect();
        edges.sort_unstable();
        edges
    }

    /// Inferred block edges as sorted `(from_block, to_block)` pairs.
    ///
    /// Provenance-marked indirect-jump resolutions: at most one per site
    /// for the single-slot shape (see [`crate::engine::analysis::MAX_INFERRED_PER_SITE`]), up to
    /// [`crate::engine::analysis::MAX_TABLE_ENTRIES_PER_SITE`] for a guarded table site.
    /// Same-function only: these never become callgraph edges or new
    /// function entries.
    #[must_use]
    pub fn inferred_edges(&self) -> Vec<(u64, u64)> {
        self.inferred.iter().copied().collect()
    }

    /// Targets inferred from `block`, in address order.
    ///
    /// The same rows [`Function::inferred_edges`] reports, restricted to one
    /// source block without materializing the whole set.
    #[must_use]
    pub fn inferred_succs(&self, block: u64) -> Vec<u64> {
        self.inferred
            .range((block, 0)..=(block, u64::MAX))
            .map(|(_, t)| *t)
            .collect()
    }

    /// Count of inferred block edges (see [`Function::inferred_edges`]).
    ///
    /// The same count `inferred_edges().len()` reports, without allocating
    /// the pair vector.
    #[must_use]
    pub fn inferred_len(&self) -> usize {
        self.inferred.len()
    }

    /// Sorted, deduplicated discovery reasons.
    #[must_use]
    pub fn reason_list(&self) -> Vec<DiscoveryReason> {
        self.reasons.iter().copied().collect()
    }

    /// Rebuild a function from persisted rows (M5 redb round-trip).
    ///
    /// `edges` are `(from_block, to_block)` pairs within this function;
    /// `inferred` are the provenance-marked inferred pairs, replayed with
    /// the same unknown-endpoint drop as `edges`. `reasons` may arrive in
    /// any order with duplicates and are stored sorted and deduplicated.
    /// `decode_arch` is the per-function decode override (`None` means the
    /// project arch); callers replaying a snapshot pass the persisted
    /// value so mixed-mode functions re-decode identically.
    #[must_use]
    pub fn from_parts(
        entry: u64,
        name: Option<String>,
        blocks: BTreeMap<u64, BasicBlock>,
        edges: &[(u64, u64)],
        reasons: Vec<DiscoveryReason>,
        inferred: &[(u64, u64)],
        decode_arch: Option<Arch>,
    ) -> Self {
        let mut cfg = DiGraphMap::new();
        for &start in blocks.keys() {
            cfg.add_node(start);
        }
        for &(a, b) in edges {
            if blocks.contains_key(&a) && blocks.contains_key(&b) {
                cfg.add_edge(a, b, ());
            }
        }
        let mut inferred_set = BTreeSet::new();
        for &(a, b) in inferred {
            if blocks.contains_key(&a) && blocks.contains_key(&b) {
                inferred_set.insert((a, b));
            }
        }
        Self {
            entry,
            name,
            blocks,
            cfg,
            inferred: inferred_set,
            reasons: reasons.into_iter().collect(),
            decode_arch,
            noreturn: false,
        }
    }
}

/// Approximate per-function structural warning.
///
/// Loops and ifs are syntactic patterns over the direct CFG plus the M3
/// lift (`Branch`/`CBranch` targets): a back edge is not a proven loop and
/// a two-successor `CBranch` site is not a proven if. Agents must treat the
/// rows as hints, never as decompiler output.
pub const STRUCTURE_WARNING: &str = "approximate structure over CFG+IR: back edges and two-successor branch sites are syntactic hints, not verified loops/ifs; not a decompiler";

/// One syntactic loop: CFG back edges into a shared header.
///
/// `header` is the back-edge target (the cycle entry); `latches` are the
/// sorted sources of back edges into it. A self-edge (`header` in
/// `latches`) is the tightest loop shape.
///
/// JSON pairs `header` with `header_hex`; `latches` stays a plain integer
/// array.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LoopInfo {
    /// Back-edge target: the loop header block start.
    pub header: u64,
    /// Sorted sources of back edges into `header`.
    pub latches: Vec<u64>,
}

impl Serialize for LoopInfo {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("LoopInfo", 3)?;
        st.serialize_field("header", &self.header)?;
        st.serialize_field("header_hex", &crate::protocol::addr_hex(self.header))?;
        st.serialize_field("latches", &self.latches)?;
        st.end()
    }
}

/// One syntactic if: a `CBranch`-terminated block with two successors.
///
/// `then_target` is the taken branch (the lift's direct target when it is
/// one of the successors, else the lower successor); `else_target` is the
/// other successor (usually fallthrough).
///
/// JSON pairs each address with its `0x`-hex twin (`cond`/`cond_hex`,
/// `then_target`/`then_hex`, `else_target`/`else_hex`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IfInfo {
    /// Start of the branching block.
    pub cond: u64,
    /// Taken-branch successor.
    pub then_target: u64,
    /// Fallthrough/other successor.
    pub else_target: u64,
}

impl Serialize for IfInfo {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("IfInfo", 6)?;
        st.serialize_field("cond", &self.cond)?;
        st.serialize_field("cond_hex", &crate::protocol::addr_hex(self.cond))?;
        st.serialize_field("then_target", &self.then_target)?;
        st.serialize_field("then_hex", &crate::protocol::addr_hex(self.then_target))?;
        st.serialize_field("else_target", &self.else_target)?;
        st.serialize_field("else_hex", &crate::protocol::addr_hex(self.else_target))?;
        st.end()
    }
}

/// Approximate control-flow structure of one function.
///
/// `loops` sort by header, `ifs` by `cond`, so repeated queries agree.
/// `warning` is always [`STRUCTURE_WARNING`]: the rows are syntactic
/// hints over the CFG plus the M3 lift, never verified control flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuncStructure {
    /// Syntactic loops ordered by header.
    pub loops: Vec<LoopInfo>,
    /// Syntactic ifs ordered by `cond`.
    pub ifs: Vec<IfInfo>,
    /// Always [`STRUCTURE_WARNING`].
    pub warning: String,
}

impl Function {
    /// Approximate control-flow structure: syntactic loops and ifs.
    ///
    /// Loops are direct-CFG back edges: one iterative depth-first walk over
    /// ascending block starts (gray means on the DFS stack); an edge to a
    /// gray node closes a cycle, grouped by header with sorted latches.
    /// Ifs are blocks whose terminator classifies (see
    /// [`crate::decode::disasm::control_flow`]) as
    /// [`ControlFlow::CBranch`](crate::decode::disasm::ControlFlow) with exactly two
    /// direct-CFG successors. Pure
    /// read-only pass over `blocks`/`cfg` plus the control-flow check; inferred
    /// single-slot edges never participate.
    #[must_use]
    pub fn structure(&self, arch: Arch) -> FuncStructure {
        // Iterative DFS with sorted successors for deterministic output.
        // `gray` holds the current stack path; an edge into it is a back
        // edge (latch = source, header = target).
        let mut gray: BTreeSet<u64> = BTreeSet::new();
        let mut black: BTreeSet<u64> = BTreeSet::new();
        let mut back_edges: Vec<(u64, u64)> = Vec::new();
        for &root in self.blocks.keys() {
            if gray.contains(&root) || black.contains(&root) {
                continue;
            }
            gray.insert(root);
            let mut stack: Vec<(u64, std::vec::IntoIter<u64>)> =
                vec![(root, sorted_succs(self, root))];
            while let Some((node, nexts)) = stack.last_mut() {
                let node = *node;
                match nexts.next() {
                    Some(next) => {
                        if gray.contains(&next) {
                            back_edges.push((node, next));
                        } else if !black.contains(&next) {
                            gray.insert(next);
                            stack.push((next, sorted_succs(self, next)));
                        }
                    }
                    None => {
                        let (done, _) = stack.pop().expect("nonempty stack pops");
                        gray.remove(&done);
                        black.insert(done);
                    }
                }
            }
        }
        let mut by_header: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for (latch, header) in back_edges {
            by_header.entry(header).or_default().push(latch);
        }
        let loops = by_header
            .into_iter()
            .map(|(header, mut latches)| {
                latches.sort_unstable();
                latches.dedup();
                LoopInfo { header, latches }
            })
            .collect();

        let mut ifs: Vec<IfInfo> = Vec::new();
        for (start, block) in &self.blocks {
            let Some(ctrl) = block_control(arch, block) else {
                continue;
            };
            let Some(ControlFlow::CBranch(target)) = control_flow(arch, ctrl) else {
                continue;
            };
            let mut succs = self.successors(*start);
            if succs.len() != 2 {
                continue;
            }
            succs.sort_unstable();
            let (then_target, else_target) = match target {
                Some(t) if succs.contains(&t) => {
                    (t, if succs[0] == t { succs[1] } else { succs[0] })
                }
                _ => (succs[0], succs[1]),
            };
            ifs.push(IfInfo {
                cond: *start,
                then_target,
                else_target,
            });
        }
        ifs.sort_by_key(|i| i.cond);

        FuncStructure {
            loops,
            ifs,
            warning: STRUCTURE_WARNING.to_string(),
        }
    }
}

/// Sorted direct-CFG successors of `block` for deterministic DFS order.
fn sorted_succs(func: &Function, block: u64) -> std::vec::IntoIter<u64> {
    let mut succs = func.successors(block);
    succs.sort_unstable();
    succs.into_iter()
}

/// Whole-binary analysis result.
#[derive(Debug, Clone)]
pub struct Analysis {
    /// Disassembler target the binary was decoded as.
    pub arch: Arch,
    /// Discovered functions keyed by entry address.
    pub functions: BTreeMap<u64, Function>,
    pub(super) callgraph: DiGraphMap<u64, ()>,
    /// Code, data, string, and import xrefs sorted by `(from, kind, to)`.
    pub xrefs: Vec<Xref>,
    /// Lazily built secondary index: positions into [`xrefs`](Self::xrefs)
    /// sorted by (`to`, `from`, `kind`), so `to` queries binary-search
    /// instead of scanning. Built once on first use; never persisted (the
    /// sidecar stores rows in `from` order and the index rebuilds on open).
    pub(super) to_index: OnceLock<Vec<u32>>,
    /// PLT-stub/import-thunk sites: `jmp [slot]` address to `imports`
    /// index on x86 PE/ELF (see [`crate::engine::analysis::import_slots`]), stub-entry address to
    /// `imports` index on Mach-O (see `macho_import_stubs`).
    pub import_stubs: BTreeMap<u64, usize>,
    /// Extracted strings sorted by address.
    pub strings: Vec<StringHit>,
    /// Bounded discovery evidence: unresolved sites and decode failures.
    pub diagnostics: Diagnostics,
}

impl Analysis {
    /// Entry of the function containing `va`, if any.
    ///
    /// Takes the nearest entry at or below `va` (the same attribution
    /// [`crate::engine::analysis::analyze`] uses for block ownership) and returns it only when `va`
    /// lies inside one of that function's blocks. Gaps between functions
    /// report `None` rather than snapping to a neighbor.
    #[must_use]
    pub fn containing_function(&self, va: u64) -> Option<u64> {
        let (&entry, func) = self.functions.range(..=va).next_back()?;
        func.blocks
            .range(..=va)
            .next_back()
            .filter(|(_, b)| va < b.end())
            .map(|_| entry)
    }

    /// Direct callees of `entry` (function entries only).
    #[must_use]
    pub fn calls_of(&self, entry: u64) -> Vec<u64> {
        let mut v: Vec<u64> = self.callgraph.neighbors(entry).collect();
        v.sort_unstable();
        v
    }

    /// Count of direct callees of `entry` (function entries only).
    ///
    /// The same set as [`Analysis::calls_of`] without materializing the
    /// sorted target array, for compact metadata over large callgraphs.
    #[must_use]
    pub fn calls_count(&self, entry: u64) -> usize {
        self.callgraph.neighbors(entry).count()
    }

    /// Direct callers of `entry` (function entries only).
    #[must_use]
    pub fn callers_of(&self, entry: u64) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .callgraph
            .neighbors_directed(entry, petgraph::Direction::Incoming)
            .collect();
        v.sort_unstable();
        v
    }

    /// Transitive callees of `entry` as `(target, depth)` pairs.
    ///
    /// Breadth-first walk over the callgraph out to `max_depth` edges from
    /// `entry`; `depth` is the shortest distance (direct callees are depth
    /// 1). The walk clips `max_depth` to [`MAX_CALL_DEPTH`], guards cycles
    /// with a visited set, and never reports `entry` itself even when a
    /// cycle reaches it. Pairs sort by target entry for deterministic
    /// paging; a depth of zero yields an empty set, as does an unknown
    /// entry.
    #[must_use]
    pub fn callees_transitive(&self, entry: u64, max_depth: usize) -> Vec<(u64, usize)> {
        self.reachable(entry, max_depth, petgraph::Direction::Outgoing)
    }

    /// Transitive callers of `entry` as `(target, depth)` pairs.
    ///
    /// Mirror of [`Analysis::callees_transitive`] over incoming edges:
    /// breadth-first, clipped to [`MAX_CALL_DEPTH`], cycle-guarded, never
    /// reporting `entry` itself, sorted by target entry. Depth zero or an
    /// unknown entry yields an empty set.
    #[must_use]
    pub fn callers_transitive(&self, entry: u64, max_depth: usize) -> Vec<(u64, usize)> {
        self.reachable(entry, max_depth, petgraph::Direction::Incoming)
    }

    /// Backward slice of `addr` as `(addr, depth)` pairs.
    ///
    /// Bounded reverse walk over xref edges (every [`crate::engine::analysis::XrefKind`]: code,
    /// data, string, and inferred-code) plus intra-function CFG
    /// predecessors at instruction granularity: the previous
    /// instruction in the same block, or the last instruction of each
    /// predecessor block (see [`Function::predecessors`]) at block
    /// starts. Breadth-first out to `max_depth` hops, clipped to
    /// [`MAX_SLICE_DEPTH`], cycle-guarded with a visited set, never
    /// reporting `addr` itself even when a cycle reaches it. Pairs sort
    /// by address for deterministic paging; a depth of zero yields an
    /// empty set. Any address is a valid root (data/string targets lie
    /// in no function and contribute only xref predecessors), so unlike
    /// the callgraph walks there is no unknown-entry case.
    #[must_use]
    pub fn slice_to(&self, addr: u64, max_depth: usize) -> Vec<(u64, usize)> {
        use std::collections::{HashSet, VecDeque};
        let cap = max_depth.min(MAX_SLICE_DEPTH);
        if cap == 0 {
            return Vec::new();
        }
        let idx = self.to_index();
        let mut seen: HashSet<u64> = HashSet::from([addr]);
        let mut queue: VecDeque<(u64, usize)> = VecDeque::from([(addr, 0)]);
        let mut out: Vec<(u64, usize)> = Vec::new();
        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= cap {
                continue;
            }
            let mut next: Vec<u64> = Vec::new();
            let (lo, hi) = self.span_to(idx, cur);
            next.extend(idx[lo..hi].iter().map(|&i| self.xrefs[i as usize].from));
            next.extend(self.insn_preds(cur));
            next.sort_unstable();
            next.dedup();
            for n in next {
                if seen.insert(n) {
                    out.push((n, depth + 1));
                    queue.push_back((n, depth + 1));
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Instruction predecessors of `cur` within its function, if any.
    ///
    /// The previous instruction in the same block, or at a block start
    /// the last instruction of each direct predecessor block. Empty
    /// when `cur` lies in no function, in no block, or mid-instruction
    /// (an arbitrary root with only xref predecessors).
    fn insn_preds(&self, cur: u64) -> Vec<u64> {
        let Some(entry) = self.containing_function(cur) else {
            return Vec::new();
        };
        let Some(f) = self.functions.get(&entry) else {
            return Vec::new();
        };
        let Some((&start, block)) = f
            .blocks
            .range(..=cur)
            .next_back()
            .filter(|(_, b)| cur < b.end())
        else {
            return Vec::new();
        };
        match block.insns.iter().position(|i| i.addr == cur) {
            Some(i) if i > 0 => vec![block.insns[i - 1].addr],
            Some(_) => {
                let mut preds = f.predecessors(start);
                preds.sort_unstable();
                let mut out = Vec::new();
                for p in preds {
                    if let Some(last) = f.blocks.get(&p).and_then(|b| b.insns.last()) {
                        out.push(last.addr);
                    }
                }
                out
            }
            None => Vec::new(),
        }
    }

    /// Breadth-first reachable set in one callgraph direction.
    fn reachable(
        &self,
        entry: u64,
        max_depth: usize,
        dir: petgraph::Direction,
    ) -> Vec<(u64, usize)> {
        use std::collections::{HashSet, VecDeque};
        let cap = max_depth.min(MAX_CALL_DEPTH);
        if cap == 0 || !self.callgraph.contains_node(entry) {
            return Vec::new();
        }
        let mut seen: HashSet<u64> = HashSet::from([entry]);
        let mut queue: VecDeque<(u64, usize)> = VecDeque::new();
        queue.push_back((entry, 0));
        let mut out: Vec<(u64, usize)> = Vec::new();
        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= cap {
                continue;
            }
            let mut next: Vec<u64> = self.callgraph.neighbors_directed(cur, dir).collect();
            next.sort_unstable();
            for n in next {
                if seen.insert(n) {
                    out.push((n, depth + 1));
                    queue.push_back((n, depth + 1));
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Approximate control-flow structure of the function at `entry`, if known.
    ///
    /// Read-only [`Function::structure`] over the direct CFG plus the M3
    /// lift: syntactic loops and ifs with the [`STRUCTURE_WARNING`]
    /// marker. Decodes control ops with the function's own decode arch
    /// when a user seed mode overrode it. `None` for an unknown entry
    /// (callers snap addresses with
    /// [`Analysis::containing_function`] first, as
    /// [`crate::project::query::Query::structure_of`] does).
    #[must_use]
    pub fn structure_of(&self, entry: u64) -> Option<FuncStructure> {
        self.functions
            .get(&entry)
            .map(|f| f.structure(f.decode_arch.unwrap_or(self.arch)))
    }

    /// All callgraph edges as `(caller, callee)` pairs.
    #[must_use]
    pub fn call_edges(&self) -> Vec<(u64, u64)> {
        self.callgraph.all_edges().map(|(a, b, _)| (a, b)).collect()
    }

    /// Rebuild analysis from persisted rows (M5 redb round-trip).
    ///
    /// Drops call edges pointing at unknown functions, mirroring [`crate::engine::analysis::analyze`].
    /// `diagnostics` records are sorted, deduplicated, and capped at
    /// [`crate::engine::analysis::MAX_DIAGNOSTICS`] via [`Diagnostics::collect`]. `xrefs` are sorted
    /// into `(from, kind, to)` order when the caller passes them unsorted
    /// (snapshot rows already arrive sorted, so the check is one linear
    /// pass); the binary-search queries require that order.
    #[must_use]
    pub fn from_parts(
        arch: Arch,
        functions: BTreeMap<u64, Function>,
        call_edges: &[(u64, u64)],
        xrefs: Vec<Xref>,
        strings: Vec<StringHit>,
        diagnostics: Diagnostics,
    ) -> Self {
        let mut xrefs = xrefs;
        if !xrefs.is_sorted_by_key(|x| (x.from, x.kind, x.to)) {
            xrefs.sort_by_key(|x| (x.from, x.kind, x.to));
        }
        let mut callgraph = DiGraphMap::<u64, ()>::new();
        for e in functions.keys() {
            callgraph.add_node(*e);
        }
        for &(a, b) in call_edges {
            if functions.contains_key(&a) && functions.contains_key(&b) {
                callgraph.add_edge(a, b, ());
            }
        }
        let inferred_truncated = diagnostics.inferred_truncated;
        let inferred_omitted = diagnostics.inferred_omitted;
        let mut diagnostics = Diagnostics::collect(
            diagnostics.records,
            diagnostics.truncated,
            diagnostics.omitted,
        );
        diagnostics.inferred_truncated = inferred_truncated;
        diagnostics.inferred_omitted = inferred_omitted;
        Self {
            arch,
            functions,
            callgraph,
            xrefs,
            to_index: OnceLock::new(),
            import_stubs: BTreeMap::new(),
            strings,
            diagnostics,
        }
    }
}
