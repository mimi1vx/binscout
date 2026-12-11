//! M4 analysis: function discovery, CFGs, callgraph, xrefs, queries.
//!
//! [`analyze`] runs recursive descent over [`LoadedBinary`]: starting from
//! the entry point and export addresses, it decodes one instruction at a time
//! (`decode_one()`), follows direct branches and calls, and falls back to a
//! prologue scan for functions unreachable from those seeds. Decoded code is
//! split into basic blocks, each function gets a CFG and the whole binary a
//! callgraph (both `petgraph` maps), and cross-references are split into
//! code, data, string, and import refs. Calls to known-noreturn imports
//! (`exit`, `abort`, `ExitProcess`, and similar) cut the fall-through CFG
//! edge and flag the function row; wrappers propagate to a bounded
//! fixpoint (see `plan_noreturn`).
//!
//! Control flow reuses the decode-layer classifier
//! ([`crate::decode::disasm::control_flow`]): `Branch`/`CBranch`/`Call`
//! carry their direct target, `Return` ends a path, everything else
//! (including unlifted `Nop`) falls through. Known gaps: indirect jumps and
//! `loop`-style branches have no target, so those edges are missing rather
//! than guessed.
//!
//! Function boundaries are entry/export addresses, direct call targets, and
//! prologue-scan hits outside already-decoded code; every other block belongs
//! to the nearest entry at or below its start. Shared tails can therefore be
//! attributed to one function only.

mod graph;
mod imports;
mod indirect;
pub(crate) mod model;
mod noreturn;
mod paging;
mod persist;
mod seeds;
mod walk;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use crate::arch::Arch;
use crate::decode::disasm::{Insn, arm_base_mnem, resolve_const_pair};
use crate::error::{Error, Result};
use crate::format::loader::{BinaryFormat, LoadedBinary, RawOptions, load_raw};
use crate::scan::strings::{self, Encoding, StringHit};
use petgraph::graphmap::DiGraphMap;

/// Cap on decoded instructions per [`analyze`] call.
pub const MAX_TOTAL_INSNS: usize = 1_000_000;
/// Cap on discovered function entries per [`analyze`] call.
pub const MAX_FUNCTIONS: usize = 100_000;
/// Cap on cross-references of each kind per [`analyze`] call.
pub const MAX_XREFS_PER_KIND: usize = 1_000_000;
/// Cap on discovery seeds (entry/exports/prologues) per call.
pub const MAX_SEEDS: usize = 100_000;
/// Cap on pointer-scan seeds per [`analyze_with_options`] call.
///
/// Lower-confidence aligned-pointer hits stop here so hostile data cannot
/// inflate the authoritative seed budget; the global [`MAX_SEEDS`] cap
/// still bounds the combined set.
pub const MAX_POINTER_SEEDS: usize = 10_000;
/// Revision of the analysis engine covered by cached snapshots.
///
/// Derived at build time (see `build.rs`): an FNV-1a hash over every
/// `.rs` file under `src/`, the resolved dependency versions in
/// `Cargo.lock`, and the build script itself. It intentionally
/// over-invalidates (a comment-only edit also re-analyzes); the frozen
/// golden test in `tests/analysis_revision.rs` records whether output
/// actually changed. [`crate::project::store`] treats a stored revision mismatch as
/// stale and re-analyzes while carrying same-mapping annotations forward.
pub const ANALYSIS_REVISION: u64 = include!(concat!(env!("OUT_DIR"), "/analysis_revision.rs"));
/// Cap on retained diagnostic records per [`analyze`] call.
///
/// When discovery yields more sites than this, analysis continues and the
/// excess is counted in [`Diagnostics::omitted`] with [`Diagnostics::truncated`]
/// set; hard analysis budgets still
/// return [`Error::Limit`].
pub const MAX_DIAGNOSTICS: usize = 100_000;
/// Cap on recovered single-slot indirect-jump edges per site.
///
/// The approved single-slot pattern is a singleton by construction (one slot
/// holds one target), so a site yields at most one edge; the constant states
/// that structural bound against the investigation's 1024/site ceiling
/// (`1 <= 1024`). Multi-entry tables have their own per-site cap (see
/// [`MAX_TABLE_ENTRIES_PER_SITE`]).
pub const MAX_INFERRED_PER_SITE: usize = 1;
/// Cap on recovered table entries per guarded switch site.
///
/// The scan reads exactly the guard bound (`cmp idx, max; ja/jb default`
/// gives `max + 1` entries) up to this ceiling; every slot must validate
/// (mapped, file-backed, executable, decodable, same-function) or the whole
/// site stays unresolved (exact-or-reject). Bounds above the ceiling are
/// unrecoverable without truncating the table, so those sites stay
/// unresolved too. Runs shorter than [`MIN_TABLE_ENTRIES_PER_SITE`]
/// are indistinguishable from stray pointers and stay unresolved.
pub const MAX_TABLE_ENTRIES_PER_SITE: usize = 1024;
/// Minimum consecutive valid slots for a table site to resolve.
///
/// Singleton runs fall back to the single-slot path (which owns the typed
/// `mem_target` shapes); an indexed site with fewer valid slots than this
/// keeps its diagnostic.
pub const MIN_TABLE_ENTRIES_PER_SITE: usize = 2;
/// How far back from a table site the index-guard and sequence search walks.
///
/// Counts decoded instructions in reverse address order within the site's
/// function. A guarded switch checks its index just before indexing
/// (`cmp` + a direct conditional branch to the default path); multi-step
/// dispatch sequences (PIE `lea`/`movsxd`/`add`, AArch64
/// `adrp`/`add`/`adr`/`ldrb`/`add`) span up to eight instructions, so the
/// window covers the whole shape. An unguarded index has an unbounded index
/// and is unrecoverable; detected-but-unbounded sites keep their
/// [`DiagnosticKind::UnresolvedIndirectJump`].
pub const MAX_TABLE_GUARD_BACKTRACK: usize = 10;
/// Cap on recovered single-slot indirect-jump edges per [`analyze`] call.
///
/// On exhaustion the site stays unresolved with its diagnostic retained and
/// the excess is counted in [`Diagnostics::inferred_omitted`] with
/// [`Diagnostics::inferred_truncated`] set, never silently clipped from the
/// inferred graph.
pub const MAX_INFERRED_EDGES: usize = 100_000;
/// Cap on transitive callgraph hops per query.
///
/// Bounds BFS in [`Analysis::callees_transitive`] and
/// [`Analysis::callers_transitive`]: deeper requests clip to this depth
/// so a large depth cannot inflate work past one bounded walk over the
/// function set.
pub const MAX_CALL_DEPTH: usize = 64;
/// Cap on backward-slice hops per query.
///
/// Bounds BFS in [`Analysis::slice_to`]: deeper requests clip to this
/// depth so a large depth cannot inflate work past one bounded walk
/// over the instruction set. Mirrors [`MAX_CALL_DEPTH`]: direct
/// predecessors are depth 1, zero yields an empty set.
pub const MAX_SLICE_DEPTH: usize = 64;
/// Default `slice` depth for the CLI and MCP: wide enough for a few hops
/// of xrefs, narrow enough to stay readable.
pub const DEFAULT_SLICE_DEPTH: usize = 8;
/// Cap on noreturn propagation rounds per `plan_noreturn` call.
///
/// Each round marks every dirty function whose entry can no longer reach
/// a return; a chain of wrappers around `exit` needs one round per link.
/// Real chains are a handful deep; past this bound the leftovers stay
/// returning (today's behavior), never guessed noreturn.
pub const MAX_NORETURN_ROUNDS: usize = 64;

/// Largest Mach-O stub entry (`__auth_stubs` is 16 bytes, arm64 `__stubs`
/// 12, x86-64 6).
const MACHO_STUB_MAX: u64 = 16;

pub use graph::{
    Analysis, BasicBlock, FuncStructure, Function, IfInfo, LoopInfo, STRUCTURE_WARNING,
};
pub use imports::{import_index, import_slots};
pub use model::{
    AnalyzeOptions, Diagnostic, DiagnosticKind, DiagnosticRow, Diagnostics, DiscoveryReason,
    SeedMode, UserSeed, Xref, XrefKind, diagnostic_detail,
};
pub use paging::{AnalysisSummary, BlockSummary, FunctionSummary, StringSpanIndex, StringsFilter};
pub use persist::{BlockLayout, FunctionLayout, InsnLayout, layout, rebuild};
pub use walk::function_owner;

pub(crate) use paging::{count_string_hits, decoded_string_hits, filter_string_hits};

use self::imports::{collect_stubs, macho_import_stubs};
use self::indirect::resolve_indirect_jumps;
use self::noreturn::{
    Flow, block_control, flow_of, inferred_map, is_noreturn_import, plan_noreturn, walk_function,
};
use self::seeds::arm_seed;
use self::seeds::{
    AddrSpace, authoritative_seeds, locate_hit, normalize_arm_seed, pointer_seeds, prologue_seeds,
};
use self::walk::Walker;

/// Run recursive descent and build functions, CFGs, callgraph, and xrefs.
///
/// # Errors
/// [`Error::Limit`] when instruction, function, or seed caps are exceeded.
pub fn analyze(bin: &LoadedBinary) -> Result<Analysis> {
    analyze_with_seeds(bin, &[])
}

/// Run recursive descent with user-defined function seeds, and build
/// functions, CFGs, callgraph, and xrefs.
///
/// `user` holds the active (non-excluded) `define-func` rows: each joins
/// the authoritative seed set with its [`SeedMode`] decode arch, and
/// entries it reaches gain [`DiscoveryReason::User`]. Undecodable seeds
/// are inert (no function, no error), exactly like any other seed that
/// fails to decode.
///
/// Pointer-scan seeds stay off: use [`analyze_with_options`] with
/// [`AnalyzeOptions::pointer_scan`] to opt in.
///
/// Two phases share this entry: [`analyze`] is phase 1 (loader-derived
/// seeds alone, `user` empty); phase 2 is the [`crate::project::snapshot`] open
/// path merging stored sidecar seeds into `user` here, persisting the
/// result under its [`crate::project::store::seeds_hash`].
///
/// # Errors
/// [`Error::Limit`] when instruction, function, or seed caps are exceeded.
pub fn analyze_with_seeds(bin: &LoadedBinary, user: &[UserSeed]) -> Result<Analysis> {
    analyze_with_options(bin, user, AnalyzeOptions::default())
}

/// Run recursive descent with user-defined function seeds and analysis
/// options, and build functions, CFGs, callgraph, and xrefs.
///
/// `options.pointer_scan` enables the lower-confidence aligned-pointer
/// scan ([`DiscoveryReason::Pointer`]); table-derived seeds (`.pdata`,
/// TLS callbacks, ELF init/fini, `LC_FUNCTION_STARTS`) are always on.
/// Entries reached through an enabled source gain its reason.
///
/// # Errors
/// [`Error::Limit`] when instruction, function, or seed caps are exceeded.
pub fn analyze_with_options(
    bin: &LoadedBinary,
    user: &[UserSeed],
    options: AnalyzeOptions,
) -> Result<Analysis> {
    let arch = bin.arch;
    let space = AddrSpace::new(bin);

    // Pass A: recursive descent over a plain VA worklist. Round one starts
    // from entry/exports/user seeds (or the segment base); round two picks
    // up prologue hits in code round one never reached. Both rounds' seeds
    // become entries; incidental pattern matches inside reached code do not.
    let mut walk = Walker::new(&space);
    let (seeds1, seed_diags) = authoritative_seeds(&space, bin, user, options);
    walk.diagnostics.extend(seed_diags);
    walk.run(seeds1.clone())?;
    let seeds2 = prologue_seeds(arch, &space, |va| walk.decoded.contains_key(&va))?;
    // Round-two hits decode in their own mode, like round-one seeds.
    walk.run(seeds2.iter().map(|&a| (a, arm_seed(bin, a).1)).collect())?;

    if walk.decoded.is_empty() {
        let diagnostics = Diagnostics::collect(walk.diagnostics.into_iter().collect(), false, 0);
        return Ok(Analysis {
            arch,
            functions: BTreeMap::new(),
            callgraph: DiGraphMap::new(),
            xrefs: Vec::new(),
            to_index: OnceLock::new(),
            import_stubs: BTreeMap::new(),
            strings: Vec::new(),
            diagnostics,
        });
    }

    // Function entries: both rounds' seeds that decoded, plus direct call
    // targets and interworking switch targets (which start their own
    // function so no function spans both modes). Round-one hits are
    // excluded by construction: `seeds2` only holds prologue matches
    // outside round-one code.
    let mut entries: BTreeSet<u64> = BTreeSet::new();
    for s in seeds1.iter().map(|(a, _)| a).chain(seeds2.iter()) {
        if walk.decoded.contains_key(s) {
            entries.insert(*s);
        }
    }
    for t in &walk.call_targets {
        if walk.decoded.contains_key(t) {
            entries.insert(*t);
        }
    }
    // Mode-switch targets start their own function so no function spans
    // both modes (see `Walker::switch_targets`).
    for t in &walk.switch_targets {
        if walk.decoded.contains_key(t) {
            entries.insert(*t);
        }
    }
    if entries.is_empty()
        && let Some((&first, _)) = walk.decoded.iter().next()
    {
        entries.insert(first);
    }
    if entries.len() > MAX_FUNCTIONS {
        return Err(Error::Limit(format!("more than {MAX_FUNCTIONS} functions")));
    }
    // Discovery provenance: every seed path that reached an entry.
    // `seeds1` holds the entry point, exports, symbol-table addresses,
    // table-derived seeds (`.pdata`, TLS, init, function-starts, pointer),
    // user seeds, or the fallback base; `seeds2` holds prologue hits;
    // `call_targets` holds direct calls. A fallback base that is neither
    // entry nor export still counts as `Entry`: it seeded analysis as the
    // entry point.
    let seeds1_set: BTreeSet<u64> = seeds1.iter().map(|(a, _)| *a).collect();
    let seeds2_set: BTreeSet<u64> = seeds2.iter().copied().collect();
    // Normalized like the seeds: an odd ARM export address and its masked
    // seed are the same function.
    let export_addrs: BTreeSet<u64> = bin
        .exports
        .iter()
        .filter_map(|e| e.address.map(|a| normalize_arm_seed(arch, a).0))
        .collect();
    let entry_norm = bin.entry.map(|e| normalize_arm_seed(arch, e).0);
    let symbol_addrs: BTreeSet<u64> = bin.symbols.iter().map(|s| s.address).collect();
    let pdata_addrs: BTreeSet<u64> = bin
        .pdata_funcs
        .iter()
        .map(|(s, _)| normalize_arm_seed(arch, *s).0)
        .collect();
    let tls_addrs: BTreeSet<u64> = bin
        .tls_callbacks
        .iter()
        .map(|a| normalize_arm_seed(arch, *a).0)
        .collect();
    let init_addrs: BTreeSet<u64> = bin
        .init_funcs
        .iter()
        .map(|a| normalize_arm_seed(arch, *a).0)
        .collect();
    let starts_addrs: BTreeSet<u64> = bin
        .func_starts
        .iter()
        .map(|a| normalize_arm_seed(arch, *a).0)
        .collect();
    let debug_addrs: BTreeSet<u64> = bin
        .debug_funcs
        .iter()
        .map(|f| normalize_arm_seed(arch, f.address).0)
        .collect();
    let pointer_addrs: BTreeSet<u64> = if options.pointer_scan {
        pointer_seeds(&space, bin)
            .into_iter()
            .map(|(a, _)| a)
            .collect()
    } else {
        BTreeSet::new()
    };
    let user_set: BTreeSet<u64> = user
        .iter()
        .map(|s| match (arch, s.mode) {
            (Arch::Arm32, _) => normalize_arm_seed(arch, s.addr).0,
            _ => s.addr,
        })
        .collect();
    let mut reasons: BTreeMap<u64, BTreeSet<DiscoveryReason>> = BTreeMap::new();
    for e in &entries {
        let mut r = BTreeSet::new();
        if Some(*e) == entry_norm {
            r.insert(DiscoveryReason::Entry);
        }
        if export_addrs.contains(e) {
            r.insert(DiscoveryReason::Export);
        }
        if symbol_addrs.contains(e) {
            r.insert(DiscoveryReason::Symbol);
        }
        if walk.call_targets.contains(e) {
            r.insert(DiscoveryReason::DirectCall);
        }
        if seeds2_set.contains(e) {
            r.insert(DiscoveryReason::Prologue);
        }
        if user_set.contains(e) {
            r.insert(DiscoveryReason::User);
        }
        if pdata_addrs.contains(e) {
            r.insert(DiscoveryReason::Pdata);
        }
        if tls_addrs.contains(e) {
            r.insert(DiscoveryReason::TlsCallback);
        }
        if init_addrs.contains(e) {
            r.insert(DiscoveryReason::InitArray);
        }
        if starts_addrs.contains(e) {
            r.insert(DiscoveryReason::FunctionStarts);
        }
        if debug_addrs.contains(e) {
            r.insert(DiscoveryReason::Debug);
        }
        if pointer_addrs.contains(e) {
            r.insert(DiscoveryReason::Pointer);
        }
        if r.is_empty() && seeds1_set.contains(e) {
            r.insert(DiscoveryReason::Entry);
        }
        if r.is_empty() {
            r.insert(DiscoveryReason::Entry);
        }
        reasons.insert(*e, r);
    }
    let entry_list: Vec<u64> = entries.iter().copied().collect();
    let owner = |va: u64| -> Option<u64> { function_owner(&entry_list, va) };

    // Pass A2: resolve single-slot absolute indirect jumps and guarded
    // scaled-index tables (raw x86 only). Entries are fixed above so the
    // resolvers can check same-function attribution without creating
    // entries; resolved targets decode next via the walker's continuation
    // and join block splitting below.
    let jumps = resolve_indirect_jumps(
        &mut walk,
        arch,
        bin.format,
        &space,
        &entry_list,
        MAX_INFERRED_EDGES,
    )?;
    let Walker {
        mut decoded,
        jump_targets,
        fallthroughs,
        diagnostics: mut diagnostic_set,
        ..
    } = walk;

    // Import call sites: the slot map comes from loader-resolved
    // addresses (PE IAT / ELF GOT); stub sites come from decoded
    // `jmp [slot]` shapes, CET `endbr` preludes included (see
    // `collect_stubs`), on Mach-O straight from the loader's stub-entry
    // addresses (see `macho_import_stubs`), or on relocatable objects
    // from the loader's synthetic stub addresses for undefined symbols.
    // Calls through slots are callers, not stubs.
    let slots = import_slots(bin);
    let stubs: BTreeMap<u64, usize> = if bin.relocatable {
        let mut map: BTreeMap<u64, usize> = BTreeMap::new();
        for (i, imp) in bin.imports.iter().enumerate() {
            if let Some(addr) = imp.address {
                map.entry(addr).or_insert(i);
            }
        }
        map
    } else if bin.format == BinaryFormat::MachO {
        macho_import_stubs(bin)
    } else if matches!(arch, Arch::X86_64 | Arch::X86_32) {
        collect_stubs(
            decoded.iter().map(|(&va, d)| {
                (
                    va,
                    d.flow,
                    d.insn.mem_target,
                    d.insn.mnem.as_str(),
                    d.insn.size,
                )
            }),
            &slots,
        )
    } else {
        BTreeMap::new()
    };
    if bin.format == BinaryFormat::MachO && !bin.relocatable {
        let in_stub: Vec<Diagnostic> = diagnostic_set
            .iter()
            .filter(|d| d.kind == DiagnosticKind::UnresolvedIndirectJump)
            .filter(|d| {
                stubs
                    .range(..=d.addr)
                    .next_back()
                    .is_some_and(|(&s, _)| d.addr - s < MACHO_STUB_MAX)
            })
            .copied()
            .collect();
        for d in in_stub {
            diagnostic_set.remove(&d);
        }
    }
    // Tag decoded rows with the import each site calls through.
    for d in decoded.values_mut() {
        if let Some(i) = import_index(&slots, &stubs, d.insn.branch_target, d.insn.mem_target)
            && let Some(imp) = bin.imports.get(i)
        {
            d.insn.import = Some(imp.name.clone());
        }
    }

    // Pass B: split decoded runs into blocks at seeds, targets, fallthroughs.
    let mut starts: BTreeSet<u64> = BTreeSet::new();
    starts.extend(entries.iter().copied());
    starts.extend(jump_targets.iter().copied());
    starts.extend(fallthroughs.iter().copied());
    // MIPS delay slots never start a block: the word after a control
    // instruction executes as part of its branch (see `Walker::run`), so
    // it joins the branch's block instead of splitting it. Function
    // entries keep their start (a call into a delay slot is pathological
    // input, and entries must stay addressable).
    let delay_slots: BTreeSet<u64> = if arch == Arch::Mips32 {
        decoded
            .iter()
            .filter(|(_, d)| d.flow.ends_block())
            .map(|(&va, d)| va.wrapping_add(u64::from(d.insn.size)))
            .filter(|next| decoded.contains_key(next) && !entries.contains(next))
            .collect()
    } else {
        BTreeSet::new()
    };
    for slot in &delay_slots {
        starts.remove(slot);
    }
    let mut blocks: BTreeMap<u64, BasicBlock> = BTreeMap::new();
    let mut cur_start: Option<u64> = None;
    let mut cur: Vec<Insn> = Vec::new();
    let flush =
        |start: &mut Option<u64>, cur: &mut Vec<Insn>, blocks: &mut BTreeMap<u64, BasicBlock>| {
            if let Some(s) = start.take()
                && !cur.is_empty()
            {
                blocks.insert(
                    s,
                    BasicBlock {
                        start: s,
                        insns: std::mem::take(cur),
                    },
                );
            }
        };
    for (&va, d) in &decoded {
        if starts.contains(&va) {
            flush(&mut cur_start, &mut cur, &mut blocks);
            cur_start = Some(va);
        } else if cur_start.is_none() {
            cur_start = Some(va);
        }
        cur.push(d.insn.clone());
        // A MIPS control instruction holds its block open for the delay
        // slot; the flush lands after the slot instead.
        let continues = delay_slots.contains(&va.wrapping_add(u64::from(d.insn.size)));
        if d.flow.ends_block() && !continues {
            flush(&mut cur_start, &mut cur, &mut blocks);
        }
    }
    flush(&mut cur_start, &mut cur, &mut blocks);

    // Export names for entries, then debug-info names, then symbol-table
    // names, then import addresses (Mach-O stubs; PE slots are data and
    // never collide). ELF stubs take `sym@plt` from the stub map below.
    // Precedence per address: export > debug > symbol > import; annotation
    // renames win over all four at display time (see
    // `Project::function_name`). Export addresses normalize like seeds so
    // an odd ARM export still names its function.
    let mut names: BTreeMap<u64, String> = BTreeMap::new();
    for exp in &bin.exports {
        if let Some(addr) = exp.address {
            names
                .entry(normalize_arm_seed(arch, addr).0)
                .or_insert_with(|| exp.name.clone());
        }
    }
    for f in &bin.debug_funcs {
        if let Some(name) = &f.name {
            names.entry(f.address).or_insert_with(|| name.clone());
        }
    }
    for sym in &bin.symbols {
        names.entry(sym.address).or_insert_with(|| sym.name.clone());
    }
    for imp in &bin.imports {
        // ELF slots are data addresses that never collide with entries;
        // ELF stubs take `sym@plt` from the stub map below instead.
        if bin.format == BinaryFormat::Elf {
            continue;
        }
        if let Some(addr) = imp.address {
            names.entry(addr).or_insert_with(|| imp.name.clone());
        }
    }
    // PLT/import-thunk stubs: a `jmp [slot]` site that starts a function
    // serves that import. ELF stubs read `sym@plt`; PE thunks carry the
    // bare import name. `or_insert` keeps the export > symbol > import
    // precedence of the loops above.
    for (&site, &i) in &stubs {
        if !entries.contains(&site) {
            continue;
        }
        let Some(imp) = bin.imports.get(i) else {
            continue;
        };
        let name = match bin.format {
            BinaryFormat::Elf => format!("{}@plt", imp.name),
            _ => imp.name.clone(),
        };
        names.entry(site).or_insert(name);
    }

    // Pass C: assign blocks to functions, build CFGs and the callgraph.
    let mut functions: BTreeMap<u64, Function> = BTreeMap::new();
    for e in &entries {
        functions.insert(
            *e,
            Function {
                entry: *e,
                name: names.get(e).cloned(),
                blocks: BTreeMap::new(),
                cfg: DiGraphMap::new(),
                inferred: BTreeSet::new(),
                reasons: reasons.remove(e).unwrap_or_default(),
                decode_arch: None,
                noreturn: false,
            },
        );
    }
    for (start, block) in blocks {
        let Some(o) = owner(start) else {
            continue;
        };
        if let Some(f) = functions.get_mut(&o) {
            f.cfg.add_node(start);
            f.blocks.insert(start, block);
        }
    }
    functions.retain(|_, f| !f.blocks.is_empty());

    // Per-function decode arch: the arch the entry decoded with, when it
    // differs from the project arch (a user seed mode). Persisted per
    // function so snapshot reload re-decodes identical bytes.
    for (entry, f) in functions.iter_mut() {
        let entry_arch = decoded.get(entry).map(|d| d.arch).unwrap_or(arch);
        f.decode_arch = (entry_arch != arch).then_some(entry_arch);
    }

    // Inferred edges: attribute each resolved `(site, target)` to its
    // site/target blocks, recording the edge only when attribution confirms
    // the same function. Anything else (including a target whose block
    // landed elsewhere) rolls back to unresolved: no edge, no xref, and the
    // site keeps its diagnostic.
    let mut block_func: BTreeMap<u64, u64> = BTreeMap::new();
    for (entry, f) in &functions {
        for start in f.blocks.keys() {
            block_func.insert(*start, *entry);
        }
    }
    let mut resolved_sites: BTreeSet<u64> = BTreeSet::new();
    for (site, target) in &jumps.pairs {
        // Blocks partition decoded addresses across functions, so the site
        // sits in exactly one block; the target is a block start by
        // construction (it joined `jump_targets` before Pass B). Two ordered
        // lookups (function entry, then block start) replace the old scan
        // over every function.
        let hit: Option<(u64, u64)> =
            functions
                .range(..=*site)
                .next_back()
                .and_then(|(&entry, f)| {
                    f.blocks
                        .range(..=*site)
                        .next_back()
                        .filter(|(_, b)| *site < b.end())
                        .map(|(&start, _)| (entry, start))
                });
        match (hit, block_func.get(target)) {
            (Some((func, site_block)), Some(target_func)) if func == *target_func => {
                if let Some(f) = functions.get_mut(&func) {
                    f.inferred.insert((site_block, *target));
                    resolved_sites.insert(*site);
                }
            }
            _ => {}
        }
    }

    let mut callgraph = DiGraphMap::<u64, ()>::new();
    for e in functions.keys() {
        callgraph.add_node(*e);
    }
    // Noreturn calls: stub entries serving known-noreturn imports seed
    // the fixpoint; direct callers and tail jumps propagate (see
    // `plan_noreturn`). Flows are the stored walker flows, exactly as
    // edge building reads them below.
    let mut flows: BTreeMap<(u64, u64), Flow> = BTreeMap::new();
    for (entry, f) in &functions {
        for (start, block) in &f.blocks {
            if let Some(ctrl) = block_control(arch, block) {
                flows.insert(
                    (*entry, *start),
                    decoded
                        .get(&ctrl.addr)
                        .map(|d| d.flow)
                        .unwrap_or_else(|| flow_of(arch, ctrl)),
                );
            }
        }
    }
    let mut seeds = BTreeSet::new();
    for (&site, &i) in &stubs {
        if entries.contains(&site)
            && let Some(imp) = bin.imports.get(i)
            && is_noreturn_import(&imp.name)
        {
            seeds.insert(site);
        }
    }
    let plan = plan_noreturn(&functions, &flows, &seeds);
    // Block-end lookup for edge targets.
    let keys: Vec<u64> = functions.keys().copied().collect();
    let mut cfg_edges: Vec<(u64, u64, u64)> = Vec::new();
    // Callgraph edges carry the caller block: pruned blocks (past cuts)
    // must not contribute edges.
    let mut cg_edges: Vec<(u64, u64, u64)> = Vec::new();
    for entry in keys {
        let Some(f) = functions.get(&entry) else {
            continue;
        };
        for (start, block) in &f.blocks {
            let Some(ctrl) = block_control(arch, block) else {
                continue;
            };
            // Stored walker flow, never a fresh flow_of: Thumb instructions
            // inside an IT block decode without a condition suffix, so only
            // the walker's predicated flow keeps the fallthrough edge. On
            // MIPS32 `ctrl` is the branch (see `block_control`), whose
            // stored flow is the branch's own.
            let flow = decoded
                .get(&ctrl.addr)
                .map(|d| d.flow)
                .unwrap_or_else(|| flow_of(arch, ctrl));
            let end = block.end();
            match flow {
                Flow::Branch { target: Some(t) } => {
                    if f.blocks.contains_key(&t) {
                        cfg_edges.push((entry, *start, t));
                    } else if decoded.contains_key(&t)
                        && let Some(o) = owner(t)
                    {
                        cg_edges.push((entry, *start, o));
                    }
                }
                Flow::Branch { target: None } => {}
                Flow::CBranch { target } => {
                    if let Some(t) = target
                        && f.blocks.contains_key(&t)
                    {
                        cfg_edges.push((entry, *start, t));
                    }
                    if f.blocks.contains_key(&end) {
                        cfg_edges.push((entry, *start, end));
                    }
                }
                Flow::Call { target } => {
                    if let Some(t) = target
                        && decoded.contains_key(&t)
                        && let Some(o) = owner(t)
                    {
                        cg_edges.push((entry, *start, o));
                    }
                    // Noreturn calls never reach the next instruction:
                    // the fall-through edge is cut (see `plan_noreturn`).
                    if plan.cuts.contains(&(entry, *start)) {
                        continue;
                    }
                    if f.blocks.contains_key(&end) {
                        cfg_edges.push((entry, *start, end));
                    }
                }
                Flow::Ret => {}
                Flow::Seq => {
                    if f.blocks.contains_key(&end) {
                        cfg_edges.push((entry, *start, end));
                    }
                }
            }
        }
    }
    // Prune blocks reachable only through cut fall-throughs: they hold
    // bytes the walker decoded past noreturn calls (padding or data),
    // never real continuations. Blocks reachable without cuts (inferred
    // targets included) stay.
    let code: BTreeSet<u64> = functions
        .values()
        .flat_map(|f| f.blocks.keys().copied())
        .collect();
    let inf = inferred_map(&functions);
    let no_inf: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut pruned: Vec<(u64, u64)> = Vec::new();
    for (entry, f) in &functions {
        let fi = inf.get(entry).unwrap_or(&no_inf);
        let (uncut, _) = walk_function(f, &flows, fi, &plan.noreturn, &owner, &code, false);
        let (cut, _) = walk_function(f, &flows, fi, &plan.noreturn, &owner, &code, true);
        pruned.extend(uncut.difference(&cut).map(|b| (*entry, *b)));
    }
    for (entry, start) in &pruned {
        if let Some(f) = functions.get_mut(entry) {
            f.blocks.remove(start);
            f.cfg.remove_node(*start);
        }
    }
    for f in functions.values_mut() {
        f.inferred
            .retain(|(a, b)| f.blocks.contains_key(a) && f.blocks.contains_key(b));
    }
    for (func, a, b) in cfg_edges {
        if let Some(f) = functions.get_mut(&func)
            && f.blocks.contains_key(&a)
            && f.blocks.contains_key(&b)
        {
            f.cfg.add_edge(a, b, ());
        }
    }
    for (a, blk, b) in cg_edges {
        if functions
            .get(&a)
            .is_some_and(|f| f.blocks.contains_key(&blk))
            && functions.contains_key(&b)
        {
            callgraph.add_edge(a, b, ());
        }
    }
    // One record per cut call site that survived pruning (pruned sites
    // are unreachable padding; the surviving cut marks the real edge).
    for (func, block) in &plan.cuts {
        if let Some(site) = functions
            .get(func)
            .and_then(|f| f.blocks.get(block))
            .and_then(|b| b.insns.last())
            .map(|i| i.addr)
        {
            diagnostic_set.insert(Diagnostic {
                addr: site,
                kind: DiagnosticKind::NoreturnCut,
            });
        }
    }
    for (entry, f) in functions.iter_mut() {
        f.noreturn = plan.noreturn.contains(entry);
    }

    // Pass D: xrefs. Code from direct branch/call targets, data from
    // PC-relative accesses and x86-32 absolute immediates/displacements
    // into a segment, string refs where data lands in a recovered string.
    // Inferred edges add one provenance-marked `InferredCode` xref per
    // resolved site (single-slot) or per unique entry target (tables);
    // the single-slot `Data` slot xref above is retained, and table sites
    // add one `Data` xref per scanned slot.
    let mut xrefs: BTreeSet<(u64, XrefKind, u64)> = BTreeSet::new();
    for (&va, d) in &decoded {
        let target = match d.flow {
            Flow::Branch { target } | Flow::CBranch { target } | Flow::Call { target } => target,
            _ => None,
        };
        if let Some(t) = target {
            xrefs.insert((va, XrefKind::Code, t));
        }
        if let Some(m) = d.insn.mem_target
            && space.contains(m)
        {
            xrefs.insert((va, XrefKind::Data, m));
        }
        // ARM literal-pool loads (`ldr rX, [pc, #imm]`) resolve the pool
        // word above; the word's value is the real pointer, so reference
        // it too. Only the word form carries a pointer: the byte/halfword
        // literal loads read narrower values from the same pool shape.
        if matches!(d.arch, Arch::Arm32 | Arch::Thumb)
            && arm_base_mnem(&d.insn.mnem) == "ldr"
            && let Some(slot) = d.insn.mem_target
            && let Some(raw) = space.file_bytes_at(slot, 4)
        {
            let value = u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]));
            if space.contains(value) {
                xrefs.insert((va, XrefKind::Data, value));
            }
        }
        // Import rows: indirect slot references and direct stub/thunk
        // targets both resolve to the import's slot address.
        if let Some(i) = import_index(&slots, &stubs, target, d.insn.mem_target)
            && let Some(slot) = bin.imports.get(i).and_then(|imp| imp.address)
        {
            xrefs.insert((va, XrefKind::Import, slot));
        }
    }
    // ARM64 `adrp` decodes to its 4K page base; the page offset rides in
    // the next instruction (`add`/`ldr`). Where an adjacent same-block
    // pair resolves, the second instruction references the final address
    // too; the page-base row above is retained as the strict fallback.
    // ARM32 `movw`/`movt` pairs behave the same way (see
    // `resolve_movw_pair`): the low half rides in the first row, the high
    // half in the second. MIPS32 `lui` pairs behave the same way too (see
    // `resolve_mips_pair`): the high half rides in the first row, the low
    // half in the second (`addiu`/`addu`/load/store). RISC-V `auipc`
    // pairs behave the same way too (see `resolve_auipc_pair`): the page
    // rides in `auipc`, the low 12 bits in the next
    // `addi`/`addiw`/`lw`/`ld`/`sw`.
    for f in functions.values() {
        for block in f.blocks.values() {
            for pair in block.insns.windows(2) {
                if let Some(final_addr) = resolve_const_pair(&pair[0], &pair[1])
                    && space.contains(final_addr)
                {
                    xrefs.insert((pair[1].addr, XrefKind::Data, final_addr));
                }
            }
        }
    }
    for (site, target) in &jumps.pairs {
        if resolved_sites.contains(site) {
            xrefs.insert((*site, XrefKind::InferredCode, *target));
        }
    }
    for (site, slot) in &jumps.slots {
        if resolved_sites.contains(site) {
            xrefs.insert((*site, XrefKind::Data, *slot));
        }
    }
    // Loader-supplied plain Mach-O chained-fixup rebase targets
    // (slot -> target) as Data rows, like every other absolute-pointer
    // Data row; authenticated slots never reach this list (see
    // `loader::macho_chained_fixups`). Inserted before string recovery
    // so a target landing on a string also gains its String row below.
    // The per-kind Data cap further down bounds the total.
    for &(slot, target) in &bin.rebase_xrefs {
        if space.contains(slot) && space.contains(target) {
            xrefs.insert((slot, XrefKind::Data, target));
        }
    }
    let mut strings: Vec<StringHit> = Vec::new();
    for seg in &space.all {
        for mut h in strings::extract(
            &seg.data,
            strings::DEFAULT_MIN_LEN,
            strings::DEFAULT_MAX_HITS,
            Some(seg.vaddr),
        ) {
            let (section, executable) = locate_hit(&bin.sections, seg, h.vaddr);
            h.section = section;
            h.executable = executable;
            strings.push(h);
        }
    }
    strings.sort_by_key(|h| h.vaddr.unwrap_or(u64::MAX));
    let spans: Vec<(u64, u64)> = strings
        .iter()
        .filter_map(|h| {
            // String-xref recovery spans the byte-exact classic passes
            // only (ASCII plus ASCII-subset UTF-16). Multibyte hits
            // (UTF-8, BMP letters) are listing coverage: their shifted
            // readings of code and ASCII text would otherwise swallow
            // neighboring classic spans and reroute established string
            // refs, so they never participate in xref recovery.
            let len = match h.encoding {
                Encoding::Ascii => h.value.len() as u64,
                Encoding::Utf16Le | Encoding::Utf16Be => h.value.len() as u64 * 2,
                Encoding::Utf8 | Encoding::Utf16LeBmp | Encoding::Base64 => return None,
            };
            h.vaddr.map(|v| (v, v.wrapping_add(len)))
        })
        .collect();
    let span_index = StringSpanIndex::new(spans);
    let data_tos: Vec<(u64, u64)> = xrefs
        .iter()
        .filter(|(_, k, _)| *k == XrefKind::Data)
        .map(|(f, _, t)| (*f, *t))
        .collect();
    for (from, to) in data_tos {
        if let Some(s) = span_index.lookup(to) {
            xrefs.insert((from, XrefKind::String, s));
        }
    }
    let xrefs: Vec<Xref> = xrefs
        .into_iter()
        .map(|(from, kind, to)| Xref { from, to, kind })
        .collect();
    // Inferred rows count jointly against the `Code` budget so they cannot
    // evade the cap by relabeling; hard budgets stay [`Error::Limit`].
    let code_like = xrefs
        .iter()
        .filter(|x| matches!(x.kind, XrefKind::Code | XrefKind::InferredCode))
        .count();
    if code_like > MAX_XREFS_PER_KIND {
        return Err(Error::Limit(format!(
            "more than {MAX_XREFS_PER_KIND} {:?} xrefs",
            XrefKind::Code
        )));
    }
    for kind in [XrefKind::Data, XrefKind::String, XrefKind::Import] {
        if xrefs.iter().filter(|x| x.kind == kind).count() > MAX_XREFS_PER_KIND {
            return Err(Error::Limit(format!(
                "more than {MAX_XREFS_PER_KIND} {kind:?} xrefs"
            )));
        }
    }

    // Resolved sites leave the diagnostics set; failed and skipped sites
    // keep theirs.
    for site in &resolved_sites {
        diagnostic_set.remove(&Diagnostic {
            addr: *site,
            kind: DiagnosticKind::UnresolvedIndirectJump,
        });
    }
    let mut diagnostics = Diagnostics::collect(diagnostic_set.into_iter().collect(), false, 0);
    diagnostics.inferred_truncated = jumps.truncated;
    diagnostics.inferred_omitted = jumps.omitted;

    Ok(Analysis {
        arch,
        functions,
        callgraph,
        xrefs,
        to_index: OnceLock::new(),
        import_stubs: stubs,
        strings,
        diagnostics,
    })
}

/// Analyze a raw byte blob mapped at `base`, for tests and shellcode.
pub fn analyze_raw(bytes: &[u8], base: u64, arch: Arch, entry: Option<u64>) -> Result<Analysis> {
    let bin = load_raw(bytes, RawOptions { base, arch, entry })?;
    analyze(&bin)
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::noreturn::{Flow, flow_of, is_noreturn_import};
    use super::paging::page_slice;

    #[test]
    fn flow_of_maps_lift_ops() {
        let ret = Insn {
            addr: 0x1000,
            size: 1,
            bytes: vec![0xC3],
            mnem: "ret".to_string(),
            ops: Vec::new(),
            branch_target: None,
            mem_target: None,
            table_base: None,
            import: None,
            target_name: None,
            comment: None,
            string: None,
            operands: Vec::new(),
            thumb: false,
        };
        assert_eq!(flow_of(Arch::X86_64, &ret), Flow::Ret);
        let call = Insn {
            addr: 0x1000,
            size: 5,
            bytes: vec![0xE8, 0, 0, 0, 0],
            mnem: "call".to_string(),
            ops: vec!["0x1005".to_string()],
            branch_target: Some(0x1005),
            mem_target: None,
            table_base: None,
            import: None,
            target_name: None,
            comment: None,
            string: None,
            operands: Vec::new(),
            thumb: false,
        };
        assert_eq!(
            flow_of(Arch::X86_64, &call),
            Flow::Call {
                target: Some(0x1005)
            }
        );
    }

    #[test]
    fn pages_truncate_at_max_rows() {
        let items: Vec<u64> = (0..10).collect();
        assert_eq!(page_slice(&items, 0, usize::MAX).len(), 10);
        assert!(page_slice(&items, 0, 3) == [0, 1, 2]);
        assert!(page_slice(&items, 20, 5).is_empty());
    }

    #[test]
    fn block_id_is_stable() {
        let b = BasicBlock {
            start: 0x2007,
            insns: Vec::new(),
        };
        assert_eq!(b.id(0x2000), "block@0x2000+0x2007");
    }

    #[test]
    fn noreturn_import_names_are_exact() {
        for name in [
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
            // Mach-O `_` prefix convention.
            "_abort",
            "___stack_chk_fail",
            "_pthread_exit",
        ] {
            assert!(is_noreturn_import(name), "{name:?} is noreturn");
        }
        for name in [
            "foo",
            "myexit",
            "exit2",
            "exiting",
            "Exit",
            "ABORT",
            "abort_handler",
            "pthread_create",
            "",
        ] {
            assert!(!is_noreturn_import(name), "{name:?} returns");
        }
    }
}
