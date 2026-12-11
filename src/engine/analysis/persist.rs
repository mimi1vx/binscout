use super::graph::{Analysis, BasicBlock, Function};
use super::imports::{collect_stubs, import_index, import_slots, macho_import_stubs};
use super::model::{Diagnostics, DiscoveryReason, Xref};
use super::noreturn::{Flow, flow_of, is_noreturn_import, plan_noreturn};
use super::seeds::AddrSpace;
use super::{MAX_DIAGNOSTICS, MAX_FUNCTIONS};
use crate::arch::Arch;
use crate::error::{Error, Result};
use crate::format::loader::{BinaryFormat, LoadedBinary};
use crate::scan::strings::StringHit;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Persisted block shape: address range, per-instruction boundaries, and
/// successors — no rendered instructions.
///
/// Snapshots store layouts and re-decode instructions from the binary on
/// open (see [`rebuild`]): caching rendered [`crate::decode::disasm::Insn`] rows as JSON made a
/// 1.5 MB binary produce a 70+ MB snapshot, so derived text is never
/// persisted. Boundaries are per instruction (not just the range) because
/// recursive descent can record overlapping decodes of one region from
/// different paths; replaying each recorded address reproduces the block
/// bit-identically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockLayout {
    /// Address of the first instruction.
    pub start: u64,
    /// End address (one past the last byte).
    pub end: u64,
    /// `(address, size)` of every instruction in address order.
    pub insns: Vec<InsnLayout>,
    /// Successor block starts.
    pub succs: Vec<u64>,
    /// Inferred successor block starts from resolved single-slot indirect
    /// jumps and guarded table entries; direct successors stay in
    /// [`BlockLayout::succs`].
    ///
    /// Defaults to empty so layouts written before inference still decode;
    /// such snapshots never hit the cache (their analysis revision
    /// mismatches) and re-analyze instead.
    #[serde(default)]
    pub inferred_succs: Vec<u64>,
}

/// Persisted instruction boundary: address plus byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsnLayout {
    /// Virtual address of the first byte.
    pub addr: u64,
    /// Length in bytes.
    pub size: u8,
}

/// Persisted function shape: entry, name, callees, and block layouts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionLayout {
    /// Function entry address.
    pub entry: u64,
    /// Export name or rename, if any.
    pub name: Option<String>,
    /// Sorted direct callees.
    pub calls: Vec<u64>,
    /// Block layouts in address order.
    pub blocks: Vec<BlockLayout>,
    /// Sorted, deduplicated discovery reasons.
    ///
    /// Defaults to empty so layouts written before provenance tracking
    /// still decode; such snapshots never hit the cache (their analysis
    /// revision mismatches) and re-analyze instead.
    #[serde(default)]
    pub reasons: Vec<DiscoveryReason>,
    /// Canonical decode-arch override (`"arm32"`/`"thumb"`), if the
    /// function decoded under a user seed mode rather than the project
    /// arch.
    ///
    /// Defaults to `None` (project arch) so older rows still decode;
    /// such snapshots never hit the cache (their analysis revision
    /// mismatches) and re-analyze instead.
    #[serde(default)]
    pub arch: Option<String>,
}

/// Flatten an analysis into persistable layouts.
///
/// Successor lists and call targets are sorted so snapshots are
/// deterministic across processes.
#[must_use]
pub fn layout(analysis: &Analysis) -> Vec<FunctionLayout> {
    analysis
        .functions
        .values()
        .map(|f| {
            let mut calls = analysis.calls_of(f.entry);
            calls.sort_unstable();
            let blocks = f
                .blocks
                .values()
                .map(|b| {
                    let mut succs = f.successors(b.start);
                    succs.sort_unstable();
                    let insns = b
                        .insns
                        .iter()
                        .map(|i| InsnLayout {
                            addr: i.addr,
                            size: i.size,
                        })
                        .collect();
                    let inferred_succs: Vec<u64> = f.inferred_succs(b.start);
                    BlockLayout {
                        start: b.start,
                        end: b.end(),
                        insns,
                        succs,
                        inferred_succs,
                    }
                })
                .collect();
            FunctionLayout {
                entry: f.entry,
                name: f.name.clone(),
                calls,
                blocks,
                reasons: f.reason_list(),
                arch: match f.decode_arch {
                    Some(a) if a != analysis.arch => {
                        Some(crate::project::store::arch_name(a).to_string())
                    }
                    _ => None,
                },
            }
        })
        .collect()
}

/// Rebuild an analysis from persisted layouts by re-decoding each recorded
/// instruction address from `bin`.
///
/// Each address decodes independently with [`crate::decode::disasm::disasm_first`]
/// exactly as the analysis walker does, so the reproduced instructions are
/// bit-identical to a fresh analysis of the same bytes — including blocks
/// where recursive descent recorded overlapping decodes from different
/// paths. A boundary that does not decode, or decodes to a different size,
/// is snapshot corruption and errors with [`Error::Storage`]. Total range
/// bytes are bounded by the mapped segments, so a forged snapshot cannot
/// decode past the binary.
///
/// `diagnostics` records are sorted, deduplicated, and capped at
/// [`MAX_DIAGNOSTICS`] via [`Diagnostics::collect`].
///
/// # Errors
/// [`Error::Storage`] on corrupt layouts (unknown function references are
/// dropped as in [`crate::engine::analysis::analyze`], but undecodable ranges error),
/// [`Error::Limit`] when layouts exceed analysis budgets.
pub fn rebuild(
    arch: Arch,
    bin: &LoadedBinary,
    functions: &[FunctionLayout],
    call_edges: &[(u64, u64)],
    xrefs: Vec<Xref>,
    strings: Vec<StringHit>,
    diagnostics: Diagnostics,
) -> Result<Analysis> {
    if functions.len() > MAX_FUNCTIONS {
        return Err(Error::Limit(format!("more than {MAX_FUNCTIONS} functions")));
    }
    if diagnostics.records.len() > MAX_DIAGNOSTICS + diagnostics.omitted {
        // Defensive: a forged snapshot cannot smuggle an unbounded list;
        // the db reader already caps rows, this guards direct callers.
        return Err(Error::Limit(format!(
            "more than {MAX_DIAGNOSTICS} diagnostics"
        )));
    }
    let space = AddrSpace::new(bin);
    let mapped: u64 = bin.segments.iter().map(|s| s.data.len() as u64).sum();
    let mut ranged: u64 = 0;
    let mut rebuilt: BTreeMap<u64, Function> = BTreeMap::new();
    for f in functions {
        let mut blocks: BTreeMap<u64, BasicBlock> = BTreeMap::new();
        let mut edges: Vec<(u64, u64)> = Vec::new();
        let mut inferred: Vec<(u64, u64)> = Vec::new();
        let func_arch = f
            .arch
            .as_deref()
            .map(crate::project::store::parse_arch)
            .transpose()?
            .unwrap_or(arch);
        for b in &f.blocks {
            let len = b.end.wrapping_sub(b.start);
            ranged = ranged
                .checked_add(len)
                .filter(|m| *m <= mapped)
                .ok_or_else(|| {
                    Error::Storage(format!(
                        "snapshot block {:#x} exceeds mapped bytes",
                        b.start
                    ))
                })?;
            blocks.insert(b.start, decode_block(func_arch, &space, b)?);
            edges.extend(b.succs.iter().map(|s| (b.start, *s)));
            inferred.extend(b.inferred_succs.iter().map(|s| (b.start, *s)));
        }
        rebuilt.insert(
            f.entry,
            Function::from_parts(
                f.entry,
                f.name.clone(),
                blocks,
                &edges,
                f.reasons.clone(),
                &inferred,
                (func_arch != arch).then_some(func_arch),
            ),
        );
    }
    Ok({
        let mut analysis =
            Analysis::from_parts(arch, rebuilt, call_edges, xrefs, strings, diagnostics);
        // Snapshots persist layouts, not rendered rows: re-decoded
        // instructions need the same import tags and stub map `analyze`
        // applies, so cached opens answer identically to fresh ones.
        let slots = import_slots(bin);
        let stubs: BTreeMap<u64, usize> = if bin.format == BinaryFormat::MachO {
            macho_import_stubs(bin)
        } else if matches!(arch, Arch::X86_64 | Arch::X86_32) {
            collect_stubs(
                analysis
                    .functions
                    .values()
                    .flat_map(|f| f.blocks.values())
                    .flat_map(|b| b.insns.iter())
                    .map(|insn| {
                        (
                            insn.addr,
                            flow_of(arch, insn),
                            insn.mem_target,
                            insn.mnem.as_str(),
                            insn.size,
                        )
                    }),
                &slots,
            )
        } else {
            BTreeMap::new()
        };
        for f in analysis.functions.values_mut() {
            for b in f.blocks.values_mut() {
                for insn in &mut b.insns {
                    if let Some(i) =
                        import_index(&slots, &stubs, insn.branch_target, insn.mem_target)
                        && let Some(imp) = bin.imports.get(i)
                    {
                        insn.import = Some(imp.name.clone());
                    }
                }
            }
        }
        // Noreturn flags over the replayed graphs: the persisted edges
        // already exclude cut fall-throughs and pruned blocks are absent,
        // so the same fixpoint over fresh lifts reproduces the flags of
        // a fresh analysis (see `plan_noreturn`).
        let mut flows: BTreeMap<(u64, u64), Flow> = BTreeMap::new();
        for (entry, f) in &analysis.functions {
            let func_arch = f.decode_arch.unwrap_or(arch);
            for (start, block) in &f.blocks {
                if let Some(last) = block.insns.last() {
                    flows.insert((*entry, *start), flow_of(func_arch, last));
                }
            }
        }
        let mut seeds = BTreeSet::new();
        for (&site, &i) in &stubs {
            if analysis.functions.contains_key(&site)
                && let Some(imp) = bin.imports.get(i)
                && is_noreturn_import(&imp.name)
            {
                seeds.insert(site);
            }
        }
        let plan = plan_noreturn(&analysis.functions, &flows, &seeds);
        for (entry, f) in analysis.functions.iter_mut() {
            f.noreturn = plan.noreturn.contains(entry);
        }
        analysis.import_stubs = stubs;
        analysis
    })
}

/// Re-decode one persisted block instruction by instruction.
///
/// Replays every recorded `(address, size)` boundary independently, so
/// overlapping decodes reproduce exactly. Anything but a clean replay that
/// ends at the stored `end` is corruption.
fn decode_block(arch: Arch, space: &AddrSpace, layout: &BlockLayout) -> Result<BasicBlock> {
    let mut insns = Vec::with_capacity(layout.insns.len());
    for boundary in &layout.insns {
        let bytes = space.code_bytes(boundary.addr).ok_or_else(|| {
            Error::Storage(format!(
                "snapshot block {:#x} leaves executable bytes",
                layout.start
            ))
        })?;
        let Some(insn) =
            crate::decode::disasm::disasm_first(arch, bytes, boundary.addr).map_err(|e| {
                Error::Storage(format!(
                    "snapshot block {:#x} does not decode: {e}",
                    layout.start
                ))
            })?
        else {
            return Err(Error::Storage(format!(
                "snapshot block {:#x} has no bytes at {:#x}",
                layout.start, boundary.addr
            )));
        };
        if insn.size != boundary.size {
            return Err(Error::Storage(format!(
                "snapshot block {:#x} decodes {:#x} as {} bytes, not {}",
                layout.start, boundary.addr, insn.size, boundary.size
            )));
        }
        insns.push(insn);
    }
    let block = BasicBlock {
        start: layout.start,
        insns,
    };
    if block.end() != layout.end {
        return Err(Error::Storage(format!(
            "snapshot block {:#x} ends at {:#x}, not {:#x}",
            layout.start,
            block.end(),
            layout.end
        )));
    }
    Ok(block)
}
