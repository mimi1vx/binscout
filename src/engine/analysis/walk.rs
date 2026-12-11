use super::MAX_TOTAL_INSNS;
use super::model::{Diagnostic, DiagnosticKind};
use super::noreturn::{Flow, flow_of};
use super::seeds::{AddrSpace, Decoded, range_start_mode};
use crate::arch::Arch;
use crate::decode::disasm::{Insn, arm_base_mnem, resolve_movw_pair};
use crate::error::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Recursive-descent worklist state shared across seed rounds.
///
/// The project arch rides on each queued seed (see [`Walker::run`]), so
/// the walker itself holds no arch: mixed-mode walks decode each address
/// with its own seed's arch.
pub(super) struct Walker<'a> {
    space: &'a AddrSpace<'a>,
    pub(super) decoded: BTreeMap<u64, Decoded>,
    pub(super) jump_targets: BTreeSet<u64>,
    pub(super) fallthroughs: BTreeSet<u64>,
    pub(super) call_targets: BTreeSet<u64>,
    /// Mode-switch edge targets: direct `blx` immediates and resolved
    /// `bx`-register constants land in the other state, so they start
    /// their own function (see [`Walker::run`]). Without this, one
    /// function would span both modes and snapshot rebuild — which
    /// re-decodes each function under its entry arch — would mis-decode
    /// the switched rows.
    pub(super) switch_targets: BTreeSet<u64>,
    pub(super) diagnostics: BTreeSet<Diagnostic>,
    /// Remaining predicated slots in the open Thumb IT block, with the
    /// address expecting the next one. The single-instruction decoder is
    /// stateless, so the worklist carries the IT state instead; the address
    /// check keeps stale state from predicating unrelated decodes when the
    /// worklist visits out of linear order (a branch into an IT block then
    /// fails open to the old stateless decode).
    it_remaining: u8,
    it_next: Option<u64>,
    /// Last two decoded instructions, for the `bx`-register constant
    /// chain (see [`Walker::bx_const_target`]). Updated on every
    /// successful decode; adjacency guards keep interleaved worklist
    /// paths from fusing unrelated rows.
    prev: Option<Insn>,
    prev_prev: Option<Insn>,
}

impl<'a> Walker<'a> {
    pub(super) fn new(space: &'a AddrSpace<'a>) -> Self {
        Self {
            space,
            decoded: BTreeMap::new(),
            jump_targets: BTreeSet::new(),
            fallthroughs: BTreeSet::new(),
            call_targets: BTreeSet::new(),
            switch_targets: BTreeSet::new(),
            diagnostics: BTreeSet::new(),
            it_remaining: 0,
            it_next: None,
            prev: None,
            prev_prev: None,
        }
    }

    /// Constant and mode of a `bx reg` interworking branch, if the two
    /// linearly-adjacent predecessors materialize the register via
    /// `movw`/`movt` (see [`resolve_movw_pair`]).
    ///
    /// Bit 0 of the constant selects the mode (set is Thumb), the way a
    /// hardware `bx` does; the masked address must hold executable bytes.
    /// Predicated rows never resolve here (callers gate on the IT state),
    /// and anything but an adjacent `movw`/`movt`-then-`bx` triple returns
    /// `None`: register sources, gaps, and mismatched destinations stay
    /// unresolved indirect jumps.
    fn bx_const_target(&self, insn: &Insn) -> Option<(u64, Arch)> {
        let reg = insn.ops.first()?;
        let (prev, prev_prev) = (self.prev.as_ref()?, self.prev_prev.as_ref()?);
        if prev.addr.wrapping_add(u64::from(prev.size)) != insn.addr {
            return None;
        }
        if prev_prev.addr.wrapping_add(u64::from(prev_prev.size)) != prev.addr {
            return None;
        }
        let value = resolve_movw_pair(prev_prev, prev)?;
        if prev.ops.first()? != reg {
            return None;
        }
        self.space.code_bytes(value & !1)?;
        let mode = if value & 1 == 1 {
            Arch::Thumb
        } else {
            Arch::Arm32
        };
        Some((value & !1, mode))
    }

    /// Queue a fallthrough edge, stopping at interworking boundaries.
    ///
    /// A linear path never changes mode: when `next` opens a mapping
    /// range of the other mode, that range has its own seed and the path
    /// stops here instead of decoding those bytes in the wrong mode.
    fn push_fallthrough(&self, stack: &mut Vec<(u64, Arch)>, next: u64, arch: Arch) {
        if range_start_mode(self.space.hints, next).is_some_and(|m| m != arch) {
            return;
        }
        stack.push((next, arch));
    }

    /// Decode from `seeds`, following direct branches, calls, and fallthrough.
    ///
    /// Each seed carries its decode arch: the project arch, a Thumb-mode
    /// ARM seed (bit 0, mapping symbol, or Thumb-function mark), a
    /// direct `blx` target in the other state, or a user seed's explicit
    /// [`SeedMode`]. Direct successors inherit the address's arch, so one
    /// Thumb seed walks Thumb code even inside an ARM32 project; an
    /// address decoded under one arch is never re-decoded under another
    /// (first wins). Linear fallthrough never changes mode: a path
    /// reaching a mapping range of the other mode stops (see
    /// [`Walker::push_fallthrough`]); that range has its own seed.
    ///
    /// Records bounded evidence while walking: executable bytes at a queued
    /// address that do not decode become [`DiagnosticKind::DecodeFailure`],
    /// and decoded branches/calls without a direct target become unresolved
    /// jump/call sites. Valid termination (`Return`) and fallthrough record
    /// nothing. Unmapped queued addresses record nothing: they end that
    /// path, they are not decode failures.
    ///
    /// Returns the newly recorded [`DiagnosticKind::UnresolvedIndirectJump`]
    /// sites (re-inserts of already-known sites are not repeated), so
    /// [`resolve_indirect_jumps`] can queue continuations without rescanning
    /// the whole diagnostic set.
    pub(super) fn run(&mut self, seeds: Vec<(u64, Arch)>) -> Result<Vec<u64>> {
        let mut stack = seeds;
        let mut fresh_jumps: Vec<u64> = Vec::new();
        while let Some((va, item_arch)) = stack.pop() {
            if self.decoded.contains_key(&va) {
                continue;
            }
            if self.decoded.len() >= MAX_TOTAL_INSNS {
                return Err(Error::Limit(format!(
                    "more than {MAX_TOTAL_INSNS} instructions"
                )));
            }
            let Some(bytes) = self.space.code_bytes(va).filter(|b| !b.is_empty()) else {
                continue;
            };
            let insn = match crate::decode::disasm::disasm_first(item_arch, bytes, va) {
                Ok(Some(insn)) => insn,
                Ok(None) => continue,
                Err(Error::Invalid(_)) => {
                    self.diagnostics.insert(Diagnostic {
                        addr: va,
                        kind: DiagnosticKind::DecodeFailure,
                    });
                    continue;
                }
                Err(e) => return Err(e),
            };
            let flow = flow_of(item_arch, &insn);
            // Thumb IT predication: the decoder prints no condition suffix
            // inside an IT block, so a predicated `bx lr` (or `pop {.., pc}`)
            // lifts as an unconditional return. Downgrade predicated
            // terminators to conditional branches: the site keeps its
            // indirect-jump diagnostic and the fallthrough stays reachable.
            // The stored `Insn` keeps its faithful decode; only the flow is
            // predicated (edge building reuses it below).
            let opens_it = if item_arch == Arch::Thumb {
                crate::decode::disasm::it_block_len(&insn.mnem)
            } else {
                None
            };
            let predicated =
                opens_it.is_none() && self.it_remaining > 0 && self.it_next == Some(va);
            if predicated {
                self.it_remaining -= 1;
                self.it_next = Some(va.wrapping_add(u64::from(insn.size)));
            }
            if let Some(n) = opens_it {
                self.it_remaining = n;
                self.it_next = Some(va.wrapping_add(u64::from(insn.size)));
            }
            // Interworking mode switches (32-bit ARM only, unconditional
            // forms): a direct `blx` immediate always changes state, and a
            // `bx reg` whose register the adjacent `movw`/`movt` pair just
            // materialized branches to that constant in bit-0-selected
            // state. Anything else inherits the address's arch.
            let mut flow = flow;
            let mut follow_arch = item_arch;
            if matches!(item_arch, Arch::Arm32 | Arch::Thumb) && !predicated {
                let base = arm_base_mnem(&insn.mnem);
                if base == "blx" && matches!(flow, Flow::Call { target: Some(_) }) {
                    follow_arch = if item_arch == Arch::Arm32 {
                        Arch::Thumb
                    } else {
                        Arch::Arm32
                    };
                } else if base == "bx"
                    && insn.ops.len() == 1
                    && insn.ops[0] != "lr"
                    && insn.ops[0] != "pc"
                    && let Some((target, mode)) = self.bx_const_target(&insn)
                {
                    flow = Flow::Branch {
                        target: Some(target),
                    };
                    follow_arch = mode;
                }
            }
            let flow = if predicated {
                match flow {
                    Flow::Ret => Flow::CBranch { target: None },
                    Flow::Branch { target } => Flow::CBranch { target },
                    other => other,
                }
            } else {
                flow
            };
            match flow {
                Flow::Branch { target: None } | Flow::CBranch { target: None } => {
                    if self.diagnostics.insert(Diagnostic {
                        addr: va,
                        kind: DiagnosticKind::UnresolvedIndirectJump,
                    }) {
                        fresh_jumps.push(va);
                    }
                }
                Flow::Call { target: None } => {
                    self.diagnostics.insert(Diagnostic {
                        addr: va,
                        kind: DiagnosticKind::UnresolvedIndirectCall,
                    });
                }
                _ => {}
            }
            let mut next = va.wrapping_add(u64::from(insn.size));
            if item_arch == Arch::Mips32 && flow.ends_block() {
                // MIPS executes the word after a branch even when the
                // branch is taken (delay slot): decode it as part of this
                // step and continue from the word after it, so the delay
                // slot never starts its own block (see Pass B). A branch
                // in the delay slot is UNPREDICTABLE hardware behavior
                // (assemblers forbid it); its target still joins the walk
                // so coverage stays over- rather than under-approximate.
                let delay = va.wrapping_add(4);
                let mut delay_ok = self.decoded.contains_key(&delay);
                if !delay_ok
                    && let Some(bytes) = self.space.code_bytes(delay).filter(|b| !b.is_empty())
                {
                    match crate::decode::disasm::disasm_first(item_arch, bytes, delay) {
                        Ok(Some(dinsn)) => {
                            let dflow = flow_of(item_arch, &dinsn);
                            match dflow {
                                Flow::Branch { target: Some(t) }
                                | Flow::CBranch { target: Some(t) } => {
                                    self.jump_targets.insert(t);
                                    stack.push((t, item_arch));
                                }
                                Flow::Call { target: Some(t) } => {
                                    self.jump_targets.insert(t);
                                    self.call_targets.insert(t);
                                    stack.push((t, item_arch));
                                }
                                _ => {}
                            }
                            self.decoded.insert(
                                delay,
                                Decoded {
                                    insn: dinsn,
                                    flow: dflow,
                                    arch: item_arch,
                                },
                            );
                            delay_ok = true;
                        }
                        Ok(None) => {}
                        Err(Error::Invalid(_)) => {
                            self.diagnostics.insert(Diagnostic {
                                addr: delay,
                                kind: DiagnosticKind::DecodeFailure,
                            });
                        }
                        Err(e) => return Err(e),
                    }
                }
                if delay_ok {
                    next = delay.wrapping_add(4);
                }
            }
            match flow {
                Flow::Seq => self.push_fallthrough(&mut stack, next, item_arch),
                Flow::Branch { target } => {
                    if let Some(t) = target {
                        self.jump_targets.insert(t);
                        if follow_arch != item_arch {
                            self.switch_targets.insert(t);
                        }
                        stack.push((t, follow_arch));
                    }
                }
                Flow::CBranch { target } => {
                    if let Some(t) = target {
                        self.jump_targets.insert(t);
                        stack.push((t, item_arch));
                    }
                    self.fallthroughs.insert(next);
                    self.push_fallthrough(&mut stack, next, item_arch);
                }
                Flow::Call { target } => {
                    if let Some(t) = target {
                        self.jump_targets.insert(t);
                        self.call_targets.insert(t);
                        if follow_arch != item_arch {
                            self.switch_targets.insert(t);
                        }
                        stack.push((t, follow_arch));
                    }
                    self.fallthroughs.insert(next);
                    self.push_fallthrough(&mut stack, next, item_arch);
                }
                Flow::Ret => {}
            }
            if matches!(item_arch, Arch::Arm32 | Arch::Thumb) {
                self.prev_prev = self.prev.take();
                self.prev = Some(insn.clone());
            }
            self.decoded.insert(
                va,
                Decoded {
                    insn,
                    flow,
                    arch: item_arch,
                },
            );
        }
        Ok(fresh_jumps)
    }
}

/// Owner entry for an address: greatest entry at or below `va`.
///
/// `entries` must be sorted ascending (as built in [`crate::engine::analysis::analyze`]).
/// Addresses below the first entry — and every address when `entries`
/// is empty — have no owner (`None`), matching
/// [`crate::engine::analysis::Analysis::containing_function`], which reports `None` there so
/// block ownership and `func`/`blocks` lookups agree. Binary search,
/// so block/edge attribution is `O(log F)` per lookup instead of
/// `O(F)`.
#[must_use]
pub fn function_owner(entries: &[u64], va: u64) -> Option<u64> {
    let idx = entries.partition_point(|e| *e <= va);
    if idx == 0 {
        None
    } else {
        Some(entries[idx - 1])
    }
}
