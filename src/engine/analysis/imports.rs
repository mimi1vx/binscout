use super::noreturn::Flow;
use crate::format::loader::{BinaryFormat, LoadedBinary};
use std::collections::BTreeMap;

/// Import slot map: slot VA to `imports` index for PE/ELF binaries.
///
/// Slots are the loader-resolved call pointers (PE IAT, ELF GOT; see
/// [`ImportRef::address`](crate::format::loader::ImportRef::address)). Mach-O
/// addresses are code stubs rather than slots, so they stay out: a data
/// reference can never legitimately target them.
#[must_use]
pub fn import_slots(bin: &LoadedBinary) -> BTreeMap<u64, usize> {
    if !matches!(bin.format, BinaryFormat::Pe | BinaryFormat::Elf) {
        return BTreeMap::new();
    }
    let mut map = BTreeMap::new();
    for (i, imp) in bin.imports.iter().enumerate() {
        if let Some(slot) = imp.address {
            map.entry(slot).or_insert(i);
        }
    }
    map
}

/// Import index serving one call site, if any.
///
/// Indirect sites match by slot (`mem_target`); direct sites match by
/// PLT-stub/thunk target (`branch_target` against `stubs`). The slot rule
/// runs first so a site carrying both resolves to the slot.
#[must_use]
pub fn import_index(
    slots: &BTreeMap<u64, usize>,
    stubs: &BTreeMap<u64, usize>,
    branch_target: Option<u64>,
    mem_target: Option<u64>,
) -> Option<usize> {
    if let Some(m) = mem_target
        && let Some(&i) = slots.get(&m)
    {
        return Some(i);
    }
    if let Some(t) = branch_target
        && let Some(&i) = stubs.get(&t)
    {
        return Some(i);
    }
    None
}

/// Mach-O stub map: stub-entry VA to `imports` index, for direct calls.
///
/// Mach-O loader addresses are code stubs (unlike PE/ELF data slots), so
/// [`import_slots`] stays empty for Mach-O; direct `bl`/`call` targets
/// resolve through this map instead (see [`import_index`]). First import
/// wins on duplicate addresses; the loader never double-maps, so this is
/// a backstop for direct API use.
pub(super) fn macho_import_stubs(bin: &LoadedBinary) -> BTreeMap<u64, usize> {
    let mut stubs = BTreeMap::new();
    if bin.format != BinaryFormat::MachO {
        return stubs;
    }
    for (i, imp) in bin.imports.iter().enumerate() {
        if let Some(addr) = imp.address {
            stubs.entry(addr).or_insert(i);
        }
    }
    stubs
}

/// PLT-stub/import-thunk sites from decoded rows: `jmp [slot]` address
/// to `imports` index (x86 only; snapshot rebuilds run the same
/// predicate over re-decoded rows).
///
/// A bare `jmp` with no direct target whose slot resolves is a stub;
/// calls through slots are callers, not stubs. A CET `endbr32`/`endbr64`
/// immediately before the jump (`.plt.sec` entries) maps too, so direct
/// calls landing on the `endbr` resolve to the same import.
pub(super) fn collect_stubs<'a>(
    rows: impl Iterator<Item = (u64, Flow, Option<u64>, &'a str, u8)>,
    slots: &BTreeMap<u64, usize>,
) -> BTreeMap<u64, usize> {
    // No import slots, no stubs: every match below needs `slots.get(&m)`,
    // so skipping the walk (and the caller's per-row flow computation)
    // is exact, not a heuristic.
    if slots.is_empty() {
        return BTreeMap::new();
    }
    let mut stubs = BTreeMap::new();
    let mut prev: Option<(u64, &'a str, u8)> = None;
    for (addr, flow, mem, mnem, size) in rows {
        if matches!(flow, Flow::Branch { target: None })
            && let Some(m) = mem
            && let Some(&i) = slots.get(&m)
        {
            stubs.insert(addr, i);
            if let Some((pa, pm, ps)) = prev
                && (pm == "endbr64" || pm == "endbr32")
                && pa.wrapping_add(ps as u64) == addr
            {
                stubs.insert(pa, i);
            }
        }
        prev = Some((addr, mnem, size));
    }
    stubs
}
