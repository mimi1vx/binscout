//! Mach-O readers: entry and stub resolution, chained fixups,
//! function starts, and fat-slice selection.

use std::collections::HashMap;

use object::{FileKind, Object, ObjectSegment};

use super::debuginfo;
use super::{
    BinaryFormat, ImportRef, LoadedBinary, MAX_FUNC_STARTS, MAX_IMPORTS, MAX_RELOCS, load_object,
};
use crate::error::{Error, Result};

const LC_SEGMENT: u32 = 0x1;
const LC_SEGMENT_64: u32 = 0x19;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const MAX_COMMANDS: u32 = 4096;
// `object` cputypes for the stub shapes decoded below.
const CPU_TYPE_I386: u32 = 7;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
// Section type mask (`SECTION_TYPE`) and `S_SYMBOL_STUBS` per mach-o/loader.h.
const SECTION_TYPE: u32 = 0xff;
const S_SYMBOL_STUBS: u32 = 0x8;

/// Map a Mach-O `LC_MAIN` file-offset entry to its VA.
///
/// `object` 0.40 `entry()` returns `LC_MAIN.entryoff` raw, but the spec
/// defines it as a file (`__TEXT`) offset, so real `LC_MAIN` binaries would
/// seed a bogus entry. Translate through the segment map; anything else
/// (other formats, `LC_UNIXTHREAD` images with no `LC_MAIN`, unmapped
/// offsets) keeps the reported value.
pub(super) fn macho_entry_va(
    file: &object::File<'_>,
    bytes: &[u8],
    format: BinaryFormat,
    raw: u64,
) -> u64 {
    if format != BinaryFormat::MachO {
        return raw;
    }
    let Some(entryoff) = macho_lc_main_entryoff(bytes) else {
        return raw;
    };
    for seg in file.segments() {
        let (off, size) = seg.file_range();
        if size > 0
            && entryoff >= off
            && entryoff - off < size
            && let Some(va) = seg.address().checked_add(entryoff - off)
        {
            return va;
        }
    }
    raw
}

/// `LC_MAIN.entryoff` from thin Mach-O `bytes`, or `None` when absent or
/// truncated.
///
/// Bounds-checked walk mirroring [`macho_has_chained_fixups`]: hostile
/// `ncmds` cannot loop, and anything unreadable vetoes (the caller keeps
/// the reported entry value).
fn macho_lc_main_entryoff(bytes: &[u8]) -> Option<u64> {
    const LC_MAIN: u32 = 0x8000_0028;
    if bytes.len() < 32 {
        return None;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let header: usize = match magic {
        0xFEED_FACE => 28,
        0xFEED_FACF => 32,
        _ => return None,
    };
    let ncmds = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    if ncmds > MAX_COMMANDS {
        return None;
    }
    let mut off = header;
    for _ in 0..ncmds {
        if off.saturating_add(8) > bytes.len() {
            return None;
        }
        let cmd = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let cmdsize = u32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        if cmdsize < 8 {
            return None;
        }
        if cmd == LC_MAIN {
            if off.saturating_add(24) > bytes.len() {
                return None;
            }
            return Some(u64::from_le_bytes(
                bytes[off + 8..off + 16].try_into().ok()?,
            ));
        }
        off = off.saturating_add(cmdsize as usize);
        if off > bytes.len() {
            return None;
        }
    }
    None
}

/// Derive Mach-O stub entry addresses in import order, or `None` on any doubt.
///
/// Each `__stubs`/`__auth_stubs` entry resolves through its section's
/// `reserved1` (the starting index into the `LC_DYSYMTAB` indirect symbol
/// table) plus the entry position: indirect entry → symtab index → symbol
/// name, matched against the import of the same name. Positional pairing
/// would misattribute whenever symtab order differs from indirect-table
/// order (the symtab import path reports undefined symbols in symtab
/// order), so every stub must name-match exactly one still-unmapped import.
/// Every other guard vetoes the whole mapping rather than guessing: thin
/// little-endian Mach-O magic, no `LC_DYLD_CHAINED_FIXUPS` (chained fixups
/// reorder binds away from stub order), at least one stub section of type
/// `S_SYMBOL_STUBS` in a `__TEXT*` segment with a nonzero `reserved2`
/// stride dividing its size, checked entry arithmetic, total entries
/// exactly equal to the import count, and a bounds-checked symtab/indirect
/// table behind every lookup. Real binaries routinely fail the count guard:
/// `/bin/ls` (arm64e) carries 84 `__auth_stubs` for 90 chained-fixup
/// imports, and its x86_64 slice 84 `__stubs` for 91 `LC_DYLD_INFO` imports
/// (stub-less data binds have no entry).
pub(super) fn macho_stub_addresses(bytes: &[u8], imports: &[ImportRef]) -> Option<Vec<u64>> {
    const LC_SYMTAB: u32 = 0x2;
    const LC_DYSYMTAB: u32 = 0xB;
    if imports.is_empty() || imports.len() > MAX_IMPORTS {
        return None;
    }
    if !is_thin_le_macho(bytes) {
        return None;
    }
    if macho_has_chained_fixups(bytes) != Some(false) {
        return None;
    }
    let is64 = bytes
        .get(0..4)
        .is_some_and(|m| m == 0xFEED_FACFu32.to_le_bytes());
    let get32 = |off: usize| -> Option<u32> {
        let b: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(b))
    };
    let get64 = |off: usize| -> Option<u64> {
        let b: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
        Some(u64::from_le_bytes(b))
    };
    let ncmds = get32(16)?;
    if ncmds > MAX_COMMANDS {
        return None;
    }
    // Stub sections first: symbol/indirect tables may come later in command
    // order, so collect (base address, entry count, indirect start, stride)
    // here and resolve names after the walk.
    let mut sections: Vec<(u64, u64, u32, u64)> = Vec::new();
    let mut total: u64 = 0;
    let mut symtab: Option<(usize, usize, usize, usize)> = None;
    let mut indirect: Option<(usize, usize)> = None;
    let mut off = if is64 { 32usize } else { 28usize };
    for _ in 0..ncmds {
        let base = off;
        let cmd = get32(base)?;
        let cmdsize = get32(base + 4)? as usize;
        if cmdsize < 8 || base.checked_add(cmdsize)? > bytes.len() {
            return None;
        }
        match cmd {
            LC_SYMTAB => {
                if symtab.is_some() {
                    return None;
                }
                symtab = Some((
                    get32(base + 8)? as usize,
                    get32(base + 12)? as usize,
                    get32(base + 16)? as usize,
                    get32(base + 20)? as usize,
                ));
            }
            LC_DYSYMTAB => {
                if indirect.is_some() {
                    return None;
                }
                indirect = Some((get32(base + 56)? as usize, get32(base + 60)? as usize));
            }
            LC_SEGMENT | LC_SEGMENT_64 => {
                if (cmd == LC_SEGMENT_64) != is64 {
                    return None;
                }
                let (nsects, sect_off, sect_len) = if is64 {
                    (get32(base + 64)? as usize, base + 72, 80usize)
                } else {
                    (get32(base + 48)? as usize, base + 56, 68usize)
                };
                if nsects.checked_mul(sect_len)?.checked_add(sect_off - base)? > cmdsize {
                    return None;
                }
                for s in 0..nsects {
                    let sec = sect_off + s * sect_len;
                    let name_end = bytes
                        .get(sec..sec + 16)?
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(16);
                    let name = bytes.get(sec..sec + name_end)?;
                    if name != b"__stubs" && name != b"__auth_stubs" {
                        continue;
                    }
                    if !bytes.get(sec + 16..sec + 32)?.starts_with(b"__TEXT") {
                        return None;
                    }
                    let (addr, size) = if is64 {
                        (get64(sec + 32)?, get64(sec + 40)?)
                    } else {
                        (u64::from(get32(sec + 32)?), u64::from(get32(sec + 36)?))
                    };
                    let flags_off = if is64 { sec + 64 } else { sec + 56 };
                    let flags = get32(flags_off)?;
                    let reserved1 = get32(flags_off + 4)?;
                    let stride = get32(flags_off + 8)?;
                    if flags & SECTION_TYPE != S_SYMBOL_STUBS || stride == 0 {
                        return None;
                    }
                    let stride = u64::from(stride);
                    if size == 0 || size % stride != 0 {
                        return None;
                    }
                    let count = size / stride;
                    total = total.checked_add(count)?;
                    if total > imports.len() as u64 {
                        return None;
                    }
                    sections.push((addr, count, reserved1, stride));
                }
            }
            _ => {}
        }
        off = base + cmdsize;
    }
    if total != imports.len() as u64 {
        return None;
    }
    let (symoff, nsyms, stroff, strsize) = symtab?;
    let (indirectoff, nindirect) = indirect?;
    let nlist = if is64 { 16usize } else { 12usize };
    if nsyms.checked_mul(nlist)?.checked_add(symoff)? > bytes.len()
        || strsize.checked_add(stroff)? > bytes.len()
        || nindirect.checked_mul(4)?.checked_add(indirectoff)? > bytes.len()
    {
        return None;
    }
    let str_end = stroff + strsize;
    // Queue of import positions per name: each stub takes the first
    // still-unmapped import of its resolved name.
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, imp) in imports.iter().enumerate() {
        by_name.entry(imp.name.as_str()).or_default().push(i);
    }
    for positions in by_name.values_mut() {
        positions.reverse();
    }
    let mut addrs: Vec<u64> = vec![0; imports.len()];
    let mut mapped = 0usize;
    for (base_addr, count, reserved1, stride) in sections {
        for i in 0..count {
            let table_idx = (u64::from(reserved1)).checked_add(i)? as usize;
            if table_idx >= nindirect {
                return None;
            }
            let sym = get32(indirectoff + table_idx * 4)? as usize;
            if sym >= nsyms {
                return None;
            }
            let strx = get32(symoff + sym * nlist)? as usize;
            if strx >= strsize {
                return None;
            }
            let name_len = bytes
                .get(stroff + strx..str_end)?
                .iter()
                .position(|&b| b == 0)?;
            let raw = bytes.get(stroff + strx..stroff + strx + name_len)?;
            // Same lossy decode the import names went through, so the
            // comparison cannot disagree on non-UTF-8 bytes.
            let want = String::from_utf8_lossy(raw).into_owned();
            let addr = base_addr.checked_add(i.checked_mul(stride)?)?;
            let imp = by_name.get_mut(want.as_str()).and_then(Vec::pop)?;
            addrs[imp] = addr;
            mapped += 1;
        }
    }
    if mapped != imports.len() {
        return None;
    }
    Some(addrs)
}

/// Stub decode shapes for [`macho_chained_fixups`].
#[derive(Clone, Copy)]
enum ChainedStubArch {
    Aarch64,
    X86_64,
    X86_32,
}

/// Outcome of [`macho_chained_fixups`]: the bind-derived stub mapping
/// (`None` on any doubt, exactly as the stub-only walker behaved) plus
/// every plain rebase target collected during the same walk.
pub(super) struct ChainedFixupsOutcome {
    pub(super) stubs: Option<Vec<Option<u64>>>,
    pub(super) rebases: Vec<(u64, u64)>,
}

/// Walk `LC_DYLD_CHAINED_FIXUPS` for stub entry addresses through binds
/// and plain rebase targets for data xrefs, or `None` on structural
/// doubt (bad magic, truncated commands/payload: no outcome at all).
///
/// Modern arm64/x86_64 macOS images (macOS 12+) bind through chained fixups
/// instead of the `LC_DYSYMTAB` indirect table, so [`macho_stub_addresses`]
/// vetoes them. This path recovers the same `import.address` stub mapping
/// without the indirect table:
/// 1. Walk the load commands for the chained-fixups payload offset/size,
///    the segments (`vmaddr`/`fileoff`/`filesize`, in command order), and
///    the `__stubs`/`__auth_stubs` sections (same name/segment/type guards
///    as the classic path, but a non-conforming section is skipped rather
///    than vetoing the whole mapping).
/// 2. Parse the payload with the `object` crate's chained-fixups walker and
///    collect every bind fixup as slot VA (`vmaddr + chain offset`) to
///    import-table ordinal. All pointer formats the walker supports resolve
///    here (`DYLD_CHAINED_PTR_64`, `_64_OFFSET`, `_32`, and the `ARM64E*`
///    family); authenticated binds map by ordinal like plain ones — pointer
///    signing is never verified, only read. Plain (non-authenticated)
///    rebase fixups in userland pointer formats (`ARM64E`, `PTR_64`,
///    `PTR_32`, `PTR_64_OFFSET`, `ARM64E_USERLAND`,
///    `ARM64E_USERLAND24`, plus plain segmented rebases) are collected
///    alongside as `(slot VA, target VA)`: `object` normalizes each
///    format's target to a vm offset from the `__TEXT` preferred base
///    (mirroring dyld's own parser), so the target VA is
///    `text_base + target_offset`. Authenticated rebase slots and
///    cache/firmware/kernel formats (targets are not image-relative)
///    are skipped, never mis-decoded, and targets outside every
///    segment's file-backed range are dropped — every collected pair
///    is exact. Collection is capped at [`MAX_RELOCS`] and never vetoes
///    the stub mapping; a dead chain tail keeps the entries already
///    walked, exactly like binds.
/// 3. Translate ordinals to `imports` positions by replaying the table in
///    order while skipping `BIND_SPECIAL_DYLIB_SELF` entries, exactly as
///    `object`'s own import iterator does; a surviving count mismatch
///    vetoes the mapping.
/// 4. Decode each stub entry's first instructions to the GOT slot it loads
///    (arm64 `adrp` + 64-bit `ldr`, x86-64 `jmp [rip+disp]`, x86-32 absolute
///    `jmp [addr]`; see [`chained_stub_slot`]) and assign the entry address
///    to that slot's import.
///
/// Mapping is per-stub best-effort: entries that fail to decode, load an
/// unbound slot, or point outside the import table leave their import at
/// `None` (data-only binds with no stub, the real-`/bin/ls` shape, stay
/// `None` rather than vetoing the mapped ones). Two whole-mapping vetoes
/// remain: zero mapped stubs, and two stubs resolving to one import
/// (ambiguous, never guessed).
///
/// Out of scope: 32-bit ARM stubs (no chained-fixups ARM32/Thumb shape is
/// decoded — old 32-bit images still use the indirect table) and stubs
/// whose slot load is not the entry's first instruction pair. ObjC
/// fixups are plain rebases and collected like any other.
pub(super) fn macho_chained_fixups(
    bytes: &[u8],
    imports: &[ImportRef],
) -> Option<ChainedFixupsOutcome> {
    use object::read::macho::{DyldChainedFixups, Fixup};
    // The stub mapping needs a plausible import table; rebase
    // collection does not (a bind-free image can still carry rebases).
    let stubs_possible = !imports.is_empty() && imports.len() <= MAX_IMPORTS;
    if !is_thin_le_macho(bytes) {
        return None;
    }
    if macho_has_chained_fixups(bytes) != Some(true) {
        return None;
    }
    let is64 = bytes
        .get(0..4)
        .is_some_and(|m| m == 0xFEED_FACFu32.to_le_bytes());
    let stub_arch = match bytes.get(4..8) {
        Some(m) if m == CPU_TYPE_ARM64.to_le_bytes() => ChainedStubArch::Aarch64,
        Some(m) if m == CPU_TYPE_X86_64.to_le_bytes() => ChainedStubArch::X86_64,
        Some(m) if m == CPU_TYPE_I386.to_le_bytes() => ChainedStubArch::X86_32,
        _ => return None,
    };
    let get32 = |off: usize| -> Option<u32> {
        let b: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(b))
    };
    let get64 = |off: usize| -> Option<u64> {
        let b: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
        Some(u64::from_le_bytes(b))
    };
    let ncmds = get32(16)?;
    if ncmds > MAX_COMMANDS {
        return None;
    }
    // Segments in command order (the chain walk indexes them positionally),
    // stub sections, and the fixups payload range.
    let mut segments: Vec<(u64, usize, usize)> = Vec::new();
    let mut sections: Vec<(u64, u64, u64)> = Vec::new();
    let mut chained: Option<(usize, usize)> = None;
    // Preferred load address for rebase target normalization: the
    // `__TEXT` segment's vmaddr (object/dyld semantics), not simply the
    // first command's — `__PAGEZERO` leads most real images at vmaddr 0.
    let mut text_segment_base: Option<u64> = None;
    let mut off = if is64 { 32usize } else { 28usize };
    for _ in 0..ncmds {
        let base = off;
        let cmd = get32(base)?;
        let cmdsize = get32(base + 4)? as usize;
        if cmdsize < 8 || base.checked_add(cmdsize)? > bytes.len() {
            return None;
        }
        match cmd {
            LC_DYLD_CHAINED_FIXUPS => {
                if chained.is_some() {
                    return None;
                }
                chained = Some((get32(base + 8)? as usize, get32(base + 12)? as usize));
            }
            LC_SEGMENT | LC_SEGMENT_64 => {
                if (cmd == LC_SEGMENT_64) != is64 {
                    return None;
                }
                let (vmaddr, fileoff, filesize, nsects, sect_off, sect_len) = if is64 {
                    (
                        get64(base + 24)?,
                        get32(base + 40)? as usize,
                        get32(base + 48)? as usize,
                        get32(base + 64)? as usize,
                        base + 72,
                        80usize,
                    )
                } else {
                    (
                        u64::from(get32(base + 24)?),
                        get32(base + 32)? as usize,
                        get32(base + 36)? as usize,
                        get32(base + 48)? as usize,
                        base + 56,
                        68usize,
                    )
                };
                if nsects.checked_mul(sect_len)?.checked_add(sect_off - base)? > cmdsize {
                    return None;
                }
                let seg_name_end = bytes
                    .get(base + 8..base + 24)?
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(16);
                let seg_name = bytes.get(base + 8..base + 8 + seg_name_end)?;
                if text_segment_base.is_none() && seg_name.starts_with(b"__TEXT") {
                    text_segment_base = Some(vmaddr);
                }
                segments.push((vmaddr, fileoff, filesize));
                for s in 0..nsects {
                    let sec = sect_off + s * sect_len;
                    let name_end = bytes
                        .get(sec..sec + 16)?
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(16);
                    let name = bytes.get(sec..sec + name_end)?;
                    if name != b"__stubs" && name != b"__auth_stubs" {
                        continue;
                    }
                    if !seg_name.starts_with(b"__TEXT") {
                        continue;
                    }
                    let (addr, size) = if is64 {
                        (get64(sec + 32)?, get64(sec + 40)?)
                    } else {
                        (u64::from(get32(sec + 32)?), u64::from(get32(sec + 36)?))
                    };
                    let flags_off = if is64 { sec + 64 } else { sec + 56 };
                    let flags = get32(flags_off)?;
                    let stride = get32(flags_off + 8)?;
                    if flags & SECTION_TYPE != S_SYMBOL_STUBS || stride == 0 {
                        continue;
                    }
                    let stride = u64::from(stride);
                    if size == 0 || size % stride != 0 {
                        continue;
                    }
                    let min_insn: u64 = match stub_arch {
                        ChainedStubArch::Aarch64 => 8,
                        ChainedStubArch::X86_64 | ChainedStubArch::X86_32 => 6,
                    };
                    if stride < min_insn {
                        continue;
                    }
                    sections.push((addr, size / stride, stride));
                }
            }
            _ => {}
        }
        off = base + cmdsize;
    }
    let (dataoff, datasize) = chained?;
    let payload = bytes.get(dataoff..dataoff.checked_add(datasize)?)?;
    let endian = object::LittleEndian;
    let fixups = DyldChainedFixups::parse(endian, payload).ok()?;
    // Ordinal to `imports` position: replay the table in order, skipping
    // self-dylib entries exactly as `object`'s import iterator does.
    // Best-effort: any failure vetoes only the stub mapping, never the
    // rebase collection below (rebases do not depend on the table).
    let ordinal_to_import: Option<Vec<Option<usize>>> = if stubs_possible {
        (|| -> Option<Vec<Option<usize>>> {
            let mut ordinal_to_import: Vec<Option<usize>> = Vec::new();
            let mut next_import = 0usize;
            let mut table = fixups.imports(endian).ok()?;
            loop {
                match table.next() {
                    Err(_) => return None,
                    Ok(None) => break,
                    Ok(Some(entry)) => {
                        if entry.dylib == object::macho::BIND_SPECIAL_DYLIB_SELF {
                            ordinal_to_import.push(None);
                        } else {
                            ordinal_to_import.push(Some(next_import));
                            next_import += 1;
                        }
                    }
                }
            }
            if next_import != imports.len() {
                return None;
            }
            Some(ordinal_to_import)
        })()
    } else {
        None
    };
    // Slot VA to import-table ordinal over every segment's chains, plus
    // plain rebase targets collected in the same walk. A dead chain tail
    // keeps the entries already walked (each is exact on its own); only
    // the bind count (veto) and rebase count ([`MAX_RELOCS`], truncate)
    // are capped.
    let mut slot_ordinal: HashMap<u64, u32> = HashMap::new();
    let mut rebases: Vec<(u64, u64)> = Vec::new();
    let mut binds_vetoed = ordinal_to_import.is_none();
    let text_base = text_segment_base
        .or_else(|| segments.first().map(|s| s.0))
        .unwrap_or(0);
    let in_file_backed = |va: u64| {
        segments.iter().any(|&(vmaddr, _, filesize)| {
            va.checked_sub(vmaddr).is_some_and(|d| d < filesize as u64)
        })
    };
    let Ok(mut seg_starts) = fixups.segments(endian) else {
        return Some(ChainedFixupsOutcome {
            stubs: None,
            rebases,
        });
    };
    loop {
        let seg = match seg_starts.next() {
            Err(_) | Ok(None) => break,
            Ok(Some(seg)) => seg,
        };
        let Some(&(vmaddr, fileoff, filesize)) = segments.get(seg.index() as usize) else {
            continue;
        };
        let Some(seg_data) = bytes.get(fileoff..fileoff.checked_add(filesize)?) else {
            continue;
        };
        let pointer_format = seg.header().pointer_format.get(endian);
        let mut chain = seg.fixups(endian, text_base, seg_data);
        while let Ok(Some((chain_off, fix))) = chain.next() {
            let slot = vmaddr.wrapping_add(chain_off);
            match fix {
                Fixup::Bind(bind) => {
                    if binds_vetoed {
                        continue;
                    }
                    if slot_ordinal.len() >= MAX_IMPORTS {
                        binds_vetoed = true;
                        continue;
                    }
                    slot_ordinal.entry(slot).or_insert(bind.ordinal);
                }
                Fixup::Rebase(rebase)
                    if rebase.auth.is_none()
                        && matches!(
                            pointer_format,
                            object::macho::DYLD_CHAINED_PTR_ARM64E
                                | object::macho::DYLD_CHAINED_PTR_64
                                | object::macho::DYLD_CHAINED_PTR_32
                                | object::macho::DYLD_CHAINED_PTR_64_OFFSET
                                | object::macho::DYLD_CHAINED_PTR_ARM64E_USERLAND
                                | object::macho::DYLD_CHAINED_PTR_ARM64E_USERLAND24
                        ) =>
                {
                    if rebases.len() >= MAX_RELOCS {
                        continue;
                    }
                    if let Some(target) = text_base.checked_add(rebase.target_offset)
                        && in_file_backed(target)
                    {
                        rebases.push((slot, target));
                    }
                }
                Fixup::SegmentedRebase(seg_rebase) if seg_rebase.auth.is_none() => {
                    if rebases.len() >= MAX_RELOCS {
                        continue;
                    }
                    if let Some(&(target_vmaddr, _, _)) =
                        segments.get(usize::from(seg_rebase.target_segment_index))
                        && let Some(target) =
                            target_vmaddr.checked_add(seg_rebase.target_segment_offset)
                        && in_file_backed(target)
                    {
                        rebases.push((slot, target));
                    }
                }
                _ => {}
            }
        }
    }
    let file_bytes_at = |va: u64, len: usize| -> Option<&[u8]> {
        for &(vmaddr, fileoff, filesize) in &segments {
            let end = vmaddr.checked_add(filesize as u64)?;
            if va >= vmaddr && va.checked_add(len as u64)? <= end {
                let start = fileoff.checked_add((va - vmaddr) as usize)?;
                return bytes.get(start..start.checked_add(len)?);
            }
        }
        None
    };
    let stubs = if binds_vetoed || slot_ordinal.is_empty() {
        None
    } else {
        (|| -> Option<Vec<Option<u64>>> {
            let ordinal_to_import = ordinal_to_import.as_ref()?;
            let mut addrs: Vec<Option<u64>> = vec![None; imports.len()];
            let mut mapped = 0usize;
            for (base_addr, count, stride) in &sections {
                for i in 0..*count {
                    let va = base_addr.checked_add(i.checked_mul(*stride)?)?;
                    let need = match stub_arch {
                        ChainedStubArch::Aarch64 => 8,
                        ChainedStubArch::X86_64 | ChainedStubArch::X86_32 => 6,
                    };
                    let Some(code) = file_bytes_at(va, need) else {
                        continue;
                    };
                    let Some(slot) = chained_stub_slot(code, stub_arch, va) else {
                        continue;
                    };
                    let Some(&ordinal) = slot_ordinal.get(&slot) else {
                        continue;
                    };
                    let Some(&imp) = ordinal_to_import
                        .get(ordinal as usize)
                        .and_then(|o| o.as_ref())
                    else {
                        continue;
                    };
                    if addrs[imp].is_some() {
                        return None;
                    }
                    addrs[imp] = Some(va);
                    mapped += 1;
                }
            }
            if mapped == 0 { None } else { Some(addrs) }
        })()
    };
    Some(ChainedFixupsOutcome { stubs, rebases })
}

/// GOT slot a chained-fixups stub entry loads, if its first instructions
/// match one known shape.
///
/// arm64 entries start with `adrp Rd, page` plus a 64-bit unsigned-offset
/// `ldr` off the same register (the classic `__stubs` 12-byte and the
/// authenticated `__auth_stubs` `adrp`/`ldr`/`braa` entries share this
/// prefix; the trailing branch is never inspected, so PAC branches need no
/// special handling). x86-64 entries are `jmp [rip+disp32]`; x86-32 entries
/// are absolute `jmp [addr32]`. Anything else (including 32-bit `ldr` forms,
/// pre-indexed loads, and multi-instruction page math) is `None`.
fn chained_stub_slot(code: &[u8], arch: ChainedStubArch, va: u64) -> Option<u64> {
    match arch {
        ChainedStubArch::Aarch64 => {
            let w0 = u32::from_le_bytes(code.get(0..4)?.try_into().ok()?);
            let w1 = u32::from_le_bytes(code.get(4..8)?.try_into().ok()?);
            if w0 & 0x9F00_0000 != 0x9000_0000 {
                return None;
            }
            if w1 & 0xFFC0_0000 != 0xF940_0000 {
                return None;
            }
            if (w1 >> 5) & 31 != w0 & 31 {
                return None;
            }
            let imm12 = u64::from((w1 >> 10) & 0xFFF);
            let off21 = ((w0 >> 5) & 0x7_FFFF) << 2 | ((w0 >> 29) & 3);
            let signed = ((off21 << 11) as i32 >> 11) as i64;
            let page = (va & !0xFFF).wrapping_add((signed << 12) as u64);
            Some(page.wrapping_add(imm12 * 8))
        }
        ChainedStubArch::X86_64 => {
            if code.get(0..2) != Some(&[0xFF, 0x25][..]) {
                return None;
            }
            let disp = i32::from_le_bytes(code.get(2..6)?.try_into().ok()?) as i64;
            Some(va.wrapping_add(6).wrapping_add(disp as u64))
        }
        ChainedStubArch::X86_32 => {
            if code.get(0..2) != Some(&[0xFF, 0x25][..]) {
                return None;
            }
            Some(u64::from(u32::from_le_bytes(
                code.get(2..6)?.try_into().ok()?,
            )))
        }
    }
}

/// Mach-O `LC_FUNCTION_STARTS` addresses in table order.
///
/// Decodes ULEB deltas off the `__TEXT` base; anything doubtful (non-thin
/// image, truncated commands, unreadable payload, overflow) yields the
/// prefix so far. Output stops at [`MAX_FUNC_STARTS`].
pub(super) fn macho_function_starts(bytes: &[u8]) -> Vec<u64> {
    const LC_FUNCTION_STARTS: u32 = 0x26;
    let mut out: Vec<u64> = Vec::new();
    if bytes.len() < 32 || !is_thin_le_macho(bytes) {
        return out;
    }
    let is64 = bytes[0..4] == 0xFEED_FACFu32.to_le_bytes();
    let get32 = |off: usize| -> Option<u32> {
        let b: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(b))
    };
    let get64 = |off: usize| -> Option<u64> {
        let b: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
        Some(u64::from_le_bytes(b))
    };
    let Some(ncmds) = get32(16) else {
        return out;
    };
    if ncmds > MAX_COMMANDS {
        return out;
    }
    let mut off = if is64 { 32usize } else { 28usize };
    let mut text_base: Option<u64> = None;
    let mut first_seg: Option<u64> = None;
    let mut payloads: Vec<(usize, usize)> = Vec::new();
    for _ in 0..ncmds {
        let base = off;
        let Some(cmd) = get32(base) else {
            return out;
        };
        let Some(cmdsize_u32) = get32(base + 4) else {
            return out;
        };
        let cmdsize = cmdsize_u32 as usize;
        if cmdsize < 8 || base.checked_add(cmdsize).is_none_or(|e| e > bytes.len()) {
            return out;
        }
        match cmd {
            LC_SEGMENT | LC_SEGMENT_64 => {
                if (cmd == LC_SEGMENT_64) != is64 {
                    return out;
                }
                let (Some(vmaddr), seg_off) = (
                    if is64 {
                        get64(base + 24)
                    } else {
                        get32(base + 24).map(u64::from)
                    },
                    base + 8,
                ) else {
                    return out;
                };
                if first_seg.is_none() {
                    first_seg = Some(vmaddr);
                }
                let Some(seg_name) = bytes.get(seg_off..seg_off + 16) else {
                    return out;
                };
                let name_len = seg_name.iter().position(|&b| b == 0).unwrap_or(16);
                let Some(name) = bytes.get(seg_off..seg_off + name_len) else {
                    return out;
                };
                if name == b"__TEXT" && text_base.is_none() {
                    text_base = Some(vmaddr);
                }
            }
            LC_FUNCTION_STARTS => {
                let (Some(dataoff_u32), Some(datasize_u32)) = (get32(base + 8), get32(base + 12))
                else {
                    return out;
                };
                let (dataoff, datasize) = (dataoff_u32 as usize, datasize_u32 as usize);
                let Some(end) = dataoff.checked_add(datasize) else {
                    return out;
                };
                if end > bytes.len() {
                    return out;
                }
                payloads.push((dataoff, datasize));
            }
            _ => {}
        }
        off = base + cmdsize;
    }
    let Some(mut addr) = text_base.or(first_seg) else {
        return out;
    };
    for (dataoff, datasize) in payloads {
        let end = dataoff + datasize;
        let mut pos = dataoff;
        while pos < end {
            if out.len() >= MAX_FUNC_STARTS {
                return out;
            }
            let mut result: u64 = 0;
            let mut shift: u32 = 0;
            let mut done = false;
            for _ in 0..10 {
                if pos >= end {
                    return out;
                }
                let b = bytes[pos];
                pos += 1;
                let low = u64::from(b & 0x7F);
                if shift >= 64 && low != 0 {
                    return out;
                }
                result |= low.checked_shl(shift).unwrap_or(0);
                if b & 0x80 == 0 {
                    done = true;
                    break;
                }
                shift += 7;
            }
            if !done {
                return out;
            }
            if result == 0 {
                break;
            }
            let Some(next) = addr.checked_add(result) else {
                return out;
            };
            addr = next;
            out.push(addr);
        }
    }
    out
}

/// True for thin little-endian Mach-O images (32- or 64-bit).
///
/// Fat container bytes and big-endian images are not stub-mapped; fat
/// slices re-enter this path as thin images, so they map normally.
fn is_thin_le_macho(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    magic == 0xFEED_FACE || magic == 0xFEED_FACF
}

/// Whether thin Mach-O `bytes` carry `LC_DYLD_CHAINED_FIXUPS`.
///
/// `None` on bad magic or any truncation (unknown means "veto the mapping",
/// never "assume classic binds"). The walk is bound-checked and capped well
/// past real command counts, so hostile `ncmds` cannot loop: exceeding the
/// cap is also `None`.
fn macho_has_chained_fixups(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 32 {
        return None;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let header: usize = match magic {
        0xFEED_FACE => 28,
        0xFEED_FACF => 32,
        _ => return None,
    };
    let ncmds = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    if ncmds > MAX_COMMANDS {
        return None;
    }
    let mut off = header;
    for _ in 0..ncmds {
        if off.saturating_add(8) > bytes.len() {
            return None;
        }
        let cmd = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let cmdsize = u32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        if cmd == LC_DYLD_CHAINED_FIXUPS {
            return Some(true);
        }
        if cmdsize < 8 {
            return None;
        }
        off = off.saturating_add(cmdsize as usize);
        if off > bytes.len() {
            return None;
        }
    }
    Some(false)
}

/// Canonical slice name for a fat entry's `object` architecture.
///
/// `None` when the entry targets no disassembler; such slices still appear
/// in the available-arch listing under their `object` debug name.
/// Canonical names match [`crate::format::loader::raw_arch_name`].
fn canonical_fat_name(arch: object::Architecture) -> Option<&'static str> {
    use object::Architecture as A;
    match arch {
        A::X86_64 | A::X86_64_X32 => Some("x86_64"),
        A::I386 => Some("x86_32"),
        A::Aarch64 | A::Aarch64_Ilp32 => Some("aarch64"),
        A::Arm => Some("arm32"),
        A::Riscv32 => Some("riscv32"),
        A::Riscv64 => Some("riscv64"),
        _ => None,
    }
}

/// Normalize a user-supplied slice selector to a canonical arch name.
///
/// Accepts the canonical names plus `lipo`-style aliases; anything else
/// is unknown (never guessed to a slice).
pub fn normalize_fat_selector(s: &str) -> Option<&'static str> {
    match s.to_lowercase().as_str() {
        "x86_64" | "x86-64" => Some("x86_64"),
        "x86_32" | "i386" | "x86" => Some("x86_32"),
        "aarch64" | "arm64" => Some("aarch64"),
        "arm32" | "arm" => Some("arm32"),
        "riscv32" => Some("riscv32"),
        "riscv64" => Some("riscv64"),
        _ => None,
    }
}

/// Display label for one fat entry: canonical name, else `object` debug.
fn fat_label(arch: object::Architecture) -> String {
    match canonical_fat_name(arch) {
        Some(name) => name.to_string(),
        None => format!("{arch:?}"),
    }
}

/// One fat entry: `object` architecture plus its byte range in the container.
fn fat_table<Fat>(
    fat: &object::read::macho::MachOFatFile<'_, Fat>,
) -> Vec<(object::Architecture, u64, u64)>
where
    Fat: object::read::macho::FatArch,
{
    fat.arches()
        .iter()
        .map(|a| {
            let (offset, size) = a.file_range();
            (a.architecture(), offset, size)
        })
        .collect()
}

/// Extract the selected slice from a fat Mach-O container and load it.
///
/// Parses the fat header with `object::read::macho` (`MachOFatFile32` for
/// `MachOFat32`, `MachOFatFile64` for `MachOFat64`), resolves `fat_arch`
/// against the entry architectures, and loads the selected slice bytes via
/// [`load_object`] as Mach-O. Only the selected slice is copied; the rest
/// of the container is never parsed.
pub(super) fn load_fat_slice(
    bytes: &[u8],
    kind: FileKind,
    fat_arch: Option<&str>,
    debug: &debuginfo::DebugInputs,
) -> Result<LoadedBinary> {
    use object::read::macho::{MachOFatFile32, MachOFatFile64};
    let table: Vec<(object::Architecture, u64, u64)> = match kind {
        FileKind::MachOFat32 => {
            let fat = MachOFatFile32::parse(bytes)
                .map_err(|e| Error::Invalid(format!("bad fat Mach-O header: {e}")))?;
            fat_table(&fat)
        }
        FileKind::MachOFat64 => {
            let fat = MachOFatFile64::parse(bytes)
                .map_err(|e| Error::Invalid(format!("bad fat Mach-O header: {e}")))?;
            fat_table(&fat)
        }
        _ => return Err(Error::Invalid("not a fat Mach-O container".to_string())),
    };
    if table.is_empty() {
        return Err(Error::Invalid(
            "fat Mach-O container holds no slices".to_string(),
        ));
    }
    let available: Vec<String> = table.iter().map(|(a, _, _)| fat_label(*a)).collect();
    let Some(want) = fat_arch else {
        let plural = if table.len() == 1 { "" } else { "s" };
        return Err(Error::Invalid(format!(
            "fat Mach-O container with {} slice{plural} requires a slice selection (available: {})",
            table.len(),
            available.join(", "),
        )));
    };
    let Some(canonical) = normalize_fat_selector(want) else {
        return Err(Error::Invalid(format!(
            "unknown fat slice arch {want:?} (available: {})",
            available.join(", "),
        )));
    };
    let hits: Vec<usize> = table
        .iter()
        .enumerate()
        .filter(|(_, (a, _, _))| canonical_fat_name(*a) == Some(canonical))
        .map(|(i, _)| i)
        .collect();
    let idx = match hits.len() {
        0 => {
            return Err(Error::Invalid(format!(
                "fat Mach-O container has no {canonical} slice (available: {})",
                available.join(", "),
            )));
        }
        1 => hits[0],
        n => {
            return Err(Error::Invalid(format!(
                "ambiguous fat slice arch {want:?}: matches {n} slices (available: {})",
                available.join(", "),
            )));
        }
    };
    let (_, offset, size) = table[idx];
    let start = usize::try_from(offset)
        .ok()
        .and_then(|o| {
            usize::try_from(size)
                .ok()
                .and_then(|s| o.checked_add(s).map(|e| (o, e)))
        })
        .and_then(|(s, e)| bytes.get(s..e))
        .ok_or_else(|| Error::Invalid(format!("bad fat slice range {offset:#x}+{size:#x}")))?;
    load_object(start, BinaryFormat::MachO, debug)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chained_stub_slot_decodes_known_shapes() {
        // arm64: adrp x16, 0x11000 from 0x10008 (page imm 1), then
        // ldr x16, [x16, #8].
        let arm = [0x10u8, 0x00, 0x00, 0xB0, 0x10, 0x06, 0x40, 0xF9];
        assert_eq!(
            chained_stub_slot(&arm, ChainedStubArch::Aarch64, 0x10008),
            Some(0x11008)
        );
        // x86-64: jmp [rip+0xFF2] lands on 0x11000.
        let x64 = [0xFFu8, 0x25, 0xF2, 0x0F, 0x00, 0x00];
        assert_eq!(
            chained_stub_slot(&x64, ChainedStubArch::X86_64, 0x10008),
            Some(0x11000)
        );
        // x86-32: absolute jmp [0x11000].
        let x32 = [0xFFu8, 0x25, 0x00, 0x10, 0x01, 0x00];
        assert_eq!(
            chained_stub_slot(&x32, ChainedStubArch::X86_32, 0),
            Some(0x11000)
        );
        // Rejections: non-adrp first word, 32-bit ldr, base-register
        // mismatch (ldr x16, [x17]), truncated input.
        let ret = [0xC0u8, 0x03, 0x5F, 0xD6, 0x10, 0x02, 0x40, 0xF9];
        assert_eq!(
            chained_stub_slot(&ret, ChainedStubArch::Aarch64, 0x10008),
            None
        );
        let ldr32 = [0x10u8, 0x00, 0x00, 0xB0, 0x10, 0x02, 0x40, 0xB9];
        assert_eq!(
            chained_stub_slot(&ldr32, ChainedStubArch::Aarch64, 0x10008),
            None
        );
        let mismatch = [0x10u8, 0x00, 0x00, 0xB0, 0x30, 0x02, 0x40, 0xF9];
        assert_eq!(
            chained_stub_slot(&mismatch, ChainedStubArch::Aarch64, 0x10008),
            None
        );
        assert_eq!(
            chained_stub_slot(&[0xFF, 0x25], ChainedStubArch::X86_64, 0),
            None
        );
    }

    #[test]
    fn chained_fixups_scan_vetoes_only_on_evidence() {
        fn header(ncmds: u32, cmds: &[u8]) -> Vec<u8> {
            let mut f = vec![0u8; 32];
            f[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
            f[16..20].copy_from_slice(&ncmds.to_le_bytes());
            f.extend_from_slice(cmds);
            f
        }
        fn cmd(id: u32, size: u32) -> Vec<u8> {
            let mut c = vec![0u8; size as usize];
            c[0..4].copy_from_slice(&id.to_le_bytes());
            c[4..8].copy_from_slice(&size.to_le_bytes());
            c
        }
        let plain = header(1, &cmd(0x19, 72));
        assert_eq!(macho_has_chained_fixups(&plain), Some(false));
        // ncmds says 2 but only 1 present above; rebuild honestly:
        let chained = header(2, &[cmd(0x19, 72), cmd(0x8000_0034, 16)].concat());
        assert_eq!(macho_has_chained_fixups(&chained), Some(true));
        assert_eq!(macho_has_chained_fixups(&[]), None);
        assert_eq!(macho_has_chained_fixups(b"garbage........"), None);
        // Truncated command claims more than the bytes hold.
        assert_eq!(macho_has_chained_fixups(&header(4, &cmd(0x19, 72))), None);
        // Fat magic is not a thin image: unknown, so veto.
        let mut fat = plain.clone();
        fat[0..4].copy_from_slice(&0xCAFEBABEu32.to_be_bytes());
        assert_eq!(macho_has_chained_fixups(&fat), None);
    }
}
