//! ELF GOT-slot assignment and `.init_array` readers.

use object::{Object, ObjectSection, ObjectSymbol};

use super::{ImportRef, MAX_IMPORTS, MAX_INIT_FUNCS, Section, Segment, segment_bytes_at};
use crate::arch::Arch;

/// Assign GOT slot addresses to ELF imports from `R_*_JUMP_SLOT` relocs.
///
/// Parses `.rela.plt`/`.rel.plt` entries directly (`object` maps these
/// types to `RelocationKind::Unknown`, so the unified relocation view
/// cannot see them): each entry's `r_offset` is already the slot's
/// virtual address, and its symbol resolves through the dynamic symbol
/// table to an import matched by name. Unknown types, unreadable
/// sections, and nameless imports are skipped, never guessed; the first
/// slot wins on repeats.
pub(super) fn elf_got_slots<'a>(
    file: &object::File<'a, &'a [u8]>,
    bytes: &[u8],
    arch: Arch,
    imports: &mut [ImportRef],
) {
    if imports.is_empty() {
        return;
    }
    let jump_slot: u32 = match arch {
        Arch::X86_64 | Arch::X86_32 => 7,
        Arch::Arm32 | Arch::Thumb => 22,
        Arch::Aarch64 => 1026,
        Arch::Riscv32 | Arch::Riscv64 => 5,
        // `R_MIPS_JUMP_SLOT` (127) per the MIPS ELF ABI.
        Arch::Mips32 => 127,
        // `R_PPC_JUMP_SLOT` / `R_PPC64_JMP_SLOT` (both 21) per the PPC ELF ABI.
        Arch::Ppc32 | Arch::Ppc64 => 21,
    };
    let is64 = bytes.get(4).is_some_and(|&c| c == 2);
    let le = file.endianness() == object::Endianness::Little;
    // Index-aligned with `r_info` symbol numbers: the dynamic-symbol
    // iterator starts past the null symbol, so index 0 stays empty here.
    let mut dynsyms: Vec<Vec<u8>> = vec![Vec::new()];
    dynsyms.extend(
        file.dynamic_symbols()
            .map(|s| s.name_bytes().unwrap_or_default().to_vec()),
    );
    if dynsyms.len() < 2 {
        return;
    }
    let mut assigned = 0usize;
    for sec in file.sections() {
        if assigned >= imports.len() || assigned >= MAX_IMPORTS {
            break;
        }
        let is_rela = match sec.name() {
            Ok(".rela.plt") => true,
            Ok(".rel.plt") => false,
            _ => continue,
        };
        let data = match sec.data() {
            Ok(d) => d,
            Err(_) => continue,
        };
        let entry = if is64 {
            if is_rela { 24 } else { 16 }
        } else if is_rela {
            12
        } else {
            8
        };
        if data.is_empty() || data.len() % entry != 0 {
            continue;
        }
        let get32 = |off: usize| -> Option<u32> {
            let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
            Some(if le {
                u32::from_le_bytes(b)
            } else {
                u32::from_be_bytes(b)
            })
        };
        let get64 = |off: usize| -> Option<u64> {
            let b: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
            Some(if le {
                u64::from_le_bytes(b)
            } else {
                u64::from_be_bytes(b)
            })
        };
        let mut off = 0;
        while off + entry <= data.len() {
            if assigned >= MAX_IMPORTS {
                break;
            }
            let (slot, sym, rtype) = if is64 {
                let (Some(r_offset), Some(r_info)) = (get64(off), get64(off + 8)) else {
                    break;
                };
                (r_offset, (r_info >> 32) as usize, r_info as u32)
            } else {
                let (Some(r_offset), Some(r_info)) = (get32(off), get32(off + 4)) else {
                    break;
                };
                (u64::from(r_offset), (r_info >> 8) as usize, r_info & 0xff)
            };
            off += entry;
            if rtype != jump_slot || slot == 0 {
                continue;
            }
            let sym_name = match dynsyms.get(sym) {
                Some(n) if !n.is_empty() => n,
                _ => continue,
            };
            let want = String::from_utf8_lossy(sym_name);
            if let Some(imp) = imports
                .iter_mut()
                .find(|i| i.address.is_none() && i.name.as_str() == want.as_ref())
            {
                imp.address = Some(slot);
                assigned += 1;
            }
        }
    }
}

/// ELF init/fini addresses in discovery order.
///
/// Section entries (`.init_array`, `.fini_array`, `.ctors`, `.dtors`) plus
/// dynamic tags (`DT_INIT`, `DT_FINI`, `DT_INIT_ARRAY`/`DT_FINI_ARRAY` with
/// their sizes). Values are pointer-sized file bytes decoded with the ELF
/// endianness; zeroes are skipped. Total output stops at
/// [`MAX_INIT_FUNCS`].
pub(super) fn elf_init_funcs(bytes: &[u8], segments: &[Segment], sections: &[Section]) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    if bytes.get(..4) != Some(b"\x7fELF".as_slice()) || bytes.len() < 64 {
        return out;
    }
    let (is64, le) = match (bytes.get(4), bytes.get(5)) {
        (Some(1), Some(1)) => (false, true),
        (Some(1), Some(2)) => (false, false),
        (Some(2), Some(1)) => (true, true),
        (Some(2), Some(2)) => (true, false),
        _ => return out,
    };
    let ptr = if is64 { 8usize } else { 4usize };
    let u16at = |off: usize| -> Option<u16> {
        let w: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(w)
        } else {
            u16::from_be_bytes(w)
        })
    };
    let u32at = |off: usize| -> Option<u32> {
        let w: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(w)
        } else {
            u32::from_be_bytes(w)
        })
    };
    let u64at = |off: usize| -> Option<u64> {
        if is64 {
            let w: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
            Some(if le {
                u64::from_le_bytes(w)
            } else {
                u64::from_be_bytes(w)
            })
        } else {
            Some(u64::from(u32at(off)?))
        }
    };
    let read_ptr_at = |va: u64| -> Option<u64> {
        let raw = segment_bytes_at(segments, va, ptr)?;
        if ptr == 8 {
            let w: [u8; 8] = raw.try_into().ok()?;
            Some(if le {
                u64::from_le_bytes(w)
            } else {
                u64::from_be_bytes(w)
            })
        } else {
            let w: [u8; 4] = raw.try_into().ok()?;
            Some(u64::from(if le {
                u32::from_le_bytes(w)
            } else {
                u32::from_be_bytes(w)
            }))
        }
    };
    let push = |va: u64, out: &mut Vec<u64>| {
        if va != 0 && out.len() < MAX_INIT_FUNCS {
            out.push(va);
        }
    };
    for sec in sections {
        if !matches!(
            sec.name.as_str(),
            ".init_array" | ".fini_array" | ".ctors" | ".dtors"
        ) {
            continue;
        }
        let mut off = 0u64;
        while off.saturating_add(ptr as u64) <= sec.file_size {
            if out.len() >= MAX_INIT_FUNCS {
                return out;
            }
            let Some(va) = sec.vaddr.checked_add(off) else {
                break;
            };
            match read_ptr_at(va) {
                Some(v) if v != 0 => out.push(v),
                None => break,
                _ => {}
            }
            off += ptr as u64;
        }
    }
    let (phoff, phentsize, phnum) = if is64 {
        match (u64at(32), u16at(54), u16at(56)) {
            (Some(a), Some(b), Some(c)) => (a, b as usize, c as usize),
            _ => return out,
        }
    } else {
        match (u32at(28), u16at(42), u16at(44)) {
            (Some(a), Some(b), Some(c)) => (u64::from(a), b as usize, c as usize),
            _ => return out,
        }
    };
    let phsize = if is64 { 56 } else { 32 };
    if phentsize < phsize || phnum > 256 {
        return out;
    }
    let mut dyn_off: Option<(u64, u64)> = None;
    for i in 0..phnum {
        let Some(ph_base) = phoff.checked_add((i * phentsize) as u64) else {
            return out;
        };
        let base = ph_base as usize;
        if base.saturating_add(phentsize) > bytes.len() {
            return out;
        }
        let (t, off, filesz) = if is64 {
            let (Some(t), Some(off), Some(filesz)) =
                (u32at(base), u64at(base + 8), u64at(base + 32))
            else {
                return out;
            };
            (t, off, filesz)
        } else {
            let (Some(t), Some(off), Some(filesz)) =
                (u32at(base), u32at(base + 4), u32at(base + 16))
            else {
                return out;
            };
            (t, u64::from(off), u64::from(filesz))
        };
        if t == 2 {
            dyn_off = Some((off, filesz));
            break;
        }
    }
    let Some((doff, dsize)) = dyn_off else {
        return out;
    };
    let entry = if is64 { 16 } else { 8 };
    if dsize > 1024 * 1024 || (doff as usize) > bytes.len() {
        return out;
    }
    let count = (dsize as usize / entry).min(1024);
    let mut init: Option<u64> = None;
    let mut fini: Option<u64> = None;
    let mut init_array: Option<(u64, u64)> = None;
    let mut fini_array: Option<(u64, u64)> = None;
    let mut init_sz: u64 = 0;
    let mut fini_sz: u64 = 0;
    let mut init_va: u64 = 0;
    let mut fini_va: u64 = 0;
    for i in 0..count {
        let Some(base) = (doff as usize).checked_add(i * entry) else {
            break;
        };
        if base.saturating_add(entry) > bytes.len() {
            break;
        }
        let (tag, val) = if is64 {
            let (Some(t), Some(v)) = (bytes.get(base..base + 8), bytes.get(base + 8..base + 16))
            else {
                break;
            };
            let (Ok(t), Ok(v)) = (<[u8; 8]>::try_from(t), <[u8; 8]>::try_from(v)) else {
                break;
            };
            let tt = if le {
                i64::from_le_bytes(t)
            } else {
                i64::from_be_bytes(t)
            };
            let vv = if le {
                u64::from_le_bytes(v)
            } else {
                u64::from_be_bytes(v)
            };
            (tt, vv)
        } else {
            let (Some(t), Some(v)) = (u32at(base), u32at(base + 4)) else {
                break;
            };
            (i64::from(t), u64::from(v))
        };
        match tag {
            0 => break,
            12 => init = Some(val),
            13 => fini = Some(val),
            25 => init_va = val,
            27 => init_sz = val,
            26 => fini_va = val,
            28 => fini_sz = val,
            _ => {}
        }
    }
    if init_va != 0 {
        init_array = Some((init_va, init_sz));
    }
    if fini_va != 0 {
        fini_array = Some((fini_va, fini_sz));
    }
    if let Some(v) = init {
        push(v, &mut out);
    }
    if let Some(v) = fini {
        push(v, &mut out);
    }
    for (va, sz) in [init_array, fini_array].into_iter().flatten() {
        let mut n = (sz as usize / ptr).min(MAX_INIT_FUNCS.saturating_sub(out.len()));
        let mut cur = va;
        while n > 0 {
            if out.len() >= MAX_INIT_FUNCS {
                return out;
            }
            match read_ptr_at(cur) {
                Some(v) if v != 0 => out.push(v),
                None => break,
                _ => {}
            }
            cur = match cur.checked_add(ptr as u64) {
                Some(c) => c,
                None => break,
            };
            n -= 1;
        }
    }
    out
}
