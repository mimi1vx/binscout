use super::{MAX_HEADER_STR, MAX_NEEDED, cstr_at, hex, lossy};

/// ELF triage object, or `None` when the bytes are not an ELF.
pub(super) fn elf_headers(bytes: &[u8]) -> Option<serde_json::Value> {
    if bytes.get(..4) != Some(b"\x7fELF".as_slice()) {
        return None;
    }
    let class64 = match bytes.get(4) {
        Some(1) => false,
        Some(2) => true,
        _ => return None,
    };
    let le = match bytes.get(5) {
        Some(1) => true,
        Some(2) => false,
        _ => return None,
    };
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
        if class64 {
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
    let e_type = u16at(16)?;
    let (phoff, phentsize, phnum, shoff, shentsize, shnum, shstrndx) = if class64 {
        (
            u64at(32)?,
            u16at(54)? as usize,
            u16at(56)? as usize,
            u64at(40)?,
            u16at(58)? as usize,
            u16at(60)? as usize,
            u16at(62)? as usize,
        )
    } else {
        (
            u64::from(u32at(28)?),
            u16at(42)? as usize,
            u16at(44)? as usize,
            u64::from(u32at(32)?),
            u16at(46)? as usize,
            u16at(48)? as usize,
            u16at(50)? as usize,
        )
    };
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;
    const PT_NOTE: u32 = 4;
    const PT_GNU_RELRO: u32 = 0x6474_e552;
    const PT_GNU_STACK: u32 = 0x6474_e551;
    let phsize = if class64 { 56 } else { 32 };
    if phentsize < phsize || phnum > 256 {
        return None;
    }
    // (p_type, p_flags, p_offset, p_vaddr, p_filesz)
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut interp: Option<String> = None;
    let mut dynamic: Option<(u64, u64)> = None;
    let mut notes: Vec<(u64, u64)> = Vec::new();
    let mut relro = false;
    let mut stack: Option<u32> = None;
    for i in 0..phnum {
        let base = phoff.checked_add((i * phentsize) as u64)? as usize;
        if base.checked_add(phentsize)? > bytes.len() {
            return None;
        }
        let (t, flags, off, va, filesz) = if class64 {
            (
                u32at(base)?,
                u32at(base + 4)?,
                u64at(base + 8)?,
                u64at(base + 16)?,
                u64at(base + 32)?,
            )
        } else {
            (
                u32at(base)?,
                u32at(base + 24)?,
                u64::from(u32at(base + 4)?),
                u64::from(u32at(base + 8)?),
                u64::from(u32at(base + 16)?),
            )
        };
        match t {
            PT_LOAD => loads.push((va, off, filesz)),
            PT_INTERP => {
                let end = off.checked_add(filesz)? as usize;
                if filesz as usize > MAX_HEADER_STR + 1 || end > bytes.len() {
                    continue;
                }
                interp = cstr_at(bytes, off as usize, MAX_HEADER_STR).map(lossy);
            }
            PT_DYNAMIC => dynamic = Some((off, filesz)),
            PT_NOTE => notes.push((off, filesz)),
            PT_GNU_RELRO => relro = true,
            PT_GNU_STACK => stack = Some(flags),
            _ => {}
        }
    }
    let va_to_off = |va: u64| -> Option<usize> {
        loads.iter().find_map(|&(v, o, s)| {
            if va >= v && va.checked_sub(v)?.checked_add(1)? <= s {
                o.checked_add(va - v).and_then(|f| usize::try_from(f).ok())
            } else {
                None
            }
        })
    };
    // Dynamic tags.
    let mut needed: Vec<String> = Vec::new();
    let mut strtab: Option<(u64, u64)> = None;
    let mut runpath: Option<String> = None;
    let mut rpath: Option<String> = None;
    let mut bind_now = false;
    if let Some((doff, dsize)) = dynamic {
        let entry = if class64 { 16 } else { 8 };
        if dsize <= 16 * 1024 * 1024 && doff as usize <= bytes.len() {
            let count = (dsize as usize / entry).min(1024);
            let mut needed_offs = Vec::new();
            let mut runpath_off = None;
            let mut rpath_off = None;
            for i in 0..count {
                let base = doff as usize + i * entry;
                if base + entry > bytes.len() {
                    break;
                }
                let (tag, val) = if class64 {
                    let t = bytes.get(base..base + 8)?;
                    let v = bytes.get(base + 8..base + 16)?;
                    let tt = if le {
                        i64::from_le_bytes(t.try_into().ok()?)
                    } else {
                        i64::from_be_bytes(t.try_into().ok()?)
                    };
                    let vv = if le {
                        u64::from_le_bytes(v.try_into().ok()?)
                    } else {
                        u64::from_be_bytes(v.try_into().ok()?)
                    };
                    (tt, vv)
                } else {
                    (i64::from(u32at(base)?), u64::from(u32at(base + 4)?))
                };
                match tag {
                    0 => break,
                    1 => needed_offs.push(val),
                    5 => {
                        strtab = Some((val, strtab.map(|s| s.1).unwrap_or(0)));
                    }
                    10 => {
                        strtab = Some((strtab.map(|s| s.0).unwrap_or(0), val));
                    }
                    15 => rpath_off = Some(val),
                    29 => runpath_off = Some(val),
                    30 => bind_now |= val & 0x8 != 0,
                    0x6fff_fffb => bind_now |= val & 0x1 != 0,
                    _ => {}
                }
            }
            if let Some((sva, ssz)) = strtab
                && ssz <= 4 * 1024 * 1024
                && let Some(soff) = va_to_off(sva)
            {
                let strtab_end = soff.checked_add(ssz as usize)?;
                for o in needed_offs {
                    if needed.len() >= MAX_NEEDED {
                        break;
                    }
                    let at = soff.checked_add(o as usize)?;
                    if at >= strtab_end || at >= bytes.len() {
                        continue;
                    }
                    if let Some(s) = cstr_at(bytes, at, MAX_HEADER_STR) {
                        needed.push(lossy(s));
                    }
                }
                let pick = |o: u64| -> Option<String> {
                    let at = soff.checked_add(o as usize)?;
                    if at >= strtab_end || at >= bytes.len() {
                        return None;
                    }
                    cstr_at(bytes, at, MAX_HEADER_STR).map(lossy)
                };
                runpath = runpath_off.and_then(pick);
                rpath = rpath_off.and_then(pick);
            }
        }
    }
    // Build-ID from PT_NOTE segments (`GNU\0`, type 3).
    let mut build_id: Option<String> = None;
    for (off, size) in notes {
        if build_id.is_some() || size > 1024 * 1024 {
            continue;
        }
        let mut at = off as usize;
        let end = at.checked_add(size as usize).filter(|&e| e <= bytes.len());
        let Some(end) = end else { continue };
        while at + 12 <= end {
            let (Some(ns), Some(ds), Some(ty)) = (u32at(at), u32at(at + 4), u32at(at + 8)) else {
                break;
            };
            if ns > 1024 || ds > 1024 * 1024 {
                break;
            }
            let name_at = at + 12;
            let name_end = name_at + ns.next_multiple_of(4) as usize;
            let desc_end = name_end + ds as usize;
            if desc_end > end {
                break;
            }
            if ns == 4 && ty == 3 && bytes.get(name_at..name_at + 4) == Some(b"GNU\0".as_slice()) {
                build_id = Some(hex(&bytes[name_end..desc_end.min(name_end + 64)]));
                break;
            }
            at = desc_end;
        }
    }
    // Stripped: no `.symtab` section.
    let mut stripped = true;
    if shoff != 0 && shnum != 0 && shnum <= 4096 && shentsize >= if class64 { 64 } else { 40 } {
        let shsize = if class64 { 64 } else { 40 };
        let shstr = shstrndx < shnum;
        let strtab_sec = if shstr {
            let base = shoff as usize + shstrndx * shentsize;
            let (off, size) = if class64 {
                (u64at(base + 24)? as usize, u64at(base + 32)? as usize)
            } else {
                (u32at(base + 16)? as usize, u32at(base + 20)? as usize)
            };
            bytes.get(off..off + size.min(1024 * 1024))
        } else {
            None
        };
        if let Some(strsec) = strtab_sec {
            for i in 0..shnum {
                let base = shoff as usize + i * shentsize;
                if base + shsize > bytes.len() {
                    break;
                }
                let name_off = u32at(base)? as usize;
                if name_off < strsec.len()
                    && let Some(n) = cstr_at(strsec, name_off, 32)
                    && n == b".symtab"
                {
                    stripped = false;
                    break;
                }
            }
        }
    }
    let relro_state = if relro {
        if bind_now { "full" } else { "partial" }
    } else {
        "none"
    };
    Some(serde_json::json!({
        "interp": interp,
        "needed": needed,
        "runpath": runpath,
        "rpath": rpath,
        "relro": relro_state,
        "nx": stack.is_some_and(|f| f & 1 == 0),
        "pie": e_type == 3 && interp.is_some(),
        "build_id": build_id,
        "stripped": stripped,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::format::loader::{BinaryFormat, LoadedBinary};

    use super::super::headers_of;

    #[test]
    fn elf_rejects_non_elf() {
        let loaded = LoadedBinary {
            format: BinaryFormat::Raw,
            arch: crate::arch::Arch::X86_64,
            entry: None,
            segments: Vec::new(),
            sections: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            symbols: Vec::new(),
            pdata_funcs: Vec::new(),
            tls_callbacks: Vec::new(),
            init_funcs: Vec::new(),
            func_starts: Vec::new(),
            debug_funcs: Vec::new(),
            relocatable: false,
            arm_hints: Default::default(),
            rebase_xrefs: Vec::new(),
        };
        assert_eq!(elf_headers(b"MZ garbage"), None);
        let v = headers_of(b"nope", &loaded, "00");
        assert_eq!(v["format"], "raw");
        assert!(v["pe"].is_null() && v["elf"].is_null() && v["macho"].is_null());
        assert!(
            v["container"].is_null(),
            "non-container has no container field"
        );
        assert_eq!(v["md5"].as_str().expect("md5").len(), 32);
    }
}
