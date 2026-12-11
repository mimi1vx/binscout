//! PE slot, exception-directory, and TLS-callback readers.

use object::{FileKind, Object};

use super::{MAX_IMPORTS, MAX_PDATA_FUNCS, MAX_TLS_CALLBACKS, Segment, segment_bytes_at};

/// IAT slot virtual addresses in import order, or `None` on any doubt.
///
/// Walks the regular import descriptors (`FirstThunk` tables) counting one
/// slot per thunk; the count must equal `import_count` exactly, otherwise
/// nothing maps rather than misattributing a slot (delay-load imports,
/// which the generic import walk reports after the regular ones, trip
/// this guard). Slot math is checked against the image base.
pub(super) fn pe_iat_slots(bytes: &[u8], import_count: usize) -> Option<Vec<u64>> {
    use object::read::pe::{PeFile32, PeFile64};
    if import_count == 0 || import_count > MAX_IMPORTS {
        return None;
    }
    match FileKind::parse(bytes) {
        Ok(FileKind::Pe32) => PeFile32::parse(bytes)
            .ok()
            .and_then(|pe| pe_slots(&pe, import_count, 4)),
        Ok(FileKind::Pe64) => PeFile64::parse(bytes)
            .ok()
            .and_then(|pe| pe_slots(&pe, import_count, 8)),
        _ => None,
    }
}

fn pe_slots<Pe>(
    pe: &object::read::pe::PeFile<'_, Pe>,
    import_count: usize,
    stride: u64,
) -> Option<Vec<u64>>
where
    Pe: object::read::pe::ImageNtHeaders,
{
    use object::LittleEndian as LE;
    let table = pe.import_table().ok()??;
    let base = pe.relative_address_base();
    let mut descs = table.descriptors().ok()?;
    let mut slots = Vec::new();
    while let Some(desc) = descs.next().ok()? {
        let first_thunk = desc.first_thunk.get(LE);
        let mut thunks = table.thunks(first_thunk).ok()?;
        let mut idx: u64 = 0;
        while thunks.next::<Pe>().ok()?.is_some() {
            if slots.len() >= MAX_IMPORTS {
                return None;
            }
            let rva = u64::from(first_thunk).checked_add(idx.checked_mul(stride)?)?;
            slots.push(base.checked_add(rva)?);
            idx += 1;
        }
    }
    if slots.len() != import_count {
        return None;
    }
    Some(slots)
}

/// PE `.pdata` function ranges as `(start_va, end_va)` in table order.
///
/// 64-bit Windows only (`RUNTIME_FUNCTION` records); 32-bit PEs and other
/// formats yield nothing. Reads the exception directory via `object` for
/// the image base and table bounds, then each 12-byte record through the
/// segment store. Malformed, truncated, or unmapped records are skipped,
/// never guessed; output stops at [`MAX_PDATA_FUNCS`].
pub(super) fn pe_pdata_ranges(bytes: &[u8], segments: &[Segment]) -> Vec<(u64, u64)> {
    use object::read::pe::PeFile64;
    use object::{LittleEndian as LE, pe as pe_const};
    let mut out: Vec<(u64, u64)> = Vec::new();
    let (base, dir_rva, dir_size) = match FileKind::parse(bytes) {
        Ok(FileKind::Pe64) => {
            let Ok(pe) = PeFile64::parse(bytes) else {
                return out;
            };
            let base = pe.relative_address_base();
            let Some(d) = pe.data_directory(pe_const::IMAGE_DIRECTORY_ENTRY_EXCEPTION) else {
                return out;
            };
            (base, d.virtual_address.get(LE), d.size.get(LE))
        }
        Ok(FileKind::Pe32) => return out,
        _ => return out,
    };
    if dir_rva == 0 || dir_size < 12 {
        return out;
    }
    let count = (dir_size as usize / 12).min(MAX_PDATA_FUNCS);
    for i in 0..count {
        let Some(rec_va) = base
            .checked_add(u64::from(dir_rva))
            .and_then(|b| b.checked_add((i as u64).checked_mul(12)?))
        else {
            break;
        };
        let Some(rec) = segment_bytes_at(segments, rec_va, 12) else {
            continue;
        };
        let begin = u32::from_le_bytes(rec[0..4].try_into().unwrap_or([0; 4]));
        let end = u32::from_le_bytes(rec[4..8].try_into().unwrap_or([0; 4]));
        if begin == 0 || end <= begin {
            continue;
        }
        let (Some(start), Some(stop)) = (
            base.checked_add(u64::from(begin)),
            base.checked_add(u64::from(end)),
        ) else {
            continue;
        };
        out.push((start, stop));
        if out.len() >= MAX_PDATA_FUNCS {
            break;
        }
    }
    out
}

/// PE TLS callback addresses in callback-array order.
///
/// Reads the TLS directory via `object` for the `AddressOfCallBacks` VA,
/// then the null-terminated pointer array through the segment store.
/// 32-bit images use 4-byte slots, 64-bit 8-byte slots. Unmapped or
/// truncated arrays stop the scan; output stops at [`MAX_TLS_CALLBACKS`].
pub(super) fn pe_tls_callbacks(bytes: &[u8], segments: &[Segment]) -> Vec<u64> {
    use object::read::pe::{PeFile32, PeFile64};
    use object::{LittleEndian as LE, pe as pe_const};
    let mut out: Vec<u64> = Vec::new();
    enum Kind {
        P32,
        P64,
    }
    let kind = match FileKind::parse(bytes) {
        Ok(FileKind::Pe32) => Kind::P32,
        Ok(FileKind::Pe64) => Kind::P64,
        _ => return out,
    };
    let (ptr, dir_va, dir_len) = match kind {
        Kind::P64 => {
            let Ok(pe) = PeFile64::parse(bytes) else {
                return out;
            };
            let base = pe.relative_address_base();
            let Some(d) = pe.data_directory(pe_const::IMAGE_DIRECTORY_ENTRY_TLS) else {
                return out;
            };
            let (rva, size) = (d.virtual_address.get(LE), d.size.get(LE));
            if rva == 0 || size < 40 {
                return out;
            }
            let Some(va) = base.checked_add(u64::from(rva)) else {
                return out;
            };
            (8usize, va, size as usize)
        }
        Kind::P32 => {
            let Ok(pe) = PeFile32::parse(bytes) else {
                return out;
            };
            let base = pe.relative_address_base();
            let Some(d) = pe.data_directory(pe_const::IMAGE_DIRECTORY_ENTRY_TLS) else {
                return out;
            };
            let (rva, size) = (d.virtual_address.get(LE), d.size.get(LE));
            if rva == 0 || size < 24 {
                return out;
            }
            let Some(va) = base.checked_add(u64::from(rva)) else {
                return out;
            };
            (4usize, va, size as usize)
        }
    };
    let dir_len = dir_len.min(64);
    let Some(dir) = segment_bytes_at(segments, dir_va, dir_len) else {
        return out;
    };
    let callbacks: u64 = match ptr {
        8 => {
            if dir.len() < 32 {
                return out;
            }
            u64::from_le_bytes(dir[24..32].try_into().unwrap_or([0; 8]))
        }
        _ => {
            if dir.len() < 16 {
                return out;
            }
            u64::from(u32::from_le_bytes(dir[12..16].try_into().unwrap_or([0; 4])))
        }
    };
    if callbacks == 0 {
        return out;
    }
    let mut cur = callbacks;
    for _ in 0..MAX_TLS_CALLBACKS {
        let Some(slot) = segment_bytes_at(segments, cur, ptr) else {
            break;
        };
        let target: u64 = if ptr == 8 {
            u64::from_le_bytes(slot.try_into().unwrap_or([0; 8]))
        } else {
            u64::from(u32::from_le_bytes(slot.try_into().unwrap_or([0; 4])))
        };
        if target == 0 {
            break;
        }
        out.push(target);
        let Some(next) = cur.checked_add(ptr as u64) else {
            break;
        };
        cur = next;
    }
    out
}
