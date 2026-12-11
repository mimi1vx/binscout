use crate::format::loader::LoadedBinary;

use super::{
    MAX_DEBUG_ENTRIES, MAX_DELAY_FUNCS, MAX_DELAY_LIBS, MAX_FORWARDERS, MAX_HEADER_STR,
    MAX_RESOURCE_BLOB, MAX_RESOURCE_ENTRIES, MAX_RESOURCE_NAME_UNITS, MAX_RESOURCE_STRINGS,
    MAX_RESOURCE_TOTAL, MAX_RESOURCE_WORK, MAX_RICH_ENTRIES, MAX_VERSION_BLOB, clip, cstr_at,
    guid_dashed, imphash, le16, le32, lossy, md5_hex, pe_rva, pe_rva_tail, subsystem_name,
};

/// Parse the export directory for forwarder entries (`name -> target`).
///
/// A function RVA landing inside the export directory itself is a
/// forwarder string, not code. Returns at most [`MAX_FORWARDERS`] rows.
fn pe_forwarders(
    bin: &LoadedBinary,
    image_base: u64,
    dir_rva: u32,
    dir_size: u32,
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let Some(dir) = pe_rva(bin, image_base, dir_rva, 40) else {
        return out;
    };
    let num_names = le32(dir, 24).unwrap_or(0).min(4096);
    let (Some(addr_funcs), Some(addr_names), Some(addr_ord)) =
        (le32(dir, 28), le32(dir, 32), le32(dir, 36))
    else {
        return out;
    };
    for i in 0..num_names {
        if out.len() >= MAX_FORWARDERS {
            break;
        }
        let (Some(nr_off), Some(or_off)) =
            (addr_names.checked_add(4 * i), addr_ord.checked_add(2 * i))
        else {
            continue;
        };
        let (Some(name_rva), Some(ord_idx)) = (
            pe_rva(bin, image_base, nr_off, 4).and_then(|s| le32(s, 0)),
            pe_rva(bin, image_base, or_off, 2).and_then(|s| le16(s, 0)),
        ) else {
            continue;
        };
        let Some(fr_off) = addr_funcs.checked_add(4 * u32::from(ord_idx)) else {
            continue;
        };
        let Some(func_rva) = pe_rva(bin, image_base, fr_off, 4).and_then(|s| le32(s, 0)) else {
            continue;
        };
        if func_rva < dir_rva || func_rva.wrapping_sub(dir_rva) >= dir_size {
            continue;
        }
        let (Some(name), Some(fwd)) = (
            pe_rva_tail(bin, image_base, name_rva, MAX_HEADER_STR + 1)
                .and_then(|s| cstr_at(s, 0, MAX_HEADER_STR))
                .map(lossy),
            pe_rva_tail(bin, image_base, func_rva, MAX_HEADER_STR + 1)
                .and_then(|s| cstr_at(s, 0, MAX_HEADER_STR))
                .map(lossy),
        ) else {
            continue;
        };
        out.push(serde_json::json!({"name": name, "forward": fwd}));
    }
    out
}

/// Parse the CodeView RSDS record behind debug-directory entry `i`.
fn pe_pdb(bin: &LoadedBinary, image_base: u64, entry: &[u8]) -> Option<serde_json::Value> {
    if entry.len() < 28 || le32(entry, 12).unwrap_or(0) != 2 {
        return None;
    }
    let size = le32(entry, 16).unwrap_or(0).min(4096) as usize;
    let rva = le32(entry, 20).unwrap_or(0);
    if size < 25 {
        return None;
    }
    let raw = pe_rva_tail(bin, image_base, rva, size)?;
    if raw.len() < 25 {
        return None;
    }
    if raw.get(..4) != Some(b"RSDS".as_slice()) {
        return None;
    }
    let guid: &[u8; 16] = raw.get(4..20)?.try_into().ok()?;
    let age = le32(raw, 20)?;
    let path = cstr_at(raw, 24, MAX_HEADER_STR).map(lossy)?;
    Some(serde_json::json!({
        "path": path,
        "guid": guid_dashed(guid),
        "age": age,
    }))
}

/// Hunt an `RT_VERSION` resource for `VS_FIXEDFILEINFO`'s file version.
///
/// Walks three resource-directory levels (type 16 -> name/id -> language)
/// and parses the fixed info behind the first data entry. Returns
/// `(present, version)`: `present` is true when the version resource
/// exists even if the fixed info fails to parse.
fn pe_version_info(bin: &LoadedBinary, image_base: u64, dir_rva: u32) -> (bool, Option<String>) {
    let dir_at = |rva: u32| pe_rva(bin, image_base, rva, 16);
    let entry_at = |rva: u32, idx: u32| {
        pe_rva(bin, image_base, rva, 16 + 8 * (idx as usize + 1))
            .and_then(|d| d.get(16 + 8 * idx as usize..16 + 8 * idx as usize + 8))
    };
    let Some(dir) = dir_at(dir_rva) else {
        return (false, None);
    };
    let named = le16(dir, 12).unwrap_or(0) as u32;
    let ids = le16(dir, 14).unwrap_or(0) as u32;
    let total = named.saturating_add(ids).min(MAX_RESOURCE_ENTRIES as u32);
    let mut type_off = None;
    for i in 0..total {
        let Some(e) = entry_at(dir_rva, i) else {
            continue;
        };
        if le32(e, 0).unwrap_or(0) == 16 {
            type_off = Some(le32(e, 4).unwrap_or(0));
            break;
        }
    }
    let Some(type_off) = type_off else {
        return (false, None);
    };
    if type_off & 0x8000_0000 == 0 {
        return (true, None);
    }
    let sub_rva = dir_rva.wrapping_add(type_off & 0x7fff_ffff);
    let Some(sub) = dir_at(sub_rva) else {
        return (true, None);
    };
    let sub_total = (le16(sub, 12).unwrap_or(0) as u32)
        .saturating_add(le16(sub, 14).unwrap_or(0) as u32)
        .min(MAX_RESOURCE_ENTRIES as u32)
        .max(1);
    let Some(e0) = entry_at(sub_rva, 0).filter(|_| sub_total >= 1) else {
        return (true, None);
    };
    let lang_off = le32(e0, 4).unwrap_or(0);
    // Subdirectory offsets are relative to the resource base, like every
    // other level: a data offset (high bit clear) already is one.
    let lang_rva = if lang_off & 0x8000_0000 != 0 {
        let lang_dir = dir_rva.wrapping_add(lang_off & 0x7fff_ffff);
        let Some(le0) = entry_at(lang_dir, 0) else {
            return (true, None);
        };
        let data_off = le32(le0, 4).unwrap_or(0);
        if data_off & 0x8000_0000 != 0 {
            return (true, None);
        }
        dir_rva.wrapping_add(data_off)
    } else {
        dir_rva.wrapping_add(lang_off)
    };
    let Some(de) = pe_rva(bin, image_base, lang_rva, 16) else {
        return (true, None);
    };
    let data_rva = le32(de, 0).unwrap_or(0);
    let data_size = le32(de, 4).unwrap_or(0).min(MAX_VERSION_BLOB as u32) as usize;
    let Some(blob) = pe_rva_tail(bin, image_base, data_rva, data_size.min(256)) else {
        return (true, None);
    };
    // `VS_VERSION_INFO`: wLength, wValueLength, wType, UTF-16 key, pad to
    // 32 bits, then `VS_FIXEDFILEINFO`.
    const KEY: &[u8] = b"V\0S\0_\0V\0E\0R\0S\0I\0O\0N\0_\0I\0N\0F\0O\0\0\0";
    if blob.len() < 6 + KEY.len() || &blob[6..6 + KEY.len()] != KEY {
        return (true, None);
    }
    let mut fixed = 6 + KEY.len();
    fixed += (4 - fixed % 4) % 4;
    let Some(f) = blob.get(fixed..fixed + 52) else {
        return (true, None);
    };
    let get = |o: usize| u32::from_le_bytes(f[o..o + 4].try_into().expect("sliced"));
    if get(0) != 0xFEEF_04BD {
        return (true, None);
    }
    let (ms, ls) = (get(10 * 4 - 32), get(11 * 4 - 32));
    let version = format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff);
    (true, Some(version))
}

/// One resource-directory key: a numeric ID or a UTF-16 string name.
/// Ordering puts IDs ascending first, then names lexicographically, which
/// is the deterministic order reported in the `resources` object.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ResKey {
    Id(u32),
    Name(String),
}

fn res_key_json(key: &ResKey) -> serde_json::Value {
    match key {
        ResKey::Id(id) => serde_json::json!({"id": id, "name": null}),
        ResKey::Name(name) => serde_json::json!({"id": null, "name": name}),
    }
}

fn utf16_lossy(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Decode one directory-entry key. String-name offsets are relative to the
/// resource root; the length-prefixed UTF-16 name read is unit-capped and
/// clipped to [`MAX_HEADER_STR`] characters.
fn res_key(bin: &LoadedBinary, image_base: u64, root_rva: u32, raw: u32) -> Option<ResKey> {
    if raw & 0x8000_0000 == 0 {
        return Some(ResKey::Id(raw));
    }
    let str_rva = root_rva.checked_add(raw & 0x7fff_ffff)?;
    let len_bytes = pe_rva(bin, image_base, str_rva, 2)?;
    let units = (le16(len_bytes, 0)? as usize).min(MAX_RESOURCE_NAME_UNITS);
    let name_rva = str_rva.checked_add(2)?;
    let byte_len = units.checked_mul(2)?;
    let raw_name = pe_rva_tail(bin, image_base, name_rva, byte_len)?;
    if raw_name.len() < byte_len {
        return None;
    }
    Some(ResKey::Name(clip(&utf16_lossy(raw_name))))
}

/// Entries of the resource directory at `dir_rva` as `(key, offset)` pairs.
/// Counts above [`MAX_RESOURCE_ENTRIES`] and work above
/// [`MAX_RESOURCE_WORK`] set `truncated`; unreadable entries are skipped
/// (partial, never an error), mirroring [`pe_version_info`].
fn res_entries(
    bin: &LoadedBinary,
    image_base: u64,
    root_rva: u32,
    dir_rva: u32,
    work: &mut usize,
    truncated: &mut bool,
) -> Vec<(ResKey, u32)> {
    let Some(hdr) = pe_rva(bin, image_base, dir_rva, 16) else {
        return Vec::new();
    };
    let raw_total =
        (le16(hdr, 12).unwrap_or(0) as u32).saturating_add(le16(hdr, 14).unwrap_or(0) as u32);
    if raw_total > MAX_RESOURCE_ENTRIES as u32 {
        *truncated = true;
    }
    let count = raw_total.min(MAX_RESOURCE_ENTRIES as u32);
    let mut out = Vec::new();
    for i in 0..count {
        if *work >= MAX_RESOURCE_WORK {
            *truncated = true;
            break;
        }
        *work += 1;
        let i = i as usize;
        let Some(entry_end) = i
            .checked_add(1)
            .and_then(|n| n.checked_mul(8))
            .and_then(|n| n.checked_add(16))
        else {
            break;
        };
        let Some(entry) = pe_rva(bin, image_base, dir_rva, entry_end)
            .and_then(|d| d.get(entry_end - 8..entry_end))
        else {
            continue;
        };
        let (Some(key_raw), Some(off_raw)) = (le32(entry, 0), le32(entry, 4)) else {
            continue;
        };
        if let Some(key) = res_key(bin, image_base, root_rva, key_raw) {
            out.push((key, off_raw));
        }
    }
    out
}

/// Decode one `RT_STRING` block into `strings`. The directory name is the
/// 1-based block number; string `index` gets ID
/// `(block_id * 16) + index + 1` with zero-based `block_id = name - 1`,
/// per the S13 bead. Slots are length-prefixed UTF-16LE; a slot running
/// past the (capped) blob ends the block. Duplicate IDs across languages
/// keep the first decoded text.
#[allow(clippy::too_many_arguments)]
fn rt_strings(
    bin: &LoadedBinary,
    image_base: u64,
    data_rva: u32,
    data_size: u32,
    block_id: u32,
    strings: &mut Vec<(u32, String)>,
    truncated: &mut bool,
) {
    let Some(zero_based) = block_id.checked_sub(1) else {
        return;
    };
    if !(1..=4096).contains(&block_id) {
        return;
    }
    let Some(base_id) = zero_based.checked_mul(16).and_then(|n| n.checked_add(1)) else {
        return;
    };
    let blob_size = data_size.min(MAX_RESOURCE_BLOB as u32) as usize;
    if blob_size == 0 {
        return;
    }
    let Some(blob) = pe_rva_tail(bin, image_base, data_rva, blob_size) else {
        return;
    };
    let mut at = 0usize;
    for index in 0..16u32 {
        let Some(units) = le16(blob, at) else {
            break;
        };
        let Some(start) = at.checked_add(2) else {
            break;
        };
        let Some(end) = start.checked_add(usize::from(units) * 2) else {
            break;
        };
        let Some(raw) = blob.get(start..end) else {
            break;
        };
        let Some(id) = base_id.checked_add(index) else {
            break;
        };
        if !strings.iter().any(|(seen, _)| *seen == id) {
            if strings.len() >= MAX_RESOURCE_STRINGS {
                *truncated = true;
                return;
            }
            strings.push((id, clip(&utf16_lossy(raw))));
        }
        at = end;
    }
}

/// One enumerated resource type with its name keys, language keys and
/// leaf (language-level data entry) count.
struct ResType {
    key: ResKey,
    count: usize,
    names: Vec<ResKey>,
    languages: Vec<ResKey>,
}

/// Bounded three-level resource enumeration plus `RT_STRING` decoding as
/// the additive `resources` object. Caps: [`MAX_RESOURCE_ENTRIES`] per
/// level, [`MAX_RESOURCE_WORK`] directory entries read,
/// [`MAX_RESOURCE_TOTAL`] leaves, [`MAX_RESOURCE_STRINGS`] strings; any
/// cap sets `truncated` instead of dropping silently. Each directory RVA
/// is visited once, and hostile sub-offsets skip only that branch, so the
/// whole `headers` document still returns.
fn pe_resources(
    bin: &LoadedBinary,
    image_base: u64,
    resource_dir: Option<(u32, u32)>,
) -> serde_json::Value {
    let absent = |present: bool| {
        serde_json::json!({
            "present": present,
            "types": [],
            "strings": [],
            "truncated": false,
            "count": 0,
        })
    };
    let Some((root_rva, _)) = resource_dir.filter(|(rva, _)| *rva != 0) else {
        return absent(false);
    };
    if pe_rva(bin, image_base, root_rva, 16).is_none() {
        return absent(false);
    }
    use std::collections::HashSet;
    let mut truncated = false;
    let mut work = 0usize;
    let mut total = 0usize;
    let mut visited: HashSet<u32> = HashSet::from([root_rva]);
    let mut types: Vec<ResType> = Vec::new();
    let mut strings: Vec<(u32, String)> = Vec::new();
    let root_entries = res_entries(
        bin,
        image_base,
        root_rva,
        root_rva,
        &mut work,
        &mut truncated,
    );
    'walk: for (type_key, type_off) in root_entries {
        let ty_idx = match types.iter().position(|t| t.key == type_key) {
            Some(i) => i,
            None => {
                types.push(ResType {
                    key: type_key.clone(),
                    count: 0,
                    names: Vec::new(),
                    languages: Vec::new(),
                });
                types.len() - 1
            }
        };
        if type_off & 0x8000_0000 == 0 {
            continue;
        }
        let Some(sub_rva) = root_rva.checked_add(type_off & 0x7fff_ffff) else {
            continue;
        };
        if !visited.insert(sub_rva) {
            continue;
        }
        let name_entries = res_entries(
            bin,
            image_base,
            root_rva,
            sub_rva,
            &mut work,
            &mut truncated,
        );
        for (name_key, name_off) in name_entries {
            types[ty_idx].names.push(name_key.clone());
            if name_off & 0x8000_0000 == 0 {
                continue;
            }
            let Some(lang_rva) = root_rva.checked_add(name_off & 0x7fff_ffff) else {
                continue;
            };
            if !visited.insert(lang_rva) {
                continue;
            }
            let lang_entries = res_entries(
                bin,
                image_base,
                root_rva,
                lang_rva,
                &mut work,
                &mut truncated,
            );
            for (lang_key, lang_off) in lang_entries {
                types[ty_idx].languages.push(lang_key.clone());
                if lang_off & 0x8000_0000 != 0 {
                    continue;
                }
                if total >= MAX_RESOURCE_TOTAL {
                    truncated = true;
                    break 'walk;
                }
                let Some(de_rva) = root_rva.checked_add(lang_off) else {
                    continue;
                };
                let Some(de) = pe_rva(bin, image_base, de_rva, 16) else {
                    continue;
                };
                total += 1;
                types[ty_idx].count += 1;
                if type_key == ResKey::Id(6)
                    && let ResKey::Id(block_id) = name_key
                {
                    let (data_rva, data_size) =
                        (le32(de, 0).unwrap_or(0), le32(de, 4).unwrap_or(0));
                    rt_strings(
                        bin,
                        image_base,
                        data_rva,
                        data_size,
                        block_id,
                        &mut strings,
                        &mut truncated,
                    );
                }
            }
        }
    }
    for ty in &mut types {
        ty.names.sort();
        ty.names.dedup();
        ty.languages.sort();
        ty.languages.dedup();
    }
    types.sort_by(|a, b| a.key.cmp(&b.key));
    strings.sort_by_key(|(id, _)| *id);
    let types_json: Vec<serde_json::Value> = types
        .iter()
        .map(|ty| {
            serde_json::json!({
                "id": match &ty.key {
                    ResKey::Id(id) => serde_json::json!(id),
                    ResKey::Name(_) => serde_json::Value::Null,
                },
                "name": match &ty.key {
                    ResKey::Id(_) => serde_json::Value::Null,
                    ResKey::Name(name) => serde_json::json!(name),
                },
                "count": ty.count,
                "names": ty.names.iter().map(res_key_json).collect::<Vec<_>>(),
                "languages": ty.languages.iter().map(res_key_json).collect::<Vec<_>>(),
            })
        })
        .collect();
    let strings_json: Vec<serde_json::Value> = strings
        .iter()
        .map(|(id, text)| serde_json::json!({"id": id, "text": text}))
        .collect();
    serde_json::json!({
        "present": true,
        "types": types_json,
        "strings": strings_json,
        "truncated": truncated,
        "count": total,
    })
}

/// Delay-load imports via `object`: library plus bounded function names.
fn pe_delay_load(bytes: &[u8]) -> Vec<serde_json::Value> {
    use object::read::pe::{PeFile32, PeFile64};
    fn libs<Pe>(pe: &object::read::pe::PeFile<'_, Pe>) -> Vec<serde_json::Value>
    where
        Pe: object::read::pe::ImageNtHeaders,
    {
        use object::LittleEndian as LE;
        let mut out = Vec::new();
        let Ok(Some(table)) = pe.delay_load_import_table() else {
            return out;
        };
        let Ok(mut descs) = table.descriptors() else {
            return out;
        };
        while let Ok(Some(d)) = descs.next() {
            if out.len() >= MAX_DELAY_LIBS {
                break;
            }
            let library = table
                .name(d.dll_name_rva.get(LE))
                .map(lossy)
                .unwrap_or_else(|_| "<invalid>".to_string());
            let mut functions = Vec::new();
            if let Ok(mut thunks) = table.thunks(d.import_name_table_rva.get(LE)) {
                while let Ok(Some(t)) = thunks.next::<Pe>() {
                    if functions.len() >= MAX_DELAY_FUNCS {
                        break;
                    }
                    match table.import::<Pe>(t) {
                        Ok(object::read::pe::Import::Ordinal(o)) => {
                            functions.push(serde_json::Value::String(format!("#{o}")));
                        }
                        Ok(object::read::pe::Import::Name(_, n)) => {
                            functions.push(serde_json::Value::String(lossy(n)));
                        }
                        Err(_) => {}
                    }
                }
            }
            let count = functions.len();
            out.push(serde_json::json!({
                "library": library,
                "functions": functions,
                "count": count,
            }));
        }
        out
    }
    match object::FileKind::parse(bytes) {
        Ok(object::FileKind::Pe32) => PeFile32::parse(bytes)
            .map(|pe| libs(&pe))
            .unwrap_or_default(),
        Ok(object::FileKind::Pe64) => PeFile64::parse(bytes)
            .map(|pe| libs(&pe))
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Parsed PE header fields shared by the 32- and 64-bit branches below:
///
/// timestamp, subsystem, DLL characteristics, image base, the
/// export/security/debug/resource data directories, and the Rich header.
type PeFieldSet<'a> = (
    u32,
    u16,
    u16,
    u64,
    Option<(u32, u32)>,
    Option<(u32, u32)>,
    Option<(u32, u32)>,
    Option<(u32, u32)>,
    Option<object::read::pe::RichHeaderInfo<'a>>,
);

/// Full PE triage object, or `null` when the bytes are not a PE.
pub(super) fn pe_headers(bytes: &[u8], loaded: &LoadedBinary) -> Option<serde_json::Value> {
    use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile32, PeFile64};
    use object::{FileKind, LittleEndian as LE};
    enum Pe<'a> {
        P32(PeFile32<'a>),
        P64(PeFile64<'a>),
    }
    let pe = match FileKind::parse(bytes) {
        Ok(FileKind::Pe32) => PeFile32::parse(bytes).ok().map(Pe::P32),
        Ok(FileKind::Pe64) => PeFile64::parse(bytes).ok().map(Pe::P64),
        _ => None,
    }?;
    // Borrow the parsed headers once per variant.
    macro_rules! fields {
        ($p:expr) => {{
            let fh = $p.nt_headers().file_header();
            let oh = $p.nt_headers().optional_header();
            (
                fh.time_date_stamp.get(LE),
                oh.subsystem().0,
                oh.dll_characteristics().0,
                oh.image_base(),
                $p.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_EXPORT as usize)
                    .map(|d| (d.virtual_address.get(LE), d.size.get(LE))),
                $p.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_SECURITY as usize)
                    .map(|d| (d.virtual_address.get(LE), d.size.get(LE))),
                $p.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_DEBUG as usize)
                    .map(|d| (d.virtual_address.get(LE), d.size.get(LE))),
                $p.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_RESOURCE as usize)
                    .map(|d| (d.virtual_address.get(LE), d.size.get(LE))),
                $p.rich_header_info(),
            )
        }};
    }
    let (
        timestamp,
        subsystem,
        dll,
        image_base,
        export_dir,
        security_dir,
        debug_dir,
        resource_dir,
        rich,
    ): PeFieldSet<'_> = match &pe {
        Pe::P32(p) => fields!(p),
        Pe::P64(p) => fields!(p),
    };
    let rich_json = match rich {
        None => serde_json::json!({"present": false}),
        Some(info) => {
            let mut entries = Vec::new();
            let mut raw = Vec::new();
            for e in info.unmasked_entries().take(MAX_RICH_ENTRIES + 1) {
                if entries.len() >= MAX_RICH_ENTRIES {
                    break;
                }
                raw.extend_from_slice(&e.comp_id.to_le_bytes());
                raw.extend_from_slice(&e.count.to_le_bytes());
                entries.push(serde_json::json!({"comp_id": e.comp_id, "count": e.count}));
            }
            serde_json::json!({
                "present": true,
                "entries": entries,
                "md5": md5_hex(&raw),
            })
        }
    };
    let (auth_present, auth_size) = match security_dir {
        Some((_, s)) if s != 0 => (true, s),
        _ => (false, 0),
    };
    let pdb = debug_dir.and_then(|(rva, size)| {
        let count = (size / 28).min(MAX_DEBUG_ENTRIES as u32);
        (0..count).find_map(|i| {
            let entry_rva = rva.checked_add(28 * i)?;
            pe_rva(loaded, image_base, entry_rva, 28).and_then(|e| pe_pdb(loaded, image_base, e))
        })
    });
    let (ver_present, ver_version) = resource_dir
        .map(|(rva, _)| pe_version_info(loaded, image_base, rva))
        .unwrap_or((false, None));
    let forwarders = export_dir
        .map(|(rva, size)| pe_forwarders(loaded, image_base, rva, size))
        .unwrap_or_default();
    let resources = pe_resources(loaded, image_base, resource_dir);
    Some(serde_json::json!({
        "timestamp": timestamp,
        "subsystem": subsystem,
        "subsystem_name": subsystem_name(subsystem),
        "dll_characteristics": dll,
        "aslr": dll & 0x0040 != 0,
        "dep": dll & 0x0100 != 0,
        "cfg": dll & 0x4000 != 0,
        "high_entropy_va": dll & 0x0020 != 0,
        "rich": rich_json,
        "imphash": imphash(&loaded.imports),
        "authenticode": {"present": auth_present, "size": auth_size},
        "pdb": pdb,
        "version_info": {"present": ver_present, "file_version": ver_version},
        "resources": resources,
        "delay_load": pe_delay_load(bytes),
        "export_forwarders": forwarders,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::format::loader::BinaryFormat;

    /// One file-backed section at `rva` under `image_base`, with its bytes
    /// in a covering segment like the loader maps PE sections.
    fn bin_at(image_base: u64, rva: u32, data: Vec<u8>) -> LoadedBinary {
        let vaddr = image_base + u64::from(rva);
        let file_size = data.len() as u64;
        let entropy = crate::format::loader::section_entropy(&data);
        LoadedBinary {
            format: BinaryFormat::Pe,
            arch: crate::arch::Arch::X86_32,
            entry: None,
            segments: vec![crate::format::loader::Segment {
                vaddr,
                mem_size: file_size,
                data,
                readable: true,
                writable: false,
                executable: false,
            }],
            sections: vec![crate::format::loader::Section {
                name: ".rsrc".to_string(),
                vaddr,
                size: file_size,
                file_off: 0,
                file_size,
                entropy,
                readable: true,
                writable: false,
                executable: false,
            }],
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
        }
    }

    #[test]
    fn pe_version_info_reads_file_version() {
        const BASE: u64 = 0x400_000;
        const RVA: u32 = 0x2000;
        let mut r = vec![0u8; 256];
        let put16 = |r: &mut [u8], off: usize, x: u16| {
            r[off..off + 2].copy_from_slice(&x.to_le_bytes());
        };
        let put32 = |r: &mut [u8], off: usize, x: u32| {
            r[off..off + 4].copy_from_slice(&x.to_le_bytes());
        };
        // Level 0: one ID entry, type 16 -> subdir at 24.
        put16(&mut r, 14, 1);
        put32(&mut r, 16, 16);
        put32(&mut r, 20, 0x8000_0000 | 24);
        // Level 1: one ID entry, name 1 -> language dir at 48.
        put16(&mut r, 24 + 14, 1);
        put32(&mut r, 40, 1);
        put32(&mut r, 44, 0x8000_0000 | 48);
        // Level 2: one language entry -> data entry at 72.
        put16(&mut r, 48 + 14, 1);
        put32(&mut r, 64, 0x409);
        put32(&mut r, 68, 72);
        // Data entry: blob at RVA+128.
        put32(&mut r, 72, RVA + 128);
        put32(&mut r, 76, 96);
        // VS_VERSION_INFO with file version 1.2.3.4.
        let key: Vec<u8> = "VS_VERSION_INFO\0"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        put16(&mut r, 128, 96);
        put16(&mut r, 130, 52);
        put16(&mut r, 132, 1);
        r[134..134 + key.len()].copy_from_slice(&key);
        let fixed = 134 + key.len() + (4 - (134 + key.len()) % 4) % 4;
        put32(&mut r, fixed, 0xFEEF_04BD);
        put32(&mut r, fixed + 8, (1 << 16) | 2);
        put32(&mut r, fixed + 12, (3 << 16) | 4);
        let bin = bin_at(BASE, RVA, r);
        let (present, version) = pe_version_info(&bin, BASE, RVA);
        assert!(present);
        assert_eq!(version.as_deref(), Some("1.2.3.4"));
    }

    #[test]
    fn pe_pdb_reads_codeview() {
        const BASE: u64 = 0x400_000;
        let mut blob = Vec::new();
        blob.extend_from_slice(b"RSDS");
        blob.extend_from_slice(&(0..16u8).collect::<Vec<u8>>());
        blob.extend_from_slice(&7u32.to_le_bytes());
        blob.extend_from_slice(b"C:\\b\\x.pdb\0");
        let mut entry = vec![0u8; 28];
        entry[12..16].copy_from_slice(&2u32.to_le_bytes());
        entry[16..20].copy_from_slice(&(blob.len() as u32).to_le_bytes());
        entry[20..24].copy_from_slice(&0x3000u32.to_le_bytes());
        let mut data = vec![0u8; 0x100];
        data[..blob.len()].copy_from_slice(&blob);
        let bin = bin_at(BASE, 0x3000, data);
        let pdb = pe_pdb(&bin, BASE, &entry).expect("pdb");
        assert_eq!(pdb["path"], "C:\\b\\x.pdb");
        assert_eq!(pdb["guid"], "00010203-0405-0607-0809-0a0b0c0d0e0f");
        assert_eq!(pdb["age"], 7);
    }

    #[test]
    fn pe_forwarders_resolve_inside_dir() {
        const BASE: u64 = 0x400_000;
        const DIR: u32 = 0x3000;
        let mut s = vec![0u8; 0x200];
        let put32 = |s: &mut [u8], off: usize, x: u32| {
            s[off..off + 4].copy_from_slice(&x.to_le_bytes());
        };
        put32(&mut s, 20, 1); // NumberOfFunctions
        put32(&mut s, 24, 1); // NumberOfNames
        put32(&mut s, 28, DIR + 0x100); // AddressOfFunctions
        put32(&mut s, 32, DIR + 0x110); // AddressOfNames
        put32(&mut s, 36, DIR + 0x120); // AddressOfNameOrdinals
        put32(&mut s, 0x100, DIR + 100); // func[0] lands inside the dir
        put32(&mut s, 0x110, DIR + 0x130); // names[0]
        s[0x120..0x122].copy_from_slice(&0u16.to_le_bytes());
        s[100..100 + 14].copy_from_slice(b"otherdll.func\0");
        s[0x130..0x130 + 9].copy_from_slice(b"myexport\0");
        let bin = bin_at(BASE, DIR, s);
        let out = pe_forwarders(&bin, BASE, DIR, 200);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["name"], "myexport");
        assert_eq!(out[0]["forward"], "otherdll.func");
    }
}
