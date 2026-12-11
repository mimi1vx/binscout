//! On-demand header metadata (`headers` command / MCP tool).
//!
//! [`headers_of`] parses the raw container bytes on demand and returns one
//! JSON value with triage staples plus file hashes: PE timestamps,
//! mitigations, Rich data, imphash, Authenticode/PDB/version resources,
//! bounded resource enumeration with decoded `RT_STRING` strings,
//! delay-load imports and export forwarders; ELF interpreter, needed
//! libraries, RUNPATH/RPATH, RELRO/NX/PIE, build-id and stripped state;
//! Mach-O load commands, dylibs, min-OS/SDK, code signature, entitlements
//! and UUID; plus a capped `container: {kind, members}` list for
//! ZIP-class containers reachable here (explicit-raw opens; auto opens
//! fail `Unsupported` in the loader first), `sha256` (the project's
//! content identity) and `md5` for VirusTotal-style lookups.
//! Nothing is persisted: the sidecar is never
//! touched, and unparseable inputs degrade to `null` fields rather than
//! errors. String outputs clip to [`MAX_HEADER_STR`] characters and every
//! list carries a cap, so hostile headers cannot blow up the document.
//!
//! MD5 here is a fingerprint (imphash, Rich hash, VT lookups), never a
//! security control; it is implemented inline (RFC 1321) so no new
//! dependency enters the supply chain (`digest 0.10` via `md-5` would
//! duplicate the `digest 0.11` already in the graph and trip the
//! `[bans] multiple-versions` gate). `tlsh`/`ssdeep` stay out for the same
//! reason: new deps need a `deny.toml` review first.

use crate::format::loader::{BinaryFormat, ImportRef, LoadedBinary};

mod elf;
mod macho;
mod pe;

use self::elf::elf_headers;
use self::macho::macho_headers;
use self::pe::pe_headers;

/// Per-string clip in characters: long paths and dylib names stay bounded.
pub const MAX_HEADER_STR: usize = 256;
/// Cap on reported ELF `DT_NEEDED` entries.
pub const MAX_NEEDED: usize = 128;
/// Cap on reported Mach-O dylibs.
pub const MAX_DYLIBS: usize = 128;
/// Cap on reported Mach-O load commands.
pub const MAX_COMMANDS: usize = 256;
/// Cap on reported Rich header entries.
pub const MAX_RICH_ENTRIES: usize = 256;
/// Cap on reported delay-load libraries.
pub const MAX_DELAY_LIBS: usize = 64;
/// Cap on reported functions per delay-load library.
pub const MAX_DELAY_FUNCS: usize = 512;
/// Cap on reported export forwarders.
pub const MAX_FORWARDERS: usize = 128;
/// Cap on scanned debug-directory entries.
pub(super) const MAX_DEBUG_ENTRIES: usize = 64;
/// Cap on scanned resource-directory entries per level.
pub(super) const MAX_RESOURCE_ENTRIES: usize = 512;
/// Cap on bytes read for one version-info blob.
pub(super) const MAX_VERSION_BLOB: usize = 16384;
/// Cap on bytes read for one decoded resource blob (shares the
/// version-blob cap).
pub(super) const MAX_RESOURCE_BLOB: usize = MAX_VERSION_BLOB;
/// Cap on leaf entries enumerated across the whole resource tree.
pub(super) const MAX_RESOURCE_TOTAL: usize = 1024;
/// Cap on directory entries read across all resource levels (work bound
/// against exponential fan-out through repeated subdirectories).
pub(super) const MAX_RESOURCE_WORK: usize = 4096;
/// Cap on decoded `RT_STRING` items reported.
pub(super) const MAX_RESOURCE_STRINGS: usize = 512;
/// Cap on UTF-16 code units read for one directory string name.
pub(super) const MAX_RESOURCE_NAME_UNITS: usize = 512;
/// Cap on code-signature blob index entries when hunting entitlements.
pub(super) const MAX_SIG_BLOBS: usize = 64;

/// Lowercase hex MD5 of `data` (RFC 1321; fingerprint use only, see above).
pub(super) fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) =
        (0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes(chunk[4 * i..4 * i + 4].try_into().expect("chunked"));
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..16 => ((b & c) | ((!b) & d), i),
                16..32 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..48 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for w in [a0, b0, c0, d0] {
        for b in w.to_le_bytes() {
            out.push(char::from_digit(u32::from(b >> 4), 16).expect("hex digit"));
            out.push(char::from_digit(u32::from(b & 0x0f), 16).expect("hex digit"));
        }
    }
    out
}

/// Classic imphash over the loader's import table: lowercase
/// `library.name` pairs in table order, comma-joined, MD5-hashed.
///
/// Ordinal-only imports render as `library.N` (the loader's `#N` without
/// the `#`), matching the `library.ordinal` convention. Returns `None`
/// when there are no imports (nothing to hash).
///
/// # Example
///
/// ```
/// use binscout::format::headers::imphash;
/// use binscout::format::loader::ImportRef;
/// let imports = vec![ImportRef {
///     library: "KERNEL32.dll".to_string(),
///     name: "CreateFileA".to_string(),
///     ordinal: None,
///     unresolved: false,
///     demangled: None,
///     address: None,
/// }];
/// assert_eq!(
///     imphash(&imports).as_deref(),
///     Some("a5cac3dbd4f004df82abbe238d4eaf06")
/// );
/// ```
#[must_use]
pub fn imphash(imports: &[ImportRef]) -> Option<String> {
    if imports.is_empty() {
        return None;
    }
    let mut canonical = String::new();
    for (i, imp) in imports.iter().enumerate() {
        if i > 0 {
            canonical.push(',');
        }
        let name = imp.name.strip_prefix('#').unwrap_or(&imp.name);
        canonical.push_str(&format!(
            "{}.{}",
            imp.library.to_lowercase(),
            name.to_lowercase()
        ));
    }
    Some(md5_hex(canonical.as_bytes()))
}

/// Clip to [`MAX_HEADER_STR`] characters (never splits a boundary: counts
/// in `char`s, not bytes).
pub(super) fn clip(s: &str) -> String {
    if s.chars().count() > MAX_HEADER_STR {
        s.chars().take(MAX_HEADER_STR).collect()
    } else {
        s.to_string()
    }
}

/// Lossy-decode `bytes` and clip to [`MAX_HEADER_STR`] characters.
pub(super) fn lossy(bytes: &[u8]) -> String {
    clip(&String::from_utf8_lossy(bytes))
}

pub(super) fn le16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .and_then(|w| w.try_into().ok())
        .map(u16::from_le_bytes)
}

pub(super) fn le32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .and_then(|w| w.try_into().ok())
        .map(u32::from_le_bytes)
}

pub(super) fn be32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .and_then(|w| w.try_into().ok())
        .map(u32::from_be_bytes)
}

/// NUL-terminated byte string at `off`, at most `max` bytes (exclusive of
/// the NUL); `None` when out of bounds or unterminated within `max`.
pub(super) fn cstr_at(bytes: &[u8], off: usize, max: usize) -> Option<&[u8]> {
    let tail = bytes.get(off..)?;
    let end = tail.iter().take(max + 1).position(|&c| c == 0)?;
    if end > max {
        return None;
    }
    Some(&tail[..end])
}

pub(super) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from_digit(u32::from(*b >> 4), 16).expect("hex digit"));
        out.push(char::from_digit(u32::from(*b & 0x0f), 16).expect("hex digit"));
    }
    out
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` from 16 bytes.
pub(super) fn guid_dashed(b: &[u8; 16]) -> String {
    let h = hex(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Map a PE RVA to file bytes through the loader's section table.
///
/// Sections carry flat virtual addresses (`IMAGE_BASE + RVA` on PE), so
/// the section RVA is `vaddr - image_base`. Returns exactly `len` covering
/// bytes, or `None` when unmapped or past the file-backed prefix
/// (zero-fill tails hold no parseable headers). A VA-shaped table
/// (`vaddr == RVA`) resolves on a second pass, so forged-but-parseable
/// layouts still resolve.
///
/// For NUL-terminated strings and blobs of unknown length use
/// [`pe_rva_tail`], which returns the bounded tail instead.
/// Exactly `len` file-backed bytes at `va` within one segment, if any.
fn seg_bytes(segments: &[crate::format::loader::Segment], va: u64, len: usize) -> Option<&[u8]> {
    for seg in segments {
        let Some(off) = va.checked_sub(seg.vaddr) else {
            continue;
        };
        let Ok(off) = usize::try_from(off) else {
            continue;
        };
        let Some(end) = off.checked_add(len) else {
            continue;
        };
        if end <= seg.data.len() {
            return seg.data.get(off..end);
        }
    }
    None
}

/// File-backed tail at `va` within one segment, if any.
fn seg_tail(segments: &[crate::format::loader::Segment], va: u64) -> Option<&[u8]> {
    for seg in segments {
        let Some(off) = va.checked_sub(seg.vaddr) else {
            continue;
        };
        let Ok(off) = usize::try_from(off) else {
            continue;
        };
        if let Some(tail) = seg.data.get(off..)
            && !tail.is_empty()
        {
            return Some(tail);
        }
    }
    None
}

/// Map a PE RVA to exactly `len` file bytes through the section map.
///
/// Same two-pass base probe as before (`vaddr == image_base + rva` first,
/// then a VA-shaped table); the section only bounds the range, the bytes
/// come from the segment store, so sections stay metadata-only.
pub(super) fn pe_rva(bin: &LoadedBinary, image_base: u64, rva: u32, len: usize) -> Option<&[u8]> {
    let rva = u64::from(rva);
    for base in [image_base, 0] {
        for sec in &bin.sections {
            let Some(start) = sec.vaddr.checked_sub(base) else {
                continue;
            };
            if rva < start {
                continue;
            }
            let off = rva - start;
            if off.saturating_add(len as u64) > sec.file_size {
                continue;
            }
            let Some(va) = sec.vaddr.checked_add(off) else {
                continue;
            };
            if let Some(s) = seg_bytes(&bin.segments, va, len)
                && s.len() == len
            {
                return Some(s);
            }
        }
    }
    None
}

/// Map a PE RVA to at most `maxlen` file bytes from the RVA offset.
///
/// Same section map as [`pe_rva`], but for strings and blobs whose exact
/// length is unknown upfront: callers bound the tail with [`cstr_at`] or an
/// explicit length check instead of requiring the full span file-backed.
pub(super) fn pe_rva_tail(
    bin: &LoadedBinary,
    image_base: u64,
    rva: u32,
    maxlen: usize,
) -> Option<&[u8]> {
    let rva = u64::from(rva);
    for base in [image_base, 0] {
        for sec in &bin.sections {
            let Some(start) = sec.vaddr.checked_sub(base) else {
                continue;
            };
            if rva < start {
                continue;
            }
            let off = rva - start;
            if off >= sec.file_size {
                continue;
            }
            let Some(va) = sec.vaddr.checked_add(off) else {
                continue;
            };
            if let Some(s) = seg_tail(&bin.segments, va)
                && !s.is_empty()
            {
                return Some(&s[..s.len().min(maxlen)]);
            }
        }
    }
    None
}

/// PE subsystem number to short name.
pub(super) fn subsystem_name(sub: u16) -> &'static str {
    match sub {
        0 => "UNKNOWN",
        1 => "NATIVE",
        2 => "WINDOWS_GUI",
        3 => "WINDOWS_CUI",
        5 => "OS2_CUI",
        7 => "POSIX_CUI",
        8 => "NATIVE_WINDOWS",
        9 => "WINDOWS_CE_GUI",
        10 => "EFI_APPLICATION",
        11 => "EFI_BOOT_SERVICE_DRIVER",
        12 => "EFI_RUNTIME_DRIVER",
        13 => "EFI_ROM",
        14 => "XBOX",
        16 => "WINDOWS_BOOT_APPLICATION",
        17 => "XBOX_CODE_CATALOG",
        _ => "UNKNOWN",
    }
}

/// Detect the container format of `bytes` for the `format` field.
///
/// Falls back to the loader's format when the bytes carry no recognized
/// magic (explicit-raw opens of arbitrary blobs).
fn detect_format(bytes: &[u8], loaded: &LoadedBinary) -> &'static str {
    if crate::format::loader::le::is_le(bytes) {
        return "le";
    }
    match object::FileKind::parse(bytes) {
        Ok(object::FileKind::Elf32) | Ok(object::FileKind::Elf64) => "elf",
        Ok(object::FileKind::Pe32) | Ok(object::FileKind::Pe64) => "pe",
        Ok(object::FileKind::MachO32)
        | Ok(object::FileKind::MachO64)
        | Ok(object::FileKind::MachOFat32)
        | Ok(object::FileKind::MachOFat64) => "macho",
        Ok(object::FileKind::Coff) => "coff",
        _ => match loaded.format {
            BinaryFormat::Elf => "elf",
            BinaryFormat::Pe => "pe",
            BinaryFormat::MachO => "macho",
            BinaryFormat::Coff => "coff",
            BinaryFormat::Le => "le",
            BinaryFormat::Raw => "raw",
        },
    }
}

/// On-demand header metadata plus file hashes as one JSON value.
///
/// Parses `bytes` (the analyzed file's contents) with `loaded` supplying
/// the section map and import table; `sha256` is the project's content
/// identity. Format-specific objects are `null` for other formats; unknown
/// fields degrade to `null`/empty rather than erroring. Reads nothing
/// beyond `bytes` and writes nothing anywhere.
///
/// JSON shape (`protocol` follows [`crate::protocol::WIRE_PROTOCOL`]; additive-only,
/// so the wire revision is unchanged):
///
/// ```json
/// {"format": "pe", "size": 0, "sha256": "…", "md5": "…",
///  "pe": {"timestamp": 0, "subsystem": 3, "subsystem_name": "WINDOWS_CUI",
///   "dll_characteristics": 0, "aslr": false, "dep": false,
///   "cfg": false, "high_entropy_va": false,
///   "rich": {"present": false}, "imphash": null,
///   "authenticode": {"present": false, "size": 0}, "pdb": null,
///   "version_info": {"present": false, "file_version": null},
///   "resources": {"present": false, "types": [], "strings": [],
///    "truncated": false, "count": 0},
///   "delay_load": [], "export_forwarders": []},
///  "elf": null, "macho": null, "container": null}
/// ```
///
/// `container` is `{"kind": "zip", "members": [...]}` (member names
/// capped at [`crate::format::loader::MAX_CONTAINER_MEMBERS`] and clipped to
/// [`MAX_HEADER_STR`] characters) when the bytes sniff as an archive
/// container — reachable on explicit-raw opens, since auto opens fail
/// `Unsupported` in the loader first — and `null` otherwise. Additive
/// only: no persisted shape changes.
///
/// PE `resources` is `{"present": bool, "types": [{"id", "name", "count",
/// "names": [{"id", "name"}], "languages": [{"id", "name"}]}], "strings":
/// [{"id", "text"}], "truncated": bool, "count": int}`: bounded
/// three-level enumeration (512 entries per level, 4096 directory entries
/// read, 1024 leaves, 512 strings) plus decoded `RT_STRING` blocks. MUI,
/// icon, manifest and dialog payloads are enumerated by type/name/language
/// only, never decoded.
#[must_use]
pub fn headers_of(bytes: &[u8], loaded: &LoadedBinary, sha256: &str) -> serde_json::Value {
    let format = detect_format(bytes, loaded);
    let (pe, elf, macho) = match format {
        "pe" => (pe_headers(bytes, loaded), None, None),
        "elf" => (None, elf_headers(bytes), None),
        "macho" => (None, None, macho_headers(bytes, loaded.arch)),
        _ => (None, None, None),
    };
    let container = match crate::format::loader::sniff_container(bytes) {
        Ok(Some(info)) => Some(serde_json::json!({
            "kind": info.kind,
            "members": info.members.iter().map(|m| clip(m)).collect::<Vec<_>>(),
        })),
        Ok(None) => None,
        // Truncated ZIP under an explicit-raw open: still name the kind.
        Err(_) => crate::format::loader::container_kind(bytes)
            .map(|kind| serde_json::json!({"kind": kind, "members": []})),
    };
    serde_json::json!({
        "protocol": crate::protocol::WIRE_PROTOCOL,
        "format": format,
        "size": bytes.len() as u64,
        "sha256": sha256,
        "md5": md5_hex(bytes),
        "pe": pe,
        "elf": elf,
        "macho": macho,
        "container": container,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_vectors_match_rfc1321() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
        assert_eq!(
            md5_hex(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
            "d174ab98d277d9f5a5611c2c9f419d9f"
        );
        assert_eq!(
            md5_hex(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            ),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
    }

    #[test]
    fn imphash_is_empty_aware_and_ordinal_stripped() {
        assert_eq!(imphash(&[]), None);
        let named = ImportRef {
            library: "KERNEL32.dll".to_string(),
            name: "CreateFileA".to_string(),
            ordinal: None,
            unresolved: false,
            demangled: None,
            address: None,
        };
        let ordinal = ImportRef {
            library: "TESTDLL.dll".to_string(),
            name: "#1".to_string(),
            ordinal: Some(1),
            unresolved: true,
            demangled: None,
            address: None,
        };
        let h = imphash(&[named, ordinal]).expect("hash");
        assert_eq!(h.len(), 32);
        assert_eq!(h, md5_hex(b"kernel32.dll.createfilea,testdll.dll.1"));
    }

    #[test]
    fn subsystem_names_cover_common_values() {
        assert_eq!(subsystem_name(2), "WINDOWS_GUI");
        assert_eq!(subsystem_name(3), "WINDOWS_CUI");
        assert_eq!(subsystem_name(99), "UNKNOWN");
    }
}
