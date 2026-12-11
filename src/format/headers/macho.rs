use super::{MAX_COMMANDS, MAX_DYLIBS, MAX_HEADER_STR, MAX_SIG_BLOBS, be32, cstr_at, hex, lossy};

/// Mach-O load-command number to name.
fn macho_command_name(cmd: u32) -> String {
    const REQ: u32 = 0x8000_0000;
    match cmd {
        0x1 => "LC_SEGMENT".to_string(),
        0x2 => "LC_SYMTAB".to_string(),
        0x3 => "LC_SYMSEG".to_string(),
        0x4 => "LC_THREAD".to_string(),
        0x5 => "LC_UNIXTHREAD".to_string(),
        0x6 => "LC_LOADFVMLIB".to_string(),
        0x7 => "LC_IDFVMLIB".to_string(),
        0x8 => "LC_IDENT".to_string(),
        0x9 => "LC_FVMFILE".to_string(),
        0xa => "LC_PREPAGE".to_string(),
        0xb => "LC_DYSYMTAB".to_string(),
        0xc => "LC_LOAD_DYLIB".to_string(),
        0xd => "LC_ID_DYLIB".to_string(),
        0xe => "LC_LOAD_DYLINKER".to_string(),
        0xf => "LC_ID_DYLINKER".to_string(),
        0x10 => "LC_PREBOUND_DYLIB".to_string(),
        0x11 => "LC_ROUTINES".to_string(),
        0x12 => "LC_SUB_FRAMEWORK".to_string(),
        0x13 => "LC_SUB_UMBRELLA".to_string(),
        0x14 => "LC_SUB_CLIENT".to_string(),
        0x15 => "LC_SUB_LIBRARY".to_string(),
        0x16 => "LC_TWOLEVEL_HINTS".to_string(),
        0x17 => "LC_PREBIND_CKSUM".to_string(),
        0x18 => "LC_LOAD_WEAK_DYLIB".to_string(),
        0x19 => "LC_SEGMENT_64".to_string(),
        0x1a => "LC_ROUTINES_64".to_string(),
        0x1b => "LC_UUID".to_string(),
        0x1c => "LC_RPATH".to_string(),
        0x1d => "LC_CODE_SIGNATURE".to_string(),
        0x1e => "LC_SEGMENT_SPLIT_INFO".to_string(),
        0x1f => "LC_REEXPORT_DYLIB".to_string(),
        0x20 => "LC_DYLIB_CODE_SIGN_DRS".to_string(),
        0x21 => "LC_ENCRYPTION_INFO".to_string(),
        0x22 => "LC_DYLD_INFO".to_string(),
        0x24 => "LC_VERSION_MIN_MACOSX".to_string(),
        0x25 => "LC_VERSION_MIN_IPHONEOS".to_string(),
        0x26 => "LC_FUNCTION_STARTS".to_string(),
        0x27 => "LC_DYLD_ENVIRONMENT".to_string(),
        0x29 => "LC_DATA_IN_CODE".to_string(),
        0x2a => "LC_SOURCE_VERSION".to_string(),
        0x2b => "LC_DYLIB_CODE_SIGN_DRS".to_string(),
        0x2c => "LC_ENCRYPTION_INFO_64".to_string(),
        0x2d => "LC_LINKER_OPTION".to_string(),
        0x2e => "LC_LINKER_OPTIMIZATION_HINT".to_string(),
        0x2f => "LC_VERSION_MIN_TVOS".to_string(),
        0x30 => "LC_VERSION_MIN_WATCHOS".to_string(),
        0x31 => "LC_NOTE".to_string(),
        0x32 => "LC_BUILD_VERSION".to_string(),
        c if c == 0x22 | REQ => "LC_DYLD_INFO_ONLY".to_string(),
        c if c == 0x23 | REQ => "LC_LOAD_UPWARD_DYLIB".to_string(),
        c if c == 0x28 | REQ => "LC_MAIN".to_string(),
        c if c == 0x33 | REQ => "LC_DYLD_EXPORTS_TRIE".to_string(),
        c if c == 0x34 | REQ => "LC_DYLD_CHAINED_FIXUPS".to_string(),
        c if c == 0x35 | REQ => "LC_FILESET_ENTRY".to_string(),
        _ => format!("UNKNOWN({cmd:#x})"),
    }
}

fn macho_platform_name(p: u32) -> String {
    match p {
        1 => "macos".to_string(),
        2 => "ios".to_string(),
        3 => "tvos".to_string(),
        4 => "watchos".to_string(),
        5 => "bridgeos".to_string(),
        6 => "macCatalyst".to_string(),
        7 => "iossimulator".to_string(),
        8 => "tvossimulator".to_string(),
        9 => "watchossimulator".to_string(),
        10 => "driverkit".to_string(),
        _ => format!("platform{p}"),
    }
}

fn macho_version(v: u32) -> String {
    let (maj, min, patch) = (v >> 16, (v >> 8) & 0xff, v & 0xff);
    if patch == 0 {
        format!("{maj}.{min}")
    } else {
        format!("{maj}.{min}.{patch}")
    }
}

/// Map a fat-slice CPU type to the disassembler arch.
fn fat_arch_matches(cputype: u32, arch: crate::arch::Arch) -> bool {
    use crate::arch::Arch as A;
    matches!(
        (cputype, arch),
        (0x0100_0007, A::X86_64) | (7, A::X86_32) | (0x0100_000c, A::Aarch64) | (12, A::Arm32)
    )
}

/// Select the fat slice matching `arch`, or `None` on any doubt.
fn fat_slice_for(bytes: &[u8], arch: crate::arch::Arch) -> Option<&[u8]> {
    let wide = bytes.get(..4) == Some([0xCA, 0xFE, 0xBA, 0xBF].as_slice());
    if !wide && bytes.get(..4) != Some([0xCA, 0xFE, 0xBA, 0xBE].as_slice()) {
        return None;
    }
    let be64 = |off: usize| -> Option<u64> {
        let (hi, lo) = (be32(bytes, off)?, be32(bytes, off + 4)?);
        Some((u64::from(hi) << 32) | u64::from(lo))
    };
    let n = be32(bytes, 4)? as usize;
    if n == 0 || n > 256 {
        return None;
    }
    let entry = if wide { 32 } else { 20 };
    for i in 0..n {
        let base = 8 + i * entry;
        if base + entry > bytes.len() {
            return None;
        }
        let cputype = be32(bytes, base)?;
        if !fat_arch_matches(cputype, arch) {
            continue;
        }
        let (off, size) = if wide {
            (be64(base + 8)?, be64(base + 16)?)
        } else {
            (
                u64::from(be32(bytes, base + 8)?),
                u64::from(be32(bytes, base + 12)?),
            )
        };
        let end = off.checked_add(size)?;
        if size == 0 || size > crate::format::loader::MAX_INPUT_BYTES {
            return None;
        }
        return bytes
            .get(off as usize..end as usize)
            .filter(|s| !s.is_empty());
    }
    None
}

/// Mach-O triage object, or `None` when the bytes hold no thin image.
pub(super) fn macho_headers(bytes: &[u8], arch: crate::arch::Arch) -> Option<serde_json::Value> {
    // A fat container under a slice open still carries the container bytes:
    // select the slice matching the loaded arch first.
    let thin: &[u8] = fat_slice_for(bytes, arch).unwrap_or(bytes);
    let (is64, le) = match thin.get(..4) {
        Some([0xCE, 0xFA, 0xED, 0xFE]) => (false, true),
        Some([0xCF, 0xFA, 0xED, 0xFE]) => (true, true),
        Some([0xFE, 0xED, 0xFA, 0xCE]) => (false, false),
        Some([0xFE, 0xED, 0xFA, 0xCF]) => (true, false),
        _ => return None,
    };
    let u32at = |off: usize| -> Option<u32> {
        let w: [u8; 4] = thin.get(off..off + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(w)
        } else {
            u32::from_be_bytes(w)
        })
    };
    let ncmds = u32at(16)? as usize;
    if ncmds > 4096 {
        return None;
    }
    let mut at = if is64 { 32 } else { 28 };
    let mut commands = Vec::new();
    let mut dylibs = Vec::new();
    let mut uuid = None;
    let mut min_os = None;
    let mut sdk = None;
    let mut platform = None;
    let mut codesig = None;
    for _ in 0..ncmds {
        if at + 8 > thin.len() {
            return None;
        }
        let (cmd, size) = (u32at(at)?, u32at(at + 4)? as usize);
        if size < 8 || at.checked_add(size)? > thin.len() || commands.len() >= MAX_COMMANDS {
            return None;
        }
        commands.push(macho_command_name(cmd));
        match cmd {
            0x0c | 0x18 | 0x1f | 0x20 | 0x8000_0023 => {
                if dylibs.len() < MAX_DYLIBS
                    && let Some(off) = u32at(at + 8)
                    && (off as usize) < size
                    && let Some(name) = cstr_at(
                        thin,
                        at + off as usize,
                        MAX_HEADER_STR.min(size - off as usize),
                    )
                {
                    dylibs.push(serde_json::Value::String(lossy(name)));
                }
            }
            0x1b => {
                if let Some(id) = thin.get(at + 8..at + 24) {
                    let h = hex(id);
                    uuid = Some(format!(
                        "{}-{}-{}-{}-{}",
                        &h[0..8],
                        &h[8..12],
                        &h[12..16],
                        &h[16..20],
                        &h[20..32]
                    ));
                }
            }
            0x32 => {
                if let (Some(p), Some(m), Some(s)) = (u32at(at + 8), u32at(at + 12), u32at(at + 16))
                {
                    platform = Some(macho_platform_name(p));
                    min_os = Some(macho_version(m));
                    sdk = Some(macho_version(s));
                }
            }
            0x24 | 0x25 | 0x2f | 0x30 => {
                if platform.is_none()
                    && let (Some(m), Some(s)) = (u32at(at + 8), u32at(at + 12))
                {
                    platform = Some(
                        match cmd {
                            0x24 => "macos",
                            0x25 => "ios",
                            0x2f => "tvos",
                            _ => "watchos",
                        }
                        .to_string(),
                    );
                    min_os = Some(macho_version(m));
                    sdk = Some(macho_version(s));
                }
            }
            0x1d => {
                if let (Some(o), Some(s)) = (u32at(at + 8), u32at(at + 12)) {
                    codesig = Some((o as usize, s as usize));
                }
            }
            _ => {}
        }
        at += size;
    }
    let (sig_present, sig_size) = match codesig {
        Some((_, s)) if s != 0 => (true, s),
        _ => (false, 0),
    };
    // Entitlements: `CSMAGIC_EMBEDDED_SIGNATURE` superblob, slot 5.
    // Layout: magic, length, count, then `count` (type, offset) index
    // entries; blob offsets are relative to the superblob start.
    let mut entitlements = serde_json::json!({"present": false, "size": 0});
    if let Some((off, _)) = codesig
        && thin.get(off..off + 12).is_some()
        && be32(thin, off) == Some(0xfade_0cc0)
        && let Some(count) = be32(thin, off + 8)
        && count as usize <= MAX_SIG_BLOBS
    {
        for i in 0..count {
            let base = off + 12 + 8 * i as usize;
            if base + 8 > thin.len() {
                break;
            }
            let (Some(ty), Some(bo)) = (be32(thin, base), be32(thin, base + 4)) else {
                break;
            };
            if ty != 5 {
                continue;
            }
            let blob = off + bo as usize;
            if thin.get(blob..blob + 8).is_some()
                && be32(thin, blob) == Some(0xfade_7171)
                && let Some(len) = be32(thin, blob + 4)
                && len >= 8
            {
                entitlements = serde_json::json!({"present": true, "size": len});
            }
            break;
        }
    }
    Some(serde_json::json!({
        "commands": commands,
        "dylibs": dylibs,
        "platform": platform,
        "min_os": min_os,
        "sdk": sdk,
        "code_signature": {"present": sig_present, "size": sig_size},
        "entitlements": entitlements,
        "uuid": uuid,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macho_rejects_non_macho() {
        assert_eq!(macho_headers(b"nope", crate::arch::Arch::X86_64), None);
    }
}
