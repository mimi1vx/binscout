//! Container sniffing: recognized magics and archive (zip) members.

use object::FileKind;

use super::le;
use super::{ContainerInfo, MAX_CONTAINER_MEMBERS, MAX_NAME_BYTES};
use crate::error::{Error, Result};

fn u16_le(bytes: &[u8], at: usize) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(raw))
}

fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

/// Container kind named by `bytes` magic alone, without parsing it.
///
/// ZIP (`PK\x03\x04`, or empty-archive `PK\x05\x06` at 0), gzip
/// (`1f 8b 08` at 0), IMG4 (`IMG4` at 0), then DMG (`koly` anywhere in
/// the last 512 bytes). `None` for everything else, so true raw blobs
/// keep the raw fallback.
#[must_use]
pub fn container_kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        Some("zip")
    } else if bytes.starts_with(&[0x1F, 0x8B, 0x08]) {
        Some("gzip")
    } else if bytes.starts_with(b"IMG4") {
        Some("img4")
    } else {
        let start = bytes.len().saturating_sub(512);
        bytes[start..]
            .windows(4)
            .any(|w| w == b"koly")
            .then_some("dmg")
    }
}

/// Strict ZIP sniff: locate the end-of-central-directory (EOCD) in the
/// last `min(len, 64 KiB + 22)` bytes, validate the declared central
/// directory fits the input, and collect member names best-effort.
fn zip_container(bytes: &[u8]) -> Result<ContainerInfo> {
    let truncated = || Error::Invalid("truncated zip central directory".to_string());
    let (mut exact, mut any) = (None, None);
    if bytes.len() >= 22 {
        let lo = bytes.len().saturating_sub(64 * 1024 + 22);
        let mut i = bytes.len() - 22 + 1;
        while i > lo {
            i -= 1;
            if bytes[i..i + 4] == [0x50, 0x4B, 0x05, 0x06] {
                if any.is_none() {
                    any = Some(i);
                }
                // Prefer the candidate whose comment ends exactly at EOF.
                let hits_eof = i.checked_add(22).and_then(|end| {
                    u16_le(bytes, i + 20).and_then(|c| end.checked_add(usize::from(c)))
                });
                if hits_eof == Some(bytes.len()) {
                    exact = Some(i);
                    break;
                }
            }
        }
    }
    let eocd = exact.or(any).ok_or_else(truncated)?;
    let total = eocd
        .checked_add(10)
        .and_then(|at| u16_le(bytes, at))
        .ok_or_else(truncated)?;
    let cd_size = eocd
        .checked_add(12)
        .and_then(|at| u32_le(bytes, at))
        .ok_or_else(truncated)?;
    let cd_offset = eocd
        .checked_add(16)
        .and_then(|at| u32_le(bytes, at))
        .ok_or_else(truncated)?;
    let cd_end64 = u64::from(cd_offset)
        .checked_add(u64::from(cd_size))
        .ok_or_else(truncated)?;
    if cd_end64 > bytes.len() as u64 {
        return Err(truncated());
    }
    let cd_start = usize::try_from(cd_offset).map_err(|_| truncated())?;
    let cd_end = usize::try_from(cd_end64).map_err(|_| truncated())?;
    let mut members = Vec::new();
    let mut pos = cd_start;
    while members.len() < MAX_CONTAINER_MEMBERS {
        let Some(name_at) = pos.checked_add(46) else {
            break;
        };
        if name_at > cd_end
            || bytes.get(pos..pos.saturating_add(4)) != Some(b"PK\x01\x02".as_slice())
        {
            break;
        }
        let (Some(name_len), Some(extra_len), Some(comment_len)) = (
            pos.checked_add(28).and_then(|at| u16_le(bytes, at)),
            pos.checked_add(30).and_then(|at| u16_le(bytes, at)),
            pos.checked_add(32).and_then(|at| u16_le(bytes, at)),
        ) else {
            break;
        };
        let entry_len = 46usize
            .checked_add(usize::from(name_len))
            .and_then(|v| v.checked_add(usize::from(extra_len)))
            .and_then(|v| v.checked_add(usize::from(comment_len)));
        let Some(entry_len) = entry_len else { break };
        let Some(entry_end) = pos.checked_add(entry_len) else {
            break;
        };
        if entry_end > cd_end {
            break;
        }
        let name_end = name_at.saturating_add(usize::from(name_len).min(MAX_NAME_BYTES));
        if name_end > entry_end {
            break;
        }
        members.push(String::from_utf8_lossy(&bytes[name_at..name_end]).into_owned());
        pos = entry_end;
    }
    Ok(ContainerInfo {
        kind: "zip",
        entries: usize::from(total),
        members,
    })
}

/// Sniff an archive/container (`ZIP`/`gzip`/`DMG`/`IMG4`) in `bytes`.
///
/// Bounded reads only: ZIP parsing searches the last 64 KiB + 22 bytes
/// for the EOCD, validates central-directory offsets with checked
/// arithmetic, and caps member count/names ([`MAX_CONTAINER_MEMBERS`],
/// [`MAX_NAME_BYTES`]). Returns `Ok(None)` for non-containers.
///
/// # Errors
/// [`Error::Invalid`] (`"truncated zip central directory"`) when ZIP
/// magic is present but the EOCD is missing or the declared central
/// directory runs past the input.
pub fn sniff_container(bytes: &[u8]) -> Result<Option<ContainerInfo>> {
    match container_kind(bytes) {
        None => Ok(None),
        Some("zip") => Ok(Some(zip_container(bytes)?)),
        Some(kind) => Ok(Some(ContainerInfo {
            kind,
            entries: 0,
            members: Vec::new(),
        })),
    }
}

/// True when `bytes` carry a recognized container magic (LE included),
/// whether or not the full parse succeeds.
///
/// Read opens fall back to raw only below this line:
/// recognized-but-malformed containers report their parse error instead
/// of silently opening as raw x86-64.
#[must_use]
pub fn is_recognized(bytes: &[u8]) -> bool {
    le::is_le(bytes) || container_kind(bytes).is_some() || FileKind::parse(bytes).is_ok()
}
