//! Patch export: assemble replacement bytes at a VA without writing the binary.
//!
//! The first decode at the target address sets the boundary (aarch64
//! instructions are always 4 bytes); the replacement (assembled `--asm` —
//! one or more x86 instructions on x86, exactly one on aarch64 — or literal
//! `--bytes`) must fit inside it, and shorter x86 replacements are padded
//! with single-byte NOPs. The result
//! is a [`PatchPreview`] (`va`, `file_off`, `old_hex`, `new_hex`,
//! `size_ok`); an optional `--out` file carries the same bytes as JSON or
//! IPS. The analyzed binary is never written: the output path must differ
//! from it (see [`reject_output_is_binary`]) and overflowing or
//! non-file-backed patches are refused outright.

use std::path::Path;

use serde::Serialize;

use crate::error::{Error, Result};
use crate::project::query::Query;
use crate::project::snapshot::Snapshot;

mod asm_x86;

pub use self::asm_x86::assemble_x86;

/// Single-byte NOP used to pad short x86 replacements up to the
/// instruction boundary.
pub const X86_NOP: u8 = 0x90;

/// A64 `nop` (little-endian bytes of 0xD503201F).
pub const AARCH64_NOP: [u8; 4] = [0x1f, 0x20, 0x03, 0xd5];

/// Replacement source for [`crate::project::query::Query::patch_preview`]: assembled
/// x86 or aarch64 text or literal bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchInput {
    /// Assembly text encoded at the target address: general-purpose x86
    /// Intel syntax (the legacy `nop`/`ret`/`int3`/`jmp ADDR`/`call ADDR`
    /// forms included) or the small aarch64 subset (`nop`, `ret`,
    /// `brk #IMM`, `b ADDR`, `bl ADDR`) — see [`assemble_x86`] and
    /// [`assemble_aarch64`].
    Asm(String),
    /// Literal replacement bytes (see [`parse_patch_bytes`]).
    Bytes(Vec<u8>),
}

/// One-instruction patch preview: the original bytes, the replacement, and
/// whether it fits.
///
/// `file_off` is the file offset of the range start, or null when the
/// address is not file-backed (BSS/zero-fill tails); JSON pairs `va` with
/// its `0x`-hex twin like every other address in the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchPreview {
    /// Virtual address of the patched instruction.
    pub addr: u64,
    /// File offset of the range start, if file-backed.
    pub file_off: Option<u64>,
    /// Original instruction bytes.
    pub old: Vec<u8>,
    /// Replacement bytes (NOP-padded to `old` when they fit, unpadded
    /// otherwise with `size_ok` false).
    pub new: Vec<u8>,
    /// Whether the replacement fits the instruction boundary.
    pub size_ok: bool,
}

impl PatchPreview {
    /// Continuous lowercase hex of [`PatchPreview::old`].
    #[must_use]
    pub fn old_hex(&self) -> String {
        hex_of(&self.old)
    }

    /// Continuous lowercase hex of [`PatchPreview::new`].
    #[must_use]
    pub fn new_hex(&self) -> String {
        hex_of(&self.new)
    }
}

impl Serialize for PatchPreview {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("PatchPreview", 6)?;
        st.serialize_field("va", &self.addr)?;
        st.serialize_field("va_hex", &crate::protocol::addr_hex(self.addr))?;
        st.serialize_field("file_off", &self.file_off)?;
        st.serialize_field("old_hex", &self.old_hex())?;
        st.serialize_field("new_hex", &self.new_hex())?;
        st.serialize_field("size_ok", &self.size_ok)?;
        st.end()
    }
}

/// Continuous lowercase hex, as in [`crate::project::query::BytesView::bytes_hex`].
fn hex_of(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Patch file format for `--out` (see [`parse_patch_format`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchFileFormat {
    /// One JSON object: the preview fields plus `arch`.
    Json,
    /// IPS record (`PATCH` + one 24-bit-offset entry + `EOF`).
    Ips,
}

/// Parse an `--out` format name (`json` or `ips`, case-insensitive).
///
/// # Errors
/// [`Error::Invalid`] for anything else.
pub fn parse_patch_format(s: &str) -> Result<PatchFileFormat> {
    match s.to_lowercase().as_str() {
        "json" => Ok(PatchFileFormat::Json),
        "ips" => Ok(PatchFileFormat::Ips),
        _ => Err(Error::Invalid(format!(
            "bad patch format: {s:?} (expected json or ips)"
        ))),
    }
}

/// Parse `--bytes` text as whitespace-separated two-hex-digit pairs.
///
/// Case-insensitive; empty input and malformed tokens are errors, never
/// silent truncation.
///
/// # Errors
/// [`Error::Invalid`] on empty input or a non-hex-pair token.
pub fn parse_patch_bytes(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for tok in text.split_whitespace() {
        if tok.len() != 2 || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid(format!(
                "bad --bytes token {tok:?}: expected two hex digits (e.g. \"90 90\")"
            )));
        }
        let byte = u8::from_str_radix(tok, 16).map_err(|_| {
            Error::Invalid(format!(
                "bad --bytes token {tok:?}: expected two hex digits (e.g. \"90 90\")"
            ))
        })?;
        out.push(byte);
    }
    if out.is_empty() {
        return Err(Error::Invalid(
            "empty --bytes: expected whitespace-separated hex pairs (e.g. \"90 90\")".to_string(),
        ));
    }
    Ok(out)
}

/// Assemble one `--asm` line at `va` for aarch64 (little-endian).
///
/// Only the hot-fix subset is supported: bare `nop`/`ret`, `brk #IMM`
/// (`#` optional, 16-bit immediate), and `b ADDR`/`bl ADDR` (absolute
/// targets in `0x`-hex or decimal, encoded relative to `va`). Anything
/// else is an error naming the subset; use [`parse_patch_bytes`] for
/// arbitrary encodings.
///
/// # Errors
/// [`Error::Invalid`] on unknown mnemonics, bad immediates, or branch
/// targets that are misaligned or out of the ±128MiB range.
pub fn assemble_aarch64(va: u64, text: &str) -> Result<Vec<u8>> {
    let text = text.trim();
    let (head, tail) = match text.find(char::is_whitespace) {
        Some(i) => (text[..i].to_string(), text[i..].trim().to_string()),
        None => (text.to_string(), String::new()),
    };
    let word = match head.to_ascii_lowercase().as_str() {
        "nop" if tail.is_empty() => 0xD503_201Fu32,
        "ret" if tail.is_empty() => 0xD65F_03C0u32,
        "brk" if !tail.is_empty() && !tail.contains(char::is_whitespace) => {
            let imm_text = tail.strip_prefix('#').unwrap_or(&tail);
            let imm = crate::protocol::parse_addr(imm_text)?;
            if imm > 0xFFFF {
                return Err(Error::Invalid(format!(
                    "brk immediate {imm_text:?} out of range (expected 0..=0xFFFF)"
                )));
            }
            0xD420_0000u32 | ((imm as u32) << 5)
        }
        "b" | "bl" if !tail.is_empty() && !tail.contains(char::is_whitespace) => {
            let target = crate::protocol::parse_addr(&tail)?;
            let off = target as i64 - va as i64;
            if off % 4 != 0 {
                return Err(Error::Invalid(format!(
                    "branch target {target:#x} from {va:#x} is misaligned (offset {off} is not a multiple of 4)"
                )));
            }
            if !(-(1 << 27)..=(1 << 27) - 4).contains(&off) {
                return Err(Error::Invalid(format!(
                    "branch target {target:#x} from {va:#x} is out of range (offset {off} exceeds ±128MiB)"
                )));
            }
            let base = if head.eq_ignore_ascii_case("b") {
                0x1400_0000u32
            } else {
                0x9400_0000u32
            };
            base | (((off >> 2) & 0x03FF_FFFF) as u32)
        }
        _ => {
            return Err(Error::Invalid(format!(
                "unsupported --asm {text:?}: expected nop, ret, brk #IMM, b ADDR, or bl ADDR (use --bytes for arbitrary encodings)"
            )));
        }
    };
    Ok(word.to_le_bytes().to_vec())
}

/// Encode one IPS patch record: `PATCH` + 24-bit big-endian offset +
/// 16-bit big-endian length + data + `EOF`.
///
/// IPS has no per-record address space beyond the 24-bit file offset, so
/// larger offsets and empty/oversize payloads are errors.
///
/// # Errors
/// [`Error::Invalid`] when `file_off` exceeds the 24-bit range or the
/// payload is empty/longer than 65535 bytes.
pub fn ips_bytes(file_off: u64, new_bytes: &[u8]) -> Result<Vec<u8>> {
    if new_bytes.is_empty() || new_bytes.len() > 0xffff {
        return Err(Error::Invalid(format!(
            "IPS patch of {} bytes is out of range (1..=65535)",
            new_bytes.len()
        )));
    }
    let Some(off) = u32::try_from(file_off).ok().filter(|&o| o <= 0x00ff_ffff) else {
        return Err(Error::Invalid(format!(
            "file offset {file_off:#x} exceeds the IPS 24-bit range"
        )));
    };
    let mut out = Vec::with_capacity(5 + 5 + new_bytes.len() + 3);
    out.extend_from_slice(b"PATCH");
    out.extend_from_slice(&off.to_be_bytes()[1..]);
    out.extend_from_slice(&(new_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(new_bytes);
    out.extend_from_slice(b"EOF");
    Ok(out)
}

/// Reject an `--out` path that resolves to the analyzed binary.
///
/// Same identity as the `--db` guard (canonicalized equality, plus
/// `(dev, ino)` on unix for hard links): the patch writer must never
/// overwrite its input, and a missing output path simply does not match.
///
/// # Errors
/// [`Error::Invalid`] when `out` names the same file as `binary`.
pub fn reject_output_is_binary(binary: &std::path::Path, out: &std::path::Path) -> Result<()> {
    if crate::project::open::same_file(binary, out) {
        return Err(Error::Invalid(
            "--out must not be the analyzed binary".to_string(),
        ));
    }
    Ok(())
}

impl Query<'_, Snapshot> {
    /// Assemble a one-instruction patch preview at `va` without writing anything.
    ///
    /// The first decode at `va` sets the instruction boundary (aarch64
    /// instructions are always 4 bytes); the replacement
    /// ([`crate::project::patch::PatchInput::Asm`] via the x86 or aarch64 assembler,
    /// or [`crate::project::patch::PatchInput::Bytes`] literally) must fit inside it,
    /// and shorter x86 replacements are padded with single-byte NOPs. The
    /// result carries the original and replacement bytes plus `size_ok` and
    /// the file offset, or null when the address is not file-backed.
    /// Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Unsupported`] on non-x86/non-aarch64 binaries,
    /// [`Error::NotFound`] when `va` is unmapped, [`Error::Invalid`] on
    /// undecodable bytes, misaligned aarch64 addresses, or bad replacement
    /// text (see [`crate::project::patch::assemble_x86`],
    /// [`crate::project::patch::assemble_aarch64`], and
    /// [`crate::project::patch::parse_patch_bytes`]).
    pub fn patch_preview(
        &self,
        va: u64,
        input: &crate::project::patch::PatchInput,
    ) -> Result<crate::project::patch::PatchPreview> {
        let arch = self.binary().arch;
        if arch.is_x86() {
            // x86 instructions are at most 15 bytes; shrink from there so a
            // short tail near a segment end still decodes.
            let mut window = None;
            for len in (1..=15usize).rev() {
                if let Ok(bytes) = self.bytes_at(va, len) {
                    window = Some(bytes);
                    break;
                }
            }
            let window =
                window.ok_or_else(|| Error::NotFound(format!("no bytes mapped at {va:#x}")))?;
            let first = crate::decode::disasm::disasm_first(arch, &window, va)?
                .ok_or_else(|| Error::Invalid(format!("no bytes at {va:#x}")))?;
            let old_len = first.size as usize;
            let old = window[..old_len].to_vec();
            let raw = match input {
                crate::project::patch::PatchInput::Asm(text) => {
                    crate::project::patch::assemble_x86(arch, va, text)?
                }
                crate::project::patch::PatchInput::Bytes(bytes) => bytes.clone(),
            };
            let (new, size_ok) = if raw.len() <= old_len {
                let mut padded = raw;
                padded.resize(old_len, crate::project::patch::X86_NOP);
                (padded, true)
            } else {
                (raw, false)
            };
            return Ok(crate::project::patch::PatchPreview {
                addr: va,
                file_off: self.file_off_of(va),
                old,
                new,
                size_ok,
            });
        }
        if arch == crate::arch::Arch::Aarch64 {
            if !va.is_multiple_of(4) {
                return Err(Error::Invalid(format!(
                    "aarch64 patch address {va:#x} is not 4-byte aligned"
                )));
            }
            let old = self
                .bytes_at(va, 4)
                .map_err(|_| Error::NotFound(format!("no bytes mapped at {va:#x}")))?;
            let raw = match input {
                crate::project::patch::PatchInput::Asm(text) => {
                    crate::project::patch::assemble_aarch64(va, text)?
                }
                crate::project::patch::PatchInput::Bytes(bytes) => bytes.clone(),
            };
            if !raw.len().is_multiple_of(4) {
                return Err(Error::Invalid(
                    "aarch64 replacement must be a multiple of 4 bytes".to_string(),
                ));
            }
            let (new, size_ok) = if raw.len() == 4 {
                (raw, true)
            } else {
                (raw, false)
            };
            return Ok(crate::project::patch::PatchPreview {
                addr: va,
                file_off: self.file_off_of(va),
                old,
                new,
                size_ok,
            });
        }
        Err(Error::Unsupported(format!(
            "patch supports x86 and aarch64 (binary arch is {})",
            crate::project::store::arch_name(arch)
        )))
    }
    /// Write a [`crate::project::patch::PatchPreview`] to `out` as JSON or IPS.
    ///
    /// The output path must differ from the analyzed binary (same guard as
    /// `--db`); overflowing previews (`size_ok` false) and non-file-backed
    /// addresses are refused, so the file never clobbers neighboring bytes
    /// and IPS always has a real offset. Returns `{"out", "format",
    /// "bytes_written"}`. Only the output file is written; the binary and
    /// the sidecar are untouched.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `out` is the analyzed binary, the preview
    /// overflows, the address has no file offset, or the format/payload is
    /// out of range; [`Error::Io`] when the file cannot be written.
    pub fn write_patch_file(
        &self,
        preview: &crate::project::patch::PatchPreview,
        out: &Path,
        format: crate::project::patch::PatchFileFormat,
    ) -> Result<serde_json::Value> {
        crate::project::patch::reject_output_is_binary(self.path(), out)?;
        if !preview.size_ok {
            return Err(Error::Invalid(format!(
                "refusing to write patch: {} new bytes exceed the {}-byte instruction boundary at {:#x}",
                preview.new.len(),
                preview.old.len(),
                preview.addr
            )));
        }
        let Some(file_off) = preview.file_off else {
            return Err(Error::Invalid(format!(
                "refusing to write patch: {:#x} is not file-backed (no file offset)",
                preview.addr
            )));
        };
        let (bytes, name) = match format {
            crate::project::patch::PatchFileFormat::Json => {
                let mut doc = serde_json::to_value(preview).expect("PatchPreview serializes");
                doc["arch"] = crate::project::store::arch_name(self.binary().arch).into();
                let mut bytes = serde_json::to_vec(&doc).expect("patch document serializes");
                bytes.push(b'\n');
                (bytes, "json")
            }
            crate::project::patch::PatchFileFormat::Ips => (
                crate::project::patch::ips_bytes(file_off, &preview.new)?,
                "ips",
            ),
        };
        std::fs::write(out, &bytes)
            .map_err(|e| Error::Io(format!("write {}: {e}", out.display())))?;
        Ok(serde_json::json!({
            "out": out.display().to_string(),
            "format": name,
            "bytes_written": bytes.len(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_parse_accepts_pairs_and_rejects_junk() {
        assert_eq!(parse_patch_bytes("90 90").expect("pairs"), vec![0x90, 0x90]);
        assert_eq!(
            parse_patch_bytes("  E9\t0b 00 00 00 ").expect("ws/case"),
            vec![0xE9, 0x0b, 0, 0, 0]
        );
        for bad in ["", "   ", "9", "900", "zz", "90 ??", "0x90"] {
            assert!(parse_patch_bytes(bad).is_err(), "{bad:?} must fail");
        }
    }

    #[test]
    fn format_parse_is_case_insensitive() {
        assert_eq!(
            parse_patch_format("json").expect("json"),
            PatchFileFormat::Json
        );
        assert_eq!(
            parse_patch_format("IPS").expect("ips"),
            PatchFileFormat::Ips
        );
        assert!(parse_patch_format("bsdiff").is_err());
    }

    #[test]
    fn aarch64_encodes_fixed_brk_and_branches() {
        assert_eq!(
            assemble_aarch64(0x1000, "nop").expect("nop"),
            vec![0x1f, 0x20, 0x03, 0xd5]
        );
        assert_eq!(
            assemble_aarch64(0x1000, "  RET ").expect("ret"),
            vec![0xc0, 0x03, 0x5f, 0xd6]
        );
        assert_eq!(
            assemble_aarch64(0x1000, "brk #0").expect("brk 0"),
            vec![0x00, 0x00, 0x20, 0xd4]
        );
        assert_eq!(
            assemble_aarch64(0x1000, "brk 0x3e8").expect("brk imm"),
            vec![0x00, 0x7d, 0x20, 0xd4]
        );
        assert_eq!(
            assemble_aarch64(0x1000, "b 0x1010").expect("b"),
            vec![0x04, 0x00, 0x00, 0x14]
        );
        assert_eq!(
            assemble_aarch64(0x1000, "bl 0xff0").expect("bl"),
            vec![0xfc, 0xff, 0xff, 0x97]
        );
        for bad in ["", "mov x0, 0", "b", "b 0x1 0x2", "nop 5", "brk #0x10000"] {
            assert!(
                matches!(assemble_aarch64(0x1000, bad), Err(Error::Invalid(_))),
                "{bad:?} must fail"
            );
        }
        assert!(matches!(
            assemble_aarch64(0x1000, "b 0x1002"),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            assemble_aarch64(0x1000, "b 0x10001000"),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn ips_layout_is_header_offset_len_data_eof() {
        let bytes = ips_bytes(0x120, &[0x90, 0x90]).expect("ips");
        assert_eq!(
            bytes.as_slice(),
            b"PATCH\x00\x01\x20\x00\x02\x90\x90EOF".as_slice()
        );
        assert!(ips_bytes(0x1_000_000, &[0x90]).is_err(), "24-bit cap");
        assert!(ips_bytes(0, &[]).is_err(), "empty payload");
    }

    #[test]
    fn preview_serializes_spec_shape() {
        let v = serde_json::to_value(PatchPreview {
            addr: 0x401000,
            file_off: Some(0x400),
            old: vec![0x74, 0x02],
            new: vec![0x90, 0x90],
            size_ok: true,
        })
        .expect("serializes");
        assert_eq!(
            v,
            serde_json::json!({
                "va": 0x401000u64,
                "va_hex": "0x401000",
                "file_off": 0x400u64,
                "old_hex": "7402",
                "new_hex": "9090",
                "size_ok": true,
            })
        );
    }
}
