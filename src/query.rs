//! Row types, byte helpers, and read caps for paged queries.
//!
//! [`FuncMeta`], [`CallNode`], [`SliceNode`], [`XrefRow`], [`StringXref`],
//! [`StringRow`], [`BytesAs`], [`BytesEndian`], and [`BytesView`] are the
//! serializable rows every list endpoint serves; the `bytes_*` helpers and
//! the `MAX_*` caps bound the raw-byte views they decode.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::addr_pair;
use crate::analysis::XrefKind;
use crate::db::Annotation;
use crate::error::{Error, Result};
use crate::loader::LoadedBinary;
use crate::loader::strings::StringHit;

/// Compact function metadata: entry, rename-resolved name, and counts.
///
/// `blocks`/`insns` are row counts and `calls` is the direct-callee count:
/// unlike [`crate::Snapshot::func_detail`], this carries no instruction arrays, no
/// block rows, and no unbounded call-target array, so it stays small for
/// arbitrarily large functions. `reasons` is the sorted, deduplicated
/// discovery vocabulary (see [`crate::analysis::DiscoveryReason`]).
///
/// JSON pairs `entry` with `entry_hex`; `entry_hex` is recomputed on
/// serialize and ignored on deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FuncMeta {
    /// Stable ID (`func@0x...`).
    pub id: String,
    /// Function entry address (canonical; interior queries snap here).
    pub entry: u64,
    /// Rename-resolved display name, if any.
    pub name: Option<String>,
    /// Basic block count.
    pub blocks: usize,
    /// Instruction count across all blocks.
    pub insns: usize,
    /// Direct-callee count (not the target array).
    pub calls: usize,
    /// Sorted, deduplicated discovery reasons.
    ///
    /// Defaults to empty so metadata written before provenance tracking
    /// still decodes.
    #[serde(default)]
    pub reasons: Vec<crate::analysis::DiscoveryReason>,
    /// Inferred-edge count (resolved single-slot indirect jumps, not the
    /// edge array: see [`crate::Snapshot::cfg_of`] for the pairs).
    ///
    /// Defaults to zero so metadata written before inference still decodes.
    #[serde(default)]
    pub inferred_edges: usize,
    /// Whether this function never returns (see
    /// [`crate::analysis::Function::noreturn`]).
    ///
    /// Defaults to `false` so metadata written before noreturn tracking
    /// still decodes.
    #[serde(default)]
    pub noreturn: bool,
}

impl Serialize for FuncMeta {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("FuncMeta", 10)?;
        st.serialize_field("id", &self.id)?;
        st.serialize_field("entry", &self.entry)?;
        st.serialize_field("entry_hex", &crate::addr_hex(self.entry))?;
        st.serialize_field("name", &self.name)?;
        st.serialize_field("blocks", &self.blocks)?;
        st.serialize_field("insns", &self.insns)?;
        st.serialize_field("calls", &self.calls)?;
        st.serialize_field("reasons", &self.reasons)?;
        st.serialize_field("inferred_edges", &self.inferred_edges)?;
        st.serialize_field("noreturn", &self.noreturn)?;
        st.end()
    }
}

/// One transitive callgraph row: a reachable function plus its distance.
///
/// `entry` is the reachable function entry, `depth` the shortest
/// callgraph distance from the query root (direct neighbors are depth
/// 1), and `name` the rename-resolved display name, if any.
///
/// JSON pairs `entry` with `entry_hex` and carries the stable
/// `func@0x...` id; both twins are recomputed on serialize and ignored
/// on deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CallNode {
    /// Reachable function entry address.
    pub entry: u64,
    /// Shortest callgraph distance from the query root (1-based).
    pub depth: usize,
    /// Rename-resolved display name, if any.
    pub name: Option<String>,
}

impl Serialize for CallNode {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("CallNode", 5)?;
        st.serialize_field("id", &format!("func@{:#x}", self.entry))?;
        st.serialize_field("entry", &self.entry)?;
        st.serialize_field("entry_hex", &crate::addr_hex(self.entry))?;
        st.serialize_field("depth", &self.depth)?;
        st.serialize_field("name", &self.name)?;
        st.end()
    }
}

/// One backward-slice row: an instruction that can reach the query target.
/// `addr` is the reaching instruction address, `depth` the shortest
/// reverse-walk distance from the query root (direct predecessors are
/// depth 1), `func` the entry of the function containing `addr` (null
/// when in no function), and `name` that function's rename-resolved
/// display name, if any.
///
/// JSON pairs `addr` with `addr_hex` and `func` with `func_hex`, and
/// carries the stable `addr@0x...` id; the twins and the id are
/// recomputed on serialize and ignored on deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SliceNode {
    /// Reaching instruction address.
    pub addr: u64,
    /// Shortest reverse-walk distance from the query root (1-based).
    pub depth: usize,
    /// Entry of the function containing `addr`, if any.
    pub func: Option<u64>,
    /// Rename-resolved display name of that function, if any.
    pub name: Option<String>,
}

impl Serialize for SliceNode {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("SliceNode", 6)?;
        st.serialize_field("id", &format!("addr@{:#x}", self.addr))?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("addr_hex", &crate::addr_hex(self.addr))?;
        st.serialize_field("depth", &self.depth)?;
        st.serialize_field("func", &self.func)?;
        st.serialize_field("func_hex", &self.func.map(crate::addr_hex))?;
        st.serialize_field("name", &self.name)?;
        st.end()
    }
}

/// One cross-reference with listing context resolved.
///
/// The stored [`crate::analysis::Xref`] triple (`from`/`to`/`kind`)
/// stays the query key; these additive fields spare agents the follow-up
/// lookups: `from_func` is the entry of the function containing `from`
/// (null when in no function), `from_func_name` its rename-resolved
/// display name, `to_name` the rename-resolved display name of the target
/// (function or import; code targets fall back to `func@0x...`, unresolvable
/// data targets stay null), and `to_string` the truncated preview of the
/// referenced string (only for [`XrefKind::String`], else null).
///
/// JSON pairs `from`/`to`/`from_func` with their `0x`-hex twins; the twins
/// are recomputed on serialize and ignored on deserialize, and rows
/// written without the additive fields still decode.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct XrefRow {
    /// Address of the referring instruction.
    pub from: u64,
    /// Referenced address (code target, data address, or string start).
    pub to: u64,
    /// How the reference is made.
    pub kind: XrefKind,
    /// Entry of the function containing `from`, if any.
    #[serde(default)]
    pub from_func: Option<u64>,
    /// Rename-resolved display name of that function, if any.
    #[serde(default)]
    pub from_func_name: Option<String>,
    /// Rename-resolved display name of `to`, if any.
    #[serde(default)]
    pub to_name: Option<String>,
    /// Truncated preview of the string at `to`, if `kind` is string.
    #[serde(default)]
    pub to_string: Option<String>,
}

impl Serialize for XrefRow {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("XrefRow", 10)?;
        st.serialize_field("from", &self.from)?;
        st.serialize_field("from_hex", &crate::addr_hex(self.from))?;
        st.serialize_field("to", &self.to)?;
        st.serialize_field("to_hex", &crate::addr_hex(self.to))?;
        st.serialize_field("kind", &self.kind)?;
        st.serialize_field("from_func", &self.from_func)?;
        st.serialize_field("from_func_hex", &self.from_func.map(crate::addr_hex))?;
        st.serialize_field("from_func_name", &self.from_func_name)?;
        st.serialize_field("to_name", &self.to_name)?;
        st.serialize_field("to_string", &self.to_string)?;
        st.end()
    }
}

/// One instruction referring to a string: the referrer plus its function.
///
/// Rows come from [`XrefKind::String`] xrefs pointing at the string start,
/// in `(from, kind)` order, capped at [`MAX_STRING_XREFS`] per string.
/// JSON pairs `from`/`from_func` with their `0x`-hex twins; rows without
/// the additive fields still decode.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StringXref {
    /// Address of the referring instruction.
    pub from: u64,
    /// How the reference is made (always string here).
    pub kind: XrefKind,
    /// Entry of the function containing `from`, if any.
    #[serde(default)]
    pub from_func: Option<u64>,
    /// Rename-resolved display name of that function, if any.
    #[serde(default)]
    pub from_func_name: Option<String>,
}

impl Serialize for StringXref {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("StringXref", 6)?;
        st.serialize_field("from", &self.from)?;
        st.serialize_field("from_hex", &crate::addr_hex(self.from))?;
        st.serialize_field("kind", &self.kind)?;
        st.serialize_field("from_func", &self.from_func)?;
        st.serialize_field("from_func_hex", &self.from_func.map(crate::addr_hex))?;
        st.serialize_field("from_func_name", &self.from_func_name)?;
        st.end()
    }
}

/// One extracted string with an optional referencing-instruction list.
///
/// Without `with_xrefs` this serializes exactly like
/// [`crate::loader::strings::StringHit`] (the `xrefs` key is
/// omitted); with it, `xrefs` carries the bounded [`StringXref`] list
/// (empty when nothing refers to the string). Old rows without `xrefs`
/// still decode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringRow {
    /// The extracted string hit.
    #[serde(flatten)]
    pub hit: StringHit,
    /// Referring instructions, present only when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xrefs: Option<Vec<StringXref>>,
}

impl StringRow {
    /// Row without a reference list: serializes exactly like the hit.
    #[must_use]
    pub fn plain(hit: StringHit) -> Self {
        Self { hit, xrefs: None }
    }
}

/// Typed view over raw bytes for [`crate::Snapshot::bytes_view`].
///
/// `U8`/`U16`/`U32`/`U64` decode fixed-width little- or big-endian
/// integers (`values` holds the floor of `len / width` rows); `Ptr`
/// decodes pointer-width integers (8 bytes on 64-bit targets, 4
/// otherwise); `CStr` decodes the range up to the first NUL byte as one
/// lossy UTF-8 string; `Utf16` decodes UTF-16 code units in the selected
/// byte order up to the first NUL unit as one lossy string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BytesAs {
    /// One row per byte.
    U8,
    /// 2-byte units.
    U16,
    /// 4-byte units.
    U32,
    /// 8-byte units.
    U64,
    /// Pointer-width units (arch-dependent).
    Ptr,
    /// NUL-terminated lossy UTF-8 string.
    CStr,
    /// NUL-terminated lossy UTF-16 string.
    Utf16,
}

/// Byte order for multi-byte [`BytesAs`] views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BytesEndian {
    /// Least significant byte first.
    Le,
    /// Most significant byte first.
    Be,
}

/// Raw byte range with VA/file provenance and a typed view.
///
/// `bytes_hex` is the range as continuous lowercase hex; `values` is the
/// [`BytesAs`] decoding (integers as numbers, `cstr`/`utf16` as a single
/// string row). `values_hex` twins integer `values` as exact `0x`-hex
/// strings (u8/u16/u32/u64/ptr views; absent for string views). `file_off`/`section`
/// describe the range start only: the file offset is null when the start byte
/// is zero-fill/BSS or otherwise unbacked, and the section is the covering
/// file-backed section name (null for zero-fill and section-less ranges,
/// following [`crate::Snapshot::search_bytes`] provenance).
///
/// JSON pairs `addr` with `addr_hex`; `file_off` stays a plain
/// integer-or-null like the search and section views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytesView {
    /// Range start virtual address.
    pub addr: u64,
    /// File offset of the range start, if file-backed.
    pub file_off: Option<u64>,
    /// Covering file-backed section name, if any.
    pub section: Option<String>,
    /// Raw bytes of the range.
    pub bytes: Vec<u8>,
    /// Typed decoding of [`BytesView::bytes`].
    pub values: Vec<serde_json::Value>,
    /// `0x`-hex twins of integer [`BytesView::values`] (u8/u16/u32/u64/ptr views); `None` for string views.
    pub values_hex: Option<Vec<String>>,
}

impl BytesView {
    /// Range bytes as continuous lowercase hex.
    #[must_use]
    pub fn bytes_hex(&self) -> String {
        let mut out = String::with_capacity(self.bytes.len() * 2);
        for b in &self.bytes {
            out.push(char::from_digit(u32::from(*b >> 4), 16).expect("hex digit"));
            out.push(char::from_digit(u32::from(*b & 0x0f), 16).expect("hex digit"));
        }
        out
    }
}

impl serde::Serialize for BytesView {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("BytesView", 8)?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("addr_hex", &crate::addr_hex(self.addr))?;
        st.serialize_field("file_off", &self.file_off)?;
        st.serialize_field("section", &self.section)?;
        st.serialize_field("len", &self.bytes.len())?;
        st.serialize_field("bytes_hex", &self.bytes_hex())?;
        st.serialize_field("values", &self.values)?;
        if let Some(h) = &self.values_hex {
            st.serialize_field("values_hex", h)?;
        } else {
            st.skip_field("values_hex")?;
        }
        st.end()
    }
}

/// Raw bytes at `va` from one loaded binary (the [`crate::Snapshot::bytes_at`]
/// core, shared with the loader-only open).
///
/// Same 1 MiB cap, zero-padded BSS tails, unmapped ranges are
/// [`Error::NotFound`].
pub(crate) fn bytes_at_in(bin: &LoadedBinary, va: u64, len: usize) -> Result<Vec<u8>> {
    if len == 0 || len > MAX_RANGE_BYTES {
        return Err(Error::Limit(format!("range length {len} out of bounds")));
    }
    let len_u64 = len as u64;
    let seg = bin
        .segments
        .iter()
        .find(|s| {
            if va < s.vaddr {
                return false;
            }
            let Some(off) = va.checked_sub(s.vaddr) else {
                return false;
            };
            let Some(need) = off.checked_add(len_u64) else {
                return false;
            };
            need <= s.mem_size
        })
        .ok_or_else(|| Error::NotFound(format!("no bytes mapped at {va:#x}")))?;
    let mut out = vec![0u8; len];
    let off = (va - seg.vaddr) as usize;
    let have = seg.data.len().saturating_sub(off).min(len);
    if have > 0 {
        out[..have].copy_from_slice(&seg.data[off..off + have]);
    }
    Ok(out)
}

/// File offset of the byte at `va` in one loaded binary (the
/// [`crate::Snapshot::file_off_of`] core, shared with the loader-only open).
pub(crate) fn file_off_of_in(bin: &LoadedBinary, va: u64) -> Option<u64> {
    for sec in &bin.sections {
        if sec.file_size == 0 || va < sec.vaddr {
            continue;
        }
        let d = va - sec.vaddr;
        if d < sec.file_size {
            return sec.file_off.checked_add(d);
        }
    }
    if bin.format == crate::loader::BinaryFormat::Raw {
        for seg in &bin.segments {
            if va < seg.vaddr {
                continue;
            }
            let d = va - seg.vaddr;
            if d < seg.data.len() as u64 {
                return Some(d);
            }
        }
    }
    None
}

/// Name of the file-backed section covering `va` in one loaded binary (the
/// [`crate::Snapshot::section_of`] core, shared with the loader-only open).
pub(crate) fn section_of_in(bin: &LoadedBinary, va: u64) -> Option<&str> {
    for sec in &bin.sections {
        if sec.file_size == 0 || va < sec.vaddr {
            continue;
        }
        let d = va - sec.vaddr;
        if d < sec.file_size {
            return Some(sec.name.as_str());
        }
    }
    None
}

/// Decode up to 8 bytes as one integer in `endian` order.
pub(crate) fn decode_int(bytes: &[u8], le: bool) -> u64 {
    let mut v = 0u64;
    if le {
        for (i, &b) in bytes.iter().enumerate() {
            v |= u64::from(b) << (8 * i);
        }
    } else {
        for &b in bytes {
            v = (v << 8) | u64::from(b);
        }
    }
    v
}

/// Raw byte range with VA/file provenance and a typed view from one loaded
/// binary (the [`crate::Snapshot::bytes_view`] core, shared with the loader-only
/// open).
pub(crate) fn bytes_view_of(
    bin: &LoadedBinary,
    va: u64,
    len: usize,
    as_: BytesAs,
    endian: BytesEndian,
) -> Result<BytesView> {
    let bytes = bytes_at_in(bin, va, len)?;
    let width = match as_ {
        BytesAs::U8 | BytesAs::CStr => 1,
        BytesAs::U16 | BytesAs::Utf16 => 2,
        BytesAs::U32 => 4,
        BytesAs::U64 => 8,
        BytesAs::Ptr => match bin.arch {
            crate::disasm::Arch::X86_64
            | crate::disasm::Arch::Aarch64
            | crate::disasm::Arch::Riscv64
            | crate::disasm::Arch::Ppc64 => 8,
            _ => 4,
        },
    };
    let le = endian == BytesEndian::Le;
    let (values, values_hex): (Vec<serde_json::Value>, Option<Vec<String>>) = match as_ {
        BytesAs::U8 => {
            let ints: Vec<u64> = bytes.iter().map(|&b| u64::from(b)).collect();
            (
                ints.iter().map(|&n| serde_json::Value::from(n)).collect(),
                Some(ints.iter().map(|&n| crate::addr_hex(n)).collect()),
            )
        }
        BytesAs::U16 | BytesAs::U32 | BytesAs::U64 | BytesAs::Ptr => {
            let ints: Vec<u64> = bytes
                .chunks_exact(width)
                .map(|w| decode_int(w, le))
                .collect();
            (
                ints.iter().map(|&n| serde_json::Value::from(n)).collect(),
                Some(ints.iter().map(|&n| crate::addr_hex(n)).collect()),
            )
        }
        BytesAs::CStr => {
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            (
                vec![serde_json::Value::from(
                    String::from_utf8_lossy(&bytes[..end]).into_owned(),
                )],
                None,
            )
        }
        BytesAs::Utf16 => {
            let (units, _) = bytes.as_chunks::<2>();
            let units: Vec<u16> = units.iter().map(|w| decode_int(w, le) as u16).collect();
            let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
            (
                vec![serde_json::Value::from(String::from_utf16_lossy(
                    &units[..end],
                ))],
                None,
            )
        }
    };
    Ok(BytesView {
        addr: va,
        file_off: file_off_of_in(bin, va),
        section: section_of_in(bin, va).map(str::to_string),
        bytes,
        values,
        values_hex,
    })
}

/// Raw byte range with a stored struct layout rendered over it.
///
/// Reads `[va, va+len)` exactly like [`crate::Snapshot::bytes_view`] (same 1 MiB
/// cap, zero-padded BSS tails, unmapped ranges are [`Error::NotFound`])
/// with the same `values` typed decoding in `endian` order, then renders
/// the [`TypeHint`](crate::annotations::TypeHint) stored at `hint_addr`
/// as `fields`: one row per struct field with its own `addr`/`addr_hex`
/// twins, `bytes_hex`, integer `value` in `endian` order (null for
/// fields wider than 8 bytes), and exact `value_hex` (`0x`-hex twin, null
/// for wide fields). The result also echoes the wire hint in
/// `hint` and where it was read from in `hint_addr`/`hint_addr_hex`. The
/// hint address keeps the any-address comment contract: a missing hint is
/// [`Error::Invalid`], never silent.
pub(crate) fn bytes_view_as_type_of(
    bin: &LoadedBinary,
    annotations: &BTreeMap<u64, Annotation>,
    va: u64,
    len: usize,
    as_: BytesAs,
    endian: BytesEndian,
    hint_addr: u64,
) -> Result<serde_json::Value> {
    let hint = match annotations
        .get(&hint_addr)
        .and_then(|a| a.comment.as_deref())
    {
        None => {
            return Err(Error::Invalid(format!("no type hint at {hint_addr:#x}")));
        }
        Some(text) => crate::annotations::parse_type_hint(text)?
            .ok_or_else(|| Error::Invalid(format!("no type hint at {hint_addr:#x}")))?,
    };
    let size = usize::try_from(hint.size).unwrap_or(usize::MAX);
    if len < size {
        return Err(Error::Invalid(format!(
            "range length {len} smaller than struct {} size {}",
            hint.name, hint.size
        )));
    }
    let view = bytes_view_of(bin, va, len, as_, endian)?;
    let le = endian == BytesEndian::Le;
    let fields: Vec<serde_json::Value> = hint
        .fields
        .iter()
        .map(|f| {
            let off = f.offset as usize;
            let end = off + f.size as usize;
            let bytes = &view.bytes[off..end];
            let mut bytes_hex = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                bytes_hex.push(char::from_digit(u32::from(*b >> 4), 16).expect("hex digit"));
                bytes_hex.push(char::from_digit(u32::from(*b & 0x0f), 16).expect("hex digit"));
            }
            let (addr, addr_hex) = addr_pair(va + f.offset);
            let (value, value_hex) = if bytes.len() <= 8 {
                let n = decode_int(bytes, le);
                (
                    serde_json::Value::from(n),
                    serde_json::Value::from(crate::addr_hex(n)),
                )
            } else {
                (serde_json::Value::Null, serde_json::Value::Null)
            };
            serde_json::json!({
                "name": f.name,
                "offset": f.offset,
                "size": f.size,
                "addr": addr,
                "addr_hex": addr_hex,
                "bytes_hex": bytes_hex,
                "value": value,
                "value_hex": value_hex,
            })
        })
        .collect();
    let mut value = serde_json::to_value(&view).expect("bytes view serializes");
    let (hint_addr_json, hint_addr_hex) = addr_pair(hint_addr);
    value["hint"] = crate::annotations::type_hint_json(&hint);
    value["hint_addr"] = serde_json::Value::from(hint_addr_json);
    value["hint_addr_hex"] = serde_json::Value::from(hint_addr_hex);
    value["fields"] = serde_json::Value::Array(fields);
    Ok(value)
}

/// Cap on raw bytes per [`crate::Snapshot::bytes_at`] call.
pub const MAX_RANGE_BYTES: usize = 1 << 20;
/// Cap on referring instructions per [`StringRow`].
///
/// One popular string can draw thousands of references; without a per-row
/// bound a single `strings --with-xrefs` page could dwarf the [`crate::protocol::MAX_ROWS`]
/// page cap it rides on. Rows keep the first [`MAX_STRING_XREFS`]
/// references in `(from, kind)` order.
pub const MAX_STRING_XREFS: usize = 64;
/// Cap on distinct unlifted mnemonics in an
/// [`crate::Snapshot::ir_coverage_at`] range summary; beyond it `truncated` is set.
pub const MAX_COVERAGE_MNEMONICS: usize = 32;
