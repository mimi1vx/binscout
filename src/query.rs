//! Row types, byte helpers, and read caps for paged queries.
//!
//! [`FuncMeta`], [`CallNode`], [`SliceNode`], [`XrefRow`], [`StringXref`],
//! [`StringRow`], [`BytesAs`], [`BytesEndian`], and [`BytesView`] are the
//! serializable rows every list endpoint serves; the `bytes_*` helpers and
//! the `MAX_*` caps bound the raw-byte views they decode.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::decode::disasm::{Disassembler, Insn, PartialDisasm, resolve_const_pair};
use crate::engine::analysis::{
    Analysis, BlockSummary, DiagnosticKind, DiagnosticRow, StringsFilter, Xref, XrefKind,
    diagnostic_detail, import_index, import_slots,
};
use crate::engine::flirt::FlirtHint;
use crate::error::{Error, Result};
use crate::format::loader::LoadedBinary;
use crate::project::open::read_input_bytes;
use crate::project::snapshot::{LoaderSnapshot, Snapshot, Source};
use crate::project::store;
use crate::project::store::Annotation;
use crate::protocol::ProjectInfo;
use crate::protocol::addr_pair;
use crate::protocol::{
    Page, WIRE_PROTOCOL, clip_limit, mint_page_token, page_envelope, resolve_page_offset,
};
use crate::scan::search::{ByteMatch, BytePattern};
use crate::scan::strings::{Encoding, StringHit};
use crate::{EnrichCtx, FunctionFilter, version};

/// Compact function metadata: entry, rename-resolved name, and counts.
///
/// `blocks`/`insns` are row counts and `calls` is the direct-callee count:
/// unlike [`crate::query::Query::func_detail`], this carries no instruction arrays, no
/// block rows, and no unbounded call-target array, so it stays small for
/// arbitrarily large functions. `reasons` is the sorted, deduplicated
/// discovery vocabulary (see [`crate::engine::analysis::DiscoveryReason`]).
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
    pub reasons: Vec<crate::engine::analysis::DiscoveryReason>,
    /// Inferred-edge count (resolved single-slot indirect jumps, not the
    /// edge array: see [`crate::query::Query::cfg_of`] for the pairs).
    ///
    /// Defaults to zero so metadata written before inference still decodes.
    #[serde(default)]
    pub inferred_edges: usize,
    /// Whether this function never returns (see
    /// [`crate::engine::analysis::Function::noreturn`]).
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
        st.serialize_field("entry_hex", &crate::protocol::addr_hex(self.entry))?;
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
        st.serialize_field("entry_hex", &crate::protocol::addr_hex(self.entry))?;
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
        st.serialize_field("addr_hex", &crate::protocol::addr_hex(self.addr))?;
        st.serialize_field("depth", &self.depth)?;
        st.serialize_field("func", &self.func)?;
        st.serialize_field("func_hex", &self.func.map(crate::protocol::addr_hex))?;
        st.serialize_field("name", &self.name)?;
        st.end()
    }
}

/// One cross-reference with listing context resolved.
///
/// The stored [`crate::engine::analysis::Xref`] triple (`from`/`to`/`kind`)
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
        st.serialize_field("from_hex", &crate::protocol::addr_hex(self.from))?;
        st.serialize_field("to", &self.to)?;
        st.serialize_field("to_hex", &crate::protocol::addr_hex(self.to))?;
        st.serialize_field("kind", &self.kind)?;
        st.serialize_field("from_func", &self.from_func)?;
        st.serialize_field(
            "from_func_hex",
            &self.from_func.map(crate::protocol::addr_hex),
        )?;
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
        st.serialize_field("from_hex", &crate::protocol::addr_hex(self.from))?;
        st.serialize_field("kind", &self.kind)?;
        st.serialize_field("from_func", &self.from_func)?;
        st.serialize_field(
            "from_func_hex",
            &self.from_func.map(crate::protocol::addr_hex),
        )?;
        st.serialize_field("from_func_name", &self.from_func_name)?;
        st.end()
    }
}

/// One extracted string with an optional referencing-instruction list.
///
/// Without `with_xrefs` this serializes exactly like
/// [`crate::scan::strings::StringHit`] (the `xrefs` key is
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

/// Typed view over raw bytes for [`crate::query::Query::bytes_view`].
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
/// following [`crate::query::Query::search_bytes`] provenance).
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
        st.serialize_field("addr_hex", &crate::protocol::addr_hex(self.addr))?;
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

/// Raw bytes at `va` from one loaded binary (the [`crate::query::Query::bytes_at`]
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
/// [`crate::query::Query::file_off_of`] core, shared with the loader-only open).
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
    if bin.format == crate::format::loader::BinaryFormat::Raw {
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
/// [`crate::query::Query::section_of`] core, shared with the loader-only open).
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
/// binary (the [`crate::query::Query::bytes_view`] core, shared with the loader-only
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
            crate::arch::Arch::X86_64
            | crate::arch::Arch::Aarch64
            | crate::arch::Arch::Riscv64
            | crate::arch::Arch::Ppc64 => 8,
            _ => 4,
        },
    };
    let le = endian == BytesEndian::Le;
    let (values, values_hex): (Vec<serde_json::Value>, Option<Vec<String>>) = match as_ {
        BytesAs::U8 => {
            let ints: Vec<u64> = bytes.iter().map(|&b| u64::from(b)).collect();
            (
                ints.iter().map(|&n| serde_json::Value::from(n)).collect(),
                Some(ints.iter().map(|&n| crate::protocol::addr_hex(n)).collect()),
            )
        }
        BytesAs::U16 | BytesAs::U32 | BytesAs::U64 | BytesAs::Ptr => {
            let ints: Vec<u64> = bytes
                .chunks_exact(width)
                .map(|w| decode_int(w, le))
                .collect();
            (
                ints.iter().map(|&n| serde_json::Value::from(n)).collect(),
                Some(ints.iter().map(|&n| crate::protocol::addr_hex(n)).collect()),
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
/// Reads `[va, va+len)` exactly like [`crate::query::Query::bytes_view`] (same 1 MiB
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
                    serde_json::Value::from(crate::protocol::addr_hex(n)),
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

/// Cap on raw bytes per [`crate::query::Query::bytes_at`] call.
pub const MAX_RANGE_BYTES: usize = 1 << 20;
/// Cap on referring instructions per [`StringRow`].
///
/// One popular string can draw thousands of references; without a per-row
/// bound a single `strings --with-xrefs` page could dwarf the [`crate::protocol::MAX_ROWS`]
/// page cap it rides on. Rows keep the first [`MAX_STRING_XREFS`]
/// references in `(from, kind)` order.
pub const MAX_STRING_XREFS: usize = 64;
/// Cap on distinct unlifted mnemonics in an
/// [`crate::query::Query::ir_coverage_at`] range summary; beyond it `truncated` is set.
pub const MAX_COVERAGE_MNEMONICS: usize = 32;

/// Read-only view over one data source: every list/render query lives here.
///
/// Borrowed from [`Snapshot`], [`crate::project::snapshot::LoaderSnapshot`], or
/// [`crate::LoaderOpened`] via their `query()` constructors; the generic impl serves both backends
/// from the sealed [`Source`] trait, while the [`Snapshot`] impl holds the
/// analysis-level reads a cache hit cannot serve.
#[derive(Debug)]
pub struct Query<'a, S: ?Sized + Source = Snapshot> {
    source: &'a S,
}

// `Clone`/`Copy` stay unconditional: derive would bound `S: Clone`, but the
// view is cheaply copyable for every source.
impl<S: Source + ?Sized> Clone for Query<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: Source + ?Sized> Copy for Query<'_, S> {}

impl<'a, S: Source + ?Sized> Query<'a, S> {
    pub(crate) fn new(source: &'a S) -> Self {
        Self { source }
    }

    /// Extracted strings, filtered then paged (the `strings` command query).
    ///
    /// Same rows on both backends: the stored snapshot rows through the
    /// shared filter, no decoded analysis involved.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings(&self, filter: &StringsFilter) -> Result<Vec<StringHit>> {
        crate::engine::analysis::filter_string_hits(self.source.strings(), filter)
    }

    /// Stamp `page` with the pinned-pagination token continuing it on
    /// this snapshot (see [`crate::protocol::Page::page_token`]).
    fn stamp_page_token<T>(&self, page: &mut Page<T>) {
        let offset = page.next_offset.unwrap_or(page.offset);
        page.page_token = Some(mint_page_token(
            self.source.content_hash(),
            crate::engine::analysis::ANALYSIS_REVISION,
            offset,
        ));
    }

    /// Effective strings filter for a possibly pinned request: with a
    /// token, the token's offset wins (validated against this
    /// snapshot and `requested_start`); without one, the requested
    /// start (or the filter's own) applies as before.
    fn pinned_filter<'f>(
        &self,
        filter: &'f StringsFilter,
        requested_start: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<std::borrow::Cow<'f, StringsFilter>> {
        let effective = match page_token {
            Some(token) => resolve_page_offset(
                Some(token),
                requested_start,
                self.source.content_hash(),
                crate::engine::analysis::ANALYSIS_REVISION,
            )?,
            None => requested_start.unwrap_or(filter.start),
        };
        Ok(if effective == filter.start {
            std::borrow::Cow::Borrowed(filter)
        } else {
            let mut owned = filter.clone();
            owned.start = effective;
            std::borrow::Cow::Owned(owned)
        })
    }

    /// Extracted strings, filtered then paged under the protocol-1 envelope.
    ///
    /// Default `strings` output on the CLI and MCP surfaces: `total` is
    /// the exact filtered count and `items` holds the requested page.
    /// The page carries a pinned-pagination token for its next page.
    ///
    /// # Errors
    /// Same as [`Query::strings`].
    pub fn strings_envelope(&self, filter: &StringsFilter) -> Result<Page<StringHit>> {
        self.strings_envelope_pinned(filter, None, None)
    }

    /// [`Query::strings_envelope`] with an optional pinned-pagination
    /// token: when `page_token` is present it must bind this snapshot
    /// (else typed [`Error::Invalid`] "stale page token"), and it
    /// determines the page offset unless `requested_start` repeats it.
    ///
    /// # Errors
    /// Same as [`Query::strings`], plus [`Error::Invalid`] for a
    /// malformed, stale, or offset-mismatched `page_token`.
    pub fn strings_envelope_pinned(
        &self,
        filter: &StringsFilter,
        requested_start: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<Page<StringHit>> {
        let filter = self.pinned_filter(filter, requested_start, page_token)?;
        let total = crate::engine::analysis::count_string_hits(self.source.strings(), &filter)?;
        let items = crate::engine::analysis::filter_string_hits(self.source.strings(), &filter)?;
        let mut page = page_envelope(total, filter.start, filter.limit, items);
        self.stamp_page_token(&mut page);
        Ok(page)
    }

    /// Decoded-view strings: `strings --decode` over an in-memory transform.
    ///
    /// Same rows on both backends: re-extracted over a per-segment decoded
    /// copy, strictly read-only.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings_decoded(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
    ) -> Result<Vec<StringHit>> {
        let hits = crate::engine::analysis::decoded_string_hits(self.source.binary(), decode);
        crate::engine::analysis::filter_string_hits(&hits, filter)
    }

    /// Decoded-view strings under the protocol-1 envelope.
    ///
    /// Same page on both backends; see [`Query::strings_decoded`].
    /// The page carries a pinned-pagination token for its next page.
    ///
    /// # Errors
    /// Same as [`Query::strings_decoded`].
    pub fn strings_decoded_envelope(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
    ) -> Result<Page<StringHit>> {
        self.strings_decoded_envelope_pinned(filter, decode, None, None)
    }

    /// [`Query::strings_decoded_envelope`] with an optional
    /// pinned-pagination token; see [`Query::strings_envelope_pinned`]
    /// for the token semantics.
    ///
    /// # Errors
    /// Same as [`Query::strings_decoded`], plus [`Error::Invalid`] for
    /// a malformed, stale, or offset-mismatched `page_token`.
    pub fn strings_decoded_envelope_pinned(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
        requested_start: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<Page<StringHit>> {
        let filter = self.pinned_filter(filter, requested_start, page_token)?;
        let hits = crate::engine::analysis::decoded_string_hits(self.source.binary(), decode);
        let total = crate::engine::analysis::count_string_hits(&hits, &filter)?;
        let items = crate::engine::analysis::filter_string_hits(&hits, &filter)?;
        let mut page = page_envelope(total, filter.start, filter.limit, items);
        self.stamp_page_token(&mut page);
        Ok(page)
    }

    /// Agent-facing summary; always JSON-serializable.
    #[must_use]
    pub fn project_info(&self) -> ProjectInfo {
        let s = self.source.summary();
        let (mode, base) = match self.source.mapping() {
            store::StoredMapping::Auto => ("auto".to_string(), None),
            store::StoredMapping::Explicit { base, .. } => ("raw".to_string(), Some(*base)),
            store::StoredMapping::Fat { .. } => ("fat".to_string(), None),
        };
        ProjectInfo {
            binary: self.source.path().display().to_string(),
            db_path: self.source.db_path().display().to_string(),
            version: version().to_string(),
            protocol: WIRE_PROTOCOL,
            mode,
            base,
            arch: store::arch_name(self.source.binary().arch).to_string(),
            format: store::format_name(self.source.binary().format).to_string(),
            entry: self.source.binary().entry,
            content_hash: self.source.content_hash(),
            size: self.source.size(),
            supported: true,
            reason: None,
            functions: s.functions,
            blocks: s.blocks,
            insns: s.insns,
            xrefs: s.xrefs,
            strings: s.strings,
            annotations: self
                .source
                .annotations()
                .values()
                .filter(|a| !a.is_empty())
                .count(),
            diagnostics: self.source.diagnostics_count(),
            diagnostics_truncated: self.source.diagnostics_truncated(),
            diagnostics_omitted: self.source.diagnostics_omitted(),
            inferred_truncated: self.source.inferred_truncated(),
            inferred_omitted: self.source.inferred_omitted(),
            analysis_revision: crate::engine::analysis::ANALYSIS_REVISION,
            debug_funcs: self.source.binary().debug_funcs.len(),
        }
    }
    /// Storage stats for the project: binary size plus sidecar DB size
    /// and the same analysis counts as [`Query::project_info`].
    ///
    /// Opens without saving like the other read paths; `db_size` is `0`
    /// when no sidecar exists yet. The `stats` CLI/MCP surface reports
    /// this verbatim so operators see the cost of a cached snapshot.
    /// Includes the SHA-256 content identity plus the stale-annotation
    /// drop count and warning (see [`Snapshot::stale_warning`]).
    ///
    /// # Errors
    /// [`Error::Storage`] when the sidecar exists but cannot be statted.
    pub fn stats_json(&self) -> Result<serde_json::Value> {
        let s = self.source.summary();
        let db_size = store::db_file_size(self.source.db_path())?;
        let (mode, (base, base_hex)) = match self.source.mapping() {
            store::StoredMapping::Auto => {
                ("auto".to_string(), crate::protocol::opt_addr_pair(None))
            }
            store::StoredMapping::Explicit { base, .. } => (
                "raw".to_string(),
                crate::protocol::opt_addr_pair(Some(*base)),
            ),
            store::StoredMapping::Fat { .. } => {
                ("fat".to_string(), crate::protocol::opt_addr_pair(None))
            }
        };
        let (entry, entry_hex) = crate::protocol::opt_addr_pair(self.source.binary().entry);
        Ok(serde_json::json!({
            "binary": self.source.path().display().to_string(),
            "db_path": self.source.db_path().display().to_string(),
            "version": version(),
            "protocol": WIRE_PROTOCOL,
            "mode": mode,
            "base": base,
            "base_hex": base_hex,
            "arch": store::arch_name(self.source.binary().arch),
            "format": store::format_name(self.source.binary().format),
            "entry": entry,
            "entry_hex": entry_hex,
            "content_hash": self.source.content_hash(),
            "content_hash_hex": crate::protocol::addr_hex(self.source.content_hash()),
            "content_sha256": self.source.ensure_sha256()?,
            "size": self.source.size(),
            "db_size": db_size,
            "functions": s.functions,
            "blocks": s.blocks,
            "insns": s.insns,
            "xrefs": s.xrefs,
            "strings": s.strings,
            "annotations": self.source.annotations().values().filter(|a| !a.is_empty()).count(),
            "annotations_dropped": self.source.stale_annotations_dropped(),
            "stale_warning": self.source.stale_warning(),
            "diagnostics": self.source.diagnostics_count(),
            "diagnostics_truncated": self.source.diagnostics_truncated(),
            "diagnostics_omitted": self.source.diagnostics_omitted(),
            "inferred_truncated": self.source.inferred_truncated(),
            "inferred_omitted": self.source.inferred_omitted(),
            "analysis_revision": crate::engine::analysis::ANALYSIS_REVISION,
            "debug_funcs": self.source.binary().debug_funcs.len(),
        }))
    }
    /// On-demand header metadata: triage staples plus file hashes.
    ///
    /// Re-reads the binary file and parses its container headers via
    /// [`crate::format::headers::headers_of`] (PE mitigations/Rich/imphash/PDB,
    /// ELF interpreter/needed/RELRO/NX/PIE, Mach-O load commands/codesign,
    /// plus `sha256` and `md5`). Computed on demand, never persisted:
    /// reads never save or create the sidecar, and unparseable inputs
    /// degrade to `null` fields rather than errors. See
    /// `docs/book/src/json-protocol.md` for the shape.
    ///
    /// # Errors
    /// [`Error::Storage`] when the binary cannot be re-read, [`Error::Limit`]
    /// past the input budget (see [`crate::format::loader::MAX_INPUT_BYTES`]).
    pub fn headers_json(&self) -> Result<serde_json::Value> {
        let bytes = read_input_bytes(self.source.path())?;
        let sha256 = self.source.sha256_for(&bytes)?;
        Ok(crate::format::headers::headers_of(
            &bytes,
            self.source.binary(),
            sha256,
        ))
    }
    /// Imports plus exports plus symbol-table code addresses for symbol views.
    ///
    /// Ordinal-only imports carry `ordinal` plus `unresolved: true`;
    /// C++ imports/exports/symbols carry `demangled` when [`crate::format::loader::demangle_cpp`]
    /// recognizes the mangling. Resolved imports carry the call pointer in
    /// `address`/`address_hex`: the `__stubs`/`__auth_stubs` entry on
    /// Mach-O, the IAT slot on PE, the GOT slot on ELF; every other import
    /// row carries null on both sides. `symbols` holds
    /// one `{name, address, address_hex}` row per defined text symbol
    /// (locals included), deduplicated by address; empty for raw blobs
    /// and LE images, which have no symbol tables.
    #[must_use]
    pub fn symbols_json(&self) -> serde_json::Value {
        serde_json::json!({ "imports": self.source.binary().imports, "exports": self.source.binary().exports, "symbols": self.source.binary().symbols })
    }
    /// Section table in file order: name, virtual address, in-memory size,
    /// file offset/size of the raw bytes, Shannon entropy, and permissions.
    ///
    /// `vaddr` is the flat virtual address the loader mapped the section at
    /// (PE: `IMAGE_BASE + RVA`, so `.text` at RVA `0x1000` in a
    /// `0x400000`-based image lives at `0x401000`); `file_off` locates the
    /// section's raw bytes in the file. `entropy` is the Shannon entropy of
    /// the file-backed bytes in bits per byte (0–8; `0.0` for virtual-only
    /// sections): values over ~7.2 with a tiny import table mark a
    /// possibly-packed section. Raw blobs have no table and report
    /// an empty array.
    #[must_use]
    pub fn sections_json(&self) -> serde_json::Value {
        let rows: Vec<serde_json::Value> = self
            .source
            .binary()
            .sections
            .iter()
            .map(|s| {
                let (vaddr, vaddr_hex) = addr_pair(s.vaddr);
                serde_json::json!({
                    "name": s.name, "vaddr": vaddr, "vaddr_hex": vaddr_hex, "size": s.size,
                    "file_off": s.file_off, "file_size": s.file_size,
                    "entropy": s.entropy(),
                    "readable": s.readable, "writable": s.writable,
                    "executable": s.executable,
                })
            })
            .collect();
        serde_json::Value::Array(rows)
    }
    /// Raw byte range at `va` with VA/file provenance and a typed view.
    ///
    /// Validates the range through [`Query::bytes_at`] (same 1 MiB cap,
    /// zero-padded BSS tails, unmapped ranges are [`Error::NotFound`]);
    /// `file_off`/`section` describe the range start via
    /// [`Query::file_off_of`]/[`Query::section_of`]. `values` decodes
    /// the bytes per `as_` in `endian` order (see [`BytesAs`]). Read-only:
    /// never writes the binary or the sidecar.
    ///
    /// # Errors
    /// Same as [`Query::bytes_at`].
    pub fn bytes_view(
        &self,
        va: u64,
        len: usize,
        as_: BytesAs,
        endian: BytesEndian,
    ) -> Result<BytesView> {
        bytes_view_of(self.source.binary(), va, len, as_, endian)
    }
    /// Raw byte range with the struct layout stored at `hint_addr` rendered
    /// over it.
    ///
    /// Reads `[va, va+len)` exactly like [`Query::bytes_view`] (same 1
    /// MiB cap, zero-padded BSS tails, unmapped ranges are
    /// [`Error::NotFound`]) with the same `values` typed decoding in
    /// `endian` order, then renders the
    /// [`TypeHint`](crate::annotations::TypeHint) stored at `hint_addr` as
    /// `fields`: one row per struct field with its own `addr`/`addr_hex`
    /// twins, `bytes_hex`, integer `value` in `endian` order (null for
    /// fields wider than 8 bytes), and exact `value_hex` (`0x`-hex twin,
    /// null for wide fields). The result also echoes the wire hint in
    /// `hint` and where it was read from in `hint_addr`/`hint_addr_hex`.
    /// `len` must cover the struct size; extra bytes read normally. The
    /// hint address keeps the any-address comment contract. Read-only:
    /// never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] when no hint is stored at `hint_addr`, on a
    /// corrupt hint, or when `len` is smaller than the struct size; same as
    /// [`Query::bytes_at`] otherwise.
    pub fn bytes_view_as_type(
        &self,
        va: u64,
        len: usize,
        as_: BytesAs,
        endian: BytesEndian,
        hint_addr: u64,
    ) -> Result<serde_json::Value> {
        bytes_view_as_type_of(
            self.source.binary(),
            self.source.annotations(),
            va,
            len,
            as_,
            endian,
            hint_addr,
        )
    }
    /// Search mapped file bytes for a literal/wildcard pattern, paged.
    ///
    /// `pattern` is whitespace-separated full-byte tokens, each two hex
    /// digits or a `??` wildcard (see [`BytePattern::parse`]). `section`
    /// keeps matches fully inside a file-backed section of that exact name;
    /// `range` is half-open `[lo, hi)` over match VAs. Rows order by virtual
    /// address with overlapping matches included, under the protocol-1
    /// [`Page`] envelope; `total` is exact and may require a full bounded
    /// scan. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] on malformed/overlong patterns and empty ranges,
    /// [`Error::NotFound`] when `section` names no section,
    /// [`Error::Limit`] past the per-request scan budget.
    pub fn search_bytes(
        &self,
        pattern: &str,
        section: Option<&str>,
        range: Option<(u64, u64)>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<ByteMatch>> {
        let parsed = BytePattern::parse(pattern)?;
        let (total, items) = crate::scan::search::run(
            self.source.binary(),
            &parsed,
            section,
            range,
            offset,
            clip_limit(limit),
        )?;
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Export renames, comments, and function seeds as a portable JSON
    /// interchange document.
    ///
    /// The document carries the format revision, the binary's SHA-256 plus
    /// size, the effective loader mapping, the sorted non-empty annotation
    /// rows, and the sorted seed rows (excluded rows included);
    /// host paths and analysis snapshots are excluded. Strictly read-only:
    /// no sidecar is created or modified. Fails explicitly past the
    /// interchange size cap instead of emitting an unimportable document.
    ///
    /// # Errors
    /// [`Error::Limit`] past annotation, seed, or document budgets,
    /// [`Error::Storage`] on encoding failure.
    pub fn export_annotations(&self) -> Result<String> {
        crate::annotations::build_document(
            self.source.ensure_sha256()?,
            self.source.size(),
            self.source.mapping(),
            self.source.annotations(),
            self.source.func_seeds(),
        )
    }
    /// File-backed bytes mapped at `va` (zero-padded past file data).
    ///
    /// # Errors
    /// [`Error::Limit`] for empty/oversize ranges, [`Error::NotFound`] when
    /// the range is not fully mapped.
    pub fn bytes_at(&self, va: u64, len: usize) -> Result<Vec<u8>> {
        bytes_at_in(self.source.binary(), va, len)
    }
    /// File offset of the byte at `va`, if file-backed.
    ///
    /// Sections win over the raw fallback: an address inside a section's
    /// file-backed prefix reports `section.file_off + (va - vaddr)`;
    /// otherwise raw mappings report the blob offset `va - base`. Zero
    /// fill/BSS tails and unmapped addresses report `None`, matching the
    /// `file_off` provenance of [`Query::search_bytes`].
    #[must_use]
    pub fn file_off_of(&self, va: u64) -> Option<u64> {
        file_off_of_in(self.source.binary(), va)
    }
    /// Virtual address backed by file offset `off`, if any.
    ///
    /// Reverse of [`Query::file_off_of`]: the first file-backed section
    /// (or raw blob prefix) covering `off` reports its VA. Gaps, BSS, and
    /// past-end offsets report `None`.
    #[must_use]
    pub fn va_of_file_off(&self, off: u64) -> Option<u64> {
        for sec in &self.source.binary().sections {
            if sec.file_size == 0 || off < sec.file_off {
                continue;
            }
            let d = off - sec.file_off;
            if d < sec.file_size {
                return sec.vaddr.checked_add(d);
            }
        }
        if self.source.binary().format == crate::format::loader::BinaryFormat::Raw {
            for seg in &self.source.binary().segments {
                if off < seg.data.len() as u64 {
                    return seg.vaddr.checked_add(off);
                }
            }
        }
        None
    }
    /// Name of the file-backed section covering `va`, if any.
    ///
    /// Zero-fill/BSS tails and section-less ranges report `None`, matching
    /// the `section` provenance of [`Query::search_bytes`].
    #[must_use]
    pub fn section_of(&self, va: u64) -> Option<&str> {
        section_of_in(self.source.binary(), va)
    }
    /// Read back the structured hint at `addr`, if the comment carries one.
    ///
    /// `Ok(None)` when there is no annotation, no comment, or a plain
    /// free-text comment; a corrupt hint (prefix present but unparsable)
    /// is [`Error::Invalid`], never silent.
    ///
    /// # Errors
    /// [`Error::Invalid`] on a corrupt type-hint comment.
    pub fn type_hint_at(&self, addr: u64) -> Result<Option<crate::annotations::TypeHint>> {
        match self
            .source
            .annotations()
            .get(&addr)
            .and_then(|a| a.comment.as_deref())
        {
            None => Ok(None),
            Some(text) => crate::annotations::parse_type_hint(text),
        }
    }
}

impl Snapshot {
    /// Borrow the read-only query view over this snapshot.
    #[must_use]
    pub fn query(&self) -> Query<'_, Snapshot> {
        Query::new(self)
    }
}

impl LoaderSnapshot {
    /// Borrow the read-only query view over this cache-hit snapshot.
    #[must_use]
    pub fn query(&self) -> Query<'_, LoaderSnapshot> {
        Query::new(self)
    }
}

impl Query<'_, Snapshot> {
    /// Borrow the cached analysis backing every analysis-level query.
    ///
    /// [`crate::diff`] pairs whole analyses through this; transports use
    /// the serialized rows instead.
    #[must_use]
    pub fn analysis(&self) -> &Analysis {
        self.source.analysis()
    }

    /// Path of the analyzed binary.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.source.path()
    }

    /// Parsed binary headers, segments, and symbols.
    #[must_use]
    pub fn binary(&self) -> &LoadedBinary {
        self.source.binary()
    }

    /// All annotations keyed by address.
    #[must_use]
    pub fn annotations(&self) -> &BTreeMap<u64, Annotation> {
        self.source.annotations()
    }

    /// Rename-resolved display name of a known function entry, if any.
    #[must_use]
    pub fn function_name(&self, entry: u64) -> Option<String> {
        self.source.function_name(entry)
    }

    /// Hex SHA-256 of the binary bytes, computing it on first use.
    ///
    /// # Errors
    /// [`Error::Storage`] when the binary cannot be re-read or no longer
    /// matches the opened identity.
    pub fn ensure_sha256(&self) -> Result<&str> {
        self.source.ensure_sha256()
    }

    /// Binary size in bytes the analysis was taken over.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.source.size()
    }

    /// Loader mapping this source was opened with.
    #[must_use]
    pub fn mapping(&self) -> &store::StoredMapping {
        self.source.mapping()
    }

    /// Seed row at `addr` as JSON (`mode`/`excluded`, with `addr` twins).
    ///
    /// Absent rows report `mode: null, excluded: false`, mirroring
    /// [`Query::annotation_json`].
    #[must_use]
    pub fn seed_json(&self, addr: u64) -> serde_json::Value {
        let (addr_json, addr_hex) = addr_pair(addr);
        match self.source.func_seeds().get(&addr) {
            Some(s) => serde_json::json!({
                "addr": addr_json,
                "addr_hex": addr_hex,
                "mode": s.mode.map(|m| m.as_str()),
                "excluded": s.excluded,
            }),
            None => serde_json::json!({
                "addr": addr_json,
                "addr_hex": addr_hex,
                "mode": null,
                "excluded": false,
            }),
        }
    }
    /// Disassemble `len` bytes at `va` with the binary's architecture.
    ///
    /// Returns the valid prefix plus `error_at` for the first bad opcode
    /// (`None` when the whole range decodes); cap overruns are still
    /// errors. Rows carry the resolved import name when the instruction
    /// calls through an import slot or stub (see
    /// [`crate::engine::analysis::XrefKind::Import`]), plus the render-time
    /// `target_name`/`comment`/`string` listing annotations (see
    /// [`Insn`]). Serializes as
    /// `{"insns": [...], "error_at": null|{...}}`.
    ///
    /// # Errors
    /// Same as [`Query::bytes_at`], plus [`Error::Limit`] on cap overrun.
    pub fn disasm_at(&self, addr: u64, len: usize) -> Result<PartialDisasm> {
        let bytes = self.bytes_at(addr, len)?;
        let mut partial = self
            .source
            .binary()
            .arch
            .disassembler()
            .disasm_range_partial(&bytes, addr)?;
        let ctx = self.enrich_ctx();
        let mut prev: Option<Insn> = None;
        for insn in &mut partial.insns {
            self.enrich_insn(&ctx, insn, prev.as_ref());
            prev = Some(insn.clone());
        }
        Ok(partial)
    }
    /// Assemble a one-instruction patch preview at `va` without writing anything.
    ///
    /// The first decode at `va` sets the instruction boundary (aarch64
    /// instructions are always 4 bytes); the replacement
    /// ([`crate::patch::PatchInput::Asm`] via the x86 or aarch64 assembler,
    /// or [`crate::patch::PatchInput::Bytes`] literally) must fit inside it,
    /// and shorter x86 replacements are padded with single-byte NOPs. The
    /// result carries the original and replacement bytes plus `size_ok` and
    /// the file offset, or null when the address is not file-backed.
    /// Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Unsupported`] on non-x86/non-aarch64 binaries,
    /// [`Error::NotFound`] when `va` is unmapped, [`Error::Invalid`] on
    /// undecodable bytes, misaligned aarch64 addresses, or bad replacement
    /// text (see [`crate::patch::assemble_x86`],
    /// [`crate::patch::assemble_aarch64`], and
    /// [`crate::patch::parse_patch_bytes`]).
    pub fn patch_preview(
        &self,
        va: u64,
        input: &crate::patch::PatchInput,
    ) -> Result<crate::patch::PatchPreview> {
        let arch = self.source.binary().arch;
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
                crate::patch::PatchInput::Asm(text) => crate::patch::assemble_x86(arch, va, text)?,
                crate::patch::PatchInput::Bytes(bytes) => bytes.clone(),
            };
            let (new, size_ok) = if raw.len() <= old_len {
                let mut padded = raw;
                padded.resize(old_len, crate::patch::X86_NOP);
                (padded, true)
            } else {
                (raw, false)
            };
            return Ok(crate::patch::PatchPreview {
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
                crate::patch::PatchInput::Asm(text) => crate::patch::assemble_aarch64(va, text)?,
                crate::patch::PatchInput::Bytes(bytes) => bytes.clone(),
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
            return Ok(crate::patch::PatchPreview {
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
    /// Write a [`crate::patch::PatchPreview`] to `out` as JSON or IPS.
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
        preview: &crate::patch::PatchPreview,
        out: &Path,
        format: crate::patch::PatchFileFormat,
    ) -> Result<serde_json::Value> {
        crate::patch::reject_output_is_binary(self.source.path(), out)?;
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
            crate::patch::PatchFileFormat::Json => {
                let mut doc = serde_json::to_value(preview).expect("PatchPreview serializes");
                doc["arch"] = crate::project::store::arch_name(self.source.binary().arch).into();
                let mut bytes = serde_json::to_vec(&doc).expect("patch document serializes");
                bytes.push(b'\n');
                (bytes, "json")
            }
            crate::patch::PatchFileFormat::Ips => {
                (crate::patch::ips_bytes(file_off, &preview.new)?, "ips")
            }
        };
        std::fs::write(out, &bytes)
            .map_err(|e| Error::Io(format!("write {}: {e}", out.display())))?;
        Ok(serde_json::json!({
            "out": out.display().to_string(),
            "format": name,
            "bytes_written": bytes.len(),
        }))
    }
    /// Function rows with annotation renames resolved, ordered by entry.
    #[must_use]
    pub fn functions_resolved(&self, offset: usize, limit: usize) -> Vec<serde_json::Value> {
        self.functions_filtered(&FunctionFilter::default(), offset, limit)
    }
    /// Function rows with annotation renames resolved, filtered then paged.
    ///
    /// Every present [`FunctionFilter`] field must match; filtering happens
    /// before paging so `offset`/`limit` apply to the matching rows. Rows
    /// carry the full `calls` target array (unbounded for large callers);
    /// the CLI/MCP `functions` default output is
    /// [`Query::functions_envelope`], which wraps the same matches in
    /// the protocol-1 [`Page`] envelope with compact `calls_count` rows
    /// instead.
    #[must_use]
    pub fn functions_filtered(
        &self,
        filter: &FunctionFilter,
        offset: usize,
        limit: usize,
    ) -> Vec<serde_json::Value> {
        self.matching_function_entries(filter)
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|entry| {
                let (entry_json, entry_hex) = addr_pair(entry);
                let f = &self.source.analysis().functions[&entry];
                serde_json::json!({
                    "id": f.id(), "entry": entry_json, "entry_hex": entry_hex,
                    "name": self.source.function_name(entry),
                    "blocks": f.blocks.len(), "insns": f.insn_count(), "calls": self.source.analysis().calls_of(entry),
                    "noreturn": f.noreturn,
                })
            })
            .collect()
    }
    /// Exact count of [`Query::functions_filtered`] matches, before paging.
    ///
    /// Lets agents learn the function count without paging to the end;
    /// [`Query::functions_envelope`] reports this as `total`.
    #[must_use]
    pub fn count_functions_filtered(&self, filter: &FunctionFilter) -> usize {
        self.matching_function_entries(filter).len()
    }
    /// Filtered function matches under the protocol-1 [`Page`] envelope.
    ///
    /// Default `functions` output on the CLI and MCP surfaces: `total` is
    /// the exact match count and rows are compact — `calls_count` replaces
    /// the unbounded `calls` target array, so the page stays bounded for
    /// arbitrarily large callers. Direct callees remain one `callees`
    /// query away (`depth` 1). The [`Query::functions_filtered`] bare
    /// array keeps the `calls` array unchanged. The page carries a
    /// pinned-pagination token for its next page.
    #[must_use]
    pub fn functions_envelope(
        &self,
        filter: &FunctionFilter,
        offset: usize,
        limit: usize,
    ) -> Page<serde_json::Value> {
        let mut page = self.functions_envelope_at(filter, offset, limit);
        self.stamp_page_token(&mut page);
        page
    }

    /// [`Query::functions_envelope`] with an optional
    /// pinned-pagination token: when `page_token` is present it must
    /// bind this snapshot (else typed [`Error::Invalid`] "stale page
    /// token"), and it determines the offset unless `offset` repeats
    /// it.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a malformed, stale, or
    /// offset-mismatched `page_token`.
    pub fn functions_envelope_pinned(
        &self,
        filter: &FunctionFilter,
        offset: Option<usize>,
        limit: usize,
        page_token: Option<&str>,
    ) -> Result<Page<serde_json::Value>> {
        let offset = resolve_page_offset(
            page_token,
            offset,
            self.source.content_hash(),
            crate::engine::analysis::ANALYSIS_REVISION,
        )?;
        let mut page = self.functions_envelope_at(filter, offset, limit);
        self.stamp_page_token(&mut page);
        Ok(page)
    }

    fn functions_envelope_at(
        &self,
        filter: &FunctionFilter,
        offset: usize,
        limit: usize,
    ) -> Page<serde_json::Value> {
        let matched = self.matching_function_entries(filter);
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|entry| {
                let (entry_json, entry_hex) = addr_pair(entry);
                let f = &self.source.analysis().functions[&entry];
                serde_json::json!({
                    "id": f.id(), "entry": entry_json, "entry_hex": entry_hex,
                    "name": self.source.function_name(entry),
                    "blocks": f.blocks.len(), "insns": f.insn_count(),
                    "calls_count": self.source.analysis().calls_count(entry),
                    "noreturn": f.noreturn,
                })
            })
            .collect();
        page_envelope(total, offset, limit, items)
    }
    /// Full function detail: blocks with instructions in address order.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry. The result carries both `entry` (the canonical
    /// function entry) and `containing_entry` (the entry containing `addr`),
    /// plus `query_addr` echoing the address the caller passed.
    /// Instruction rows carry the render-time `target_name`/`comment`/
    /// `string` listing annotations (see [`Insn`]).
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn func_detail(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let f = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let ctx = self.enrich_ctx();
        let blocks: Vec<serde_json::Value> = f
            .blocks
            .values()
            .map(|b| {
                let (start, start_hex) = addr_pair(b.start);
                let (end, end_hex) = addr_pair(b.end());
                let mut prev: Option<Insn> = None;
                let mut insns = b.insns.clone();
                for insn in &mut insns {
                    self.enrich_insn(&ctx, insn, prev.as_ref());
                    prev = Some(insn.clone());
                }
                serde_json::json!({
                    "id": b.id(entry), "start": start, "start_hex": start_hex,
                    "end": end, "end_hex": end_hex,
                    "insns": insns, "succs": f.successors(b.start),
                })
            })
            .collect();
        let (entry_json, entry_hex) = addr_pair(f.entry);
        let (_, containing_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(serde_json::json!({
            "id": f.id(), "entry": entry_json, "entry_hex": entry_hex,
            "containing_entry": entry, "containing_entry_hex": containing_hex,
            "query_addr": query_json, "query_addr_hex": query_hex,
            "name": self.source.function_name(entry),
            "blocks": blocks, "edges": f.edges(),
            "inferred_edges": f.inferred_edges(),
            "calls": self.source.analysis().calls_of(entry),
            "noreturn": f.noreturn,
        }))
    }
    /// Compact function metadata: entry, rename-resolved name, and counts.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::func_detail`]. `calls` is
    /// the direct-callee count, never the target array, so metadata stays
    /// bounded for arbitrarily large functions.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn func_meta(&self, addr: u64) -> Result<FuncMeta> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let f = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        Ok(FuncMeta {
            id: f.id(),
            entry,
            name: self.source.function_name(entry),
            blocks: f.blocks.len(),
            insns: f.insn_count(),
            calls: self.source.analysis().calls_count(entry),
            reasons: f.reason_list(),
            inferred_edges: f.inferred_len(),
            noreturn: f.noreturn,
        })
    }
    /// Block summaries of one function ordered by block start, paged.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::func_detail`]. Rows come
    /// from [`Analysis::blocks_page`](crate::engine::analysis::Analysis::blocks_page),
    /// so only the selected page is materialized; `total` is the block
    /// count read without building rows.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn func_blocks_page(
        &self,
        addr: u64,
        offset: usize,
        limit: usize,
    ) -> Result<Page<BlockSummary>> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let total = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?
            .blocks
            .len();
        let items = self
            .source
            .analysis()
            .blocks_page(entry, offset, limit)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Instructions of one function-owned block in address order, paged.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::func_detail`]. `block`
    /// must be a block start belonging to that function: a foreign block
    /// (or any non-start address) is [`Error::NotFound`], never a silent
    /// cross-function read. Rows come from
    /// [`Analysis::block_insns`](crate::engine::analysis::Analysis::block_insns),
    /// so only the selected page is cloned; `total` is the instruction
    /// count read without cloning rows. Each row carries the render-time
    /// `target_name`/`comment`/`string` listing annotations (see
    /// [`Insn`]); `adrp` pairs split by a page boundary resolve from the
    /// page's own rows only.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function, or when
    /// `block` is not a block of that function.
    pub fn func_block_insns_page(
        &self,
        addr: u64,
        block: u64,
        offset: usize,
        limit: usize,
    ) -> Result<Page<Insn>> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let total = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?
            .blocks
            .get(&block)
            .ok_or_else(|| Error::NotFound(format!("block {block:#x} in function {entry:#x}")))?
            .insns
            .len();
        let mut items = self
            .source
            .analysis()
            .block_insns(entry, block, offset, limit)
            .ok_or_else(|| Error::NotFound(format!("block {block:#x} in function {entry:#x}")))?;
        let ctx = self.enrich_ctx();
        let mut prev: Option<Insn> = None;
        for insn in &mut items {
            self.enrich_insn(&ctx, insn, prev.as_ref());
            prev = Some(insn.clone());
        }
        Ok(page_envelope(total, offset, limit, items))
    }
    /// CFG of one function: block nodes plus `(from, to)` block edges.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry. The result carries both `entry` (the canonical
    /// function entry) and `containing_entry` (the entry containing `addr`),
    /// plus `query_addr` echoing the address the caller passed.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn cfg_of(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let f = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let nodes: Vec<serde_json::Value> = f
            .blocks
            .values()
            .map(|b| {
                let (start, start_hex) = addr_pair(b.start);
                let (end, end_hex) = addr_pair(b.end());
                serde_json::json!({
                    "start": start, "start_hex": start_hex,
                    "end": end, "end_hex": end_hex,
                    "insns": b.insns.len(), "succs": f.successors(b.start),
                })
            })
            .collect();
        let (_, entry_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(
            serde_json::json!({ "entry": entry, "entry_hex": entry_hex, "containing_entry": entry, "containing_entry_hex": entry_hex, "query_addr": query_json, "query_addr_hex": query_hex, "nodes": nodes, "edges": f.edges(), "inferred_edges": f.inferred_edges() }),
        )
    }
    /// Approximate control-flow structure of one function: syntactic loops
    /// and ifs over the direct CFG plus the M3 lift, with the approximation
    /// warning.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::cfg_of`]. The result
    /// carries `entry` (the canonical function entry) plus `structure`
    /// (`loops`/`ifs` rows with `0x`-hex twins and the top-level
    /// `warning`), and `query_addr` echoing the address the caller
    /// passed. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn structure_of(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let structure = self
            .source
            .analysis()
            .structure_of(entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let structure = serde_json::to_value(structure).expect("structure serializes");
        let (entry_json, entry_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(serde_json::json!({
            "entry": entry_json, "entry_hex": entry_hex,
            "containing_entry": entry, "containing_entry_hex": entry_hex,
            "query_addr": query_json, "query_addr_hex": query_hex,
            "structure": structure,
        }))
    }
    /// Approximate pseudo-C of one function: one lossy C-like line per IR
    /// row plus the assembled text, with the approximation warning.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::cfg_of`]. The top-level
    /// object carries `query_addr` echoing the address the caller passed.
    /// Each line propagates its source IR warning (`None` for mapped rows) and the
    /// resolved import name when the source instruction calls through an
    /// import slot or stub; direct call/branch targets render under their
    /// display name (rename wins over symbol-table and import names, with
    /// a `func@0x...` fallback), data references append their string
    /// preview as `// "..."`, and annotations append as `// ...`. The
    /// preview is escaped by [`crate::decode::disasm::string_preview`] and hidden
    /// characters in the annotation suffix by
    /// [`crate::decode::ident::display_text`], so neither survives raw into line
    /// text; plain text renders byte-identical. Lines
    /// also carry the additive `target_name`/`comment`/`string` fields
    /// (`comment` is the raw annotation copy).
    /// The top-level `warning` is always
    /// [`PSEUDO_WARNING`](crate::engine::pseudo::PSEUDO_WARNING). Read-only: never
    /// writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn pseudo_of(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let func = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let mut pseudo = crate::engine::pseudo::render_function(self.source.binary().arch, func);
        let by_addr: BTreeMap<u64, &String> = func
            .blocks
            .values()
            .flat_map(|b| &b.insns)
            .filter_map(|i| i.import.as_ref().map(|name| (i.addr, name)))
            .collect();
        for line in &mut pseudo.lines {
            if let Some(name) = by_addr.get(&line.addr) {
                line.import = Some(crate::decode::ident::display(name.as_str()).into_owned());
            }
        }
        let ctx = self.enrich_ctx();
        let mut rows: BTreeMap<u64, (&Insn, Option<&Insn>)> = BTreeMap::new();
        for block in func.blocks.values() {
            let mut prev: Option<&Insn> = None;
            for insn in &block.insns {
                rows.insert(insn.addr, (insn, prev));
                prev = Some(insn);
            }
        }
        for line in &mut pseudo.lines {
            let Some((insn, prev)) = rows.get(&line.addr) else {
                continue;
            };
            let resolved_mem = prev
                .and_then(|p| resolve_const_pair(p, insn))
                .or(insn.mem_target);
            let ctrl = crate::decode::ir::lift(self.source.binary().arch, insn)
                .into_iter()
                .find(|r| r.op.is_control())
                .map(|r| (r.op, r.target));
            match ctrl {
                Some((crate::decode::ir::IrOp::Call, Some(t))) => {
                    if let Some(name) = self.target_name_in(&ctx, t, true) {
                        line.text = format!("call {name}();");
                        line.target_name = Some(name);
                    }
                }
                Some((crate::decode::ir::IrOp::Call, None)) => {
                    if let Some(name) = line.import.clone() {
                        line.text = format!("call {name}();");
                    }
                }
                Some((crate::decode::ir::IrOp::Branch, Some(t))) => {
                    if let Some(name) = self.target_name_in(&ctx, t, true) {
                        line.text = format!("goto {name};");
                        line.target_name = Some(name);
                    }
                }
                Some((crate::decode::ir::IrOp::CBranch, Some(t))) => {
                    if let Some(name) = self.target_name_in(&ctx, t, true) {
                        if let Some(pos) = line.text.find("goto 0x")
                            && let Some(rel) = line.text[pos + 5..].find(';')
                        {
                            line.text.replace_range(pos + 5..pos + 5 + rel, &name);
                        }
                        line.target_name = Some(name);
                    }
                }
                _ => {}
            }
            if line.string.is_none()
                && let Some(m) = resolved_mem
            {
                line.string = self.string_preview_in(&ctx, m);
            }
            if line.comment.is_none() {
                line.comment = self
                    .source
                    .annotation(line.addr)
                    .and_then(|a| a.comment.clone());
            }
            if let Some(preview) = line.string.clone() {
                line.text.push_str(&format!(" // \"{preview}\""));
            }
            if let Some(comment) = line.comment.clone() {
                let flat: String = comment
                    .chars()
                    .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
                    .collect();
                // Render-only: the `comment` field above stays raw; bidi,
                // format and other hidden characters are escaped only in
                // the free-text suffix. Plain comments pass through.
                let shown = crate::decode::ident::display_text(&flat);
                line.text.push_str(&format!(" // {shown}"));
            }
        }
        let pseudo = serde_json::to_value(pseudo).expect("pseudo serializes");
        let (entry_json, entry_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(serde_json::json!({
            "entry": entry_json, "entry_hex": entry_hex,
            "containing_entry": entry, "containing_entry_hex": entry_hex,
            "query_addr": query_json, "query_addr_hex": query_hex,
            "pseudo": pseudo,
        }))
    }
    /// Lift `len` bytes at `va` to IR.
    ///
    /// Lifts the valid prefix (see [`Query::disasm_at`]) and reports the
    /// first bad opcode in `error_at` (`None` on a clean range).
    ///
    /// # Errors
    /// Same as [`Query::disasm_at`].
    pub fn ir_at(&self, addr: u64, len: usize) -> Result<serde_json::Value> {
        let partial = self.disasm_at(addr, len)?;
        let lifted = crate::decode::ir::lift_range(self.source.binary().arch, &partial.insns);
        let (addr_json, addr_hex) = addr_pair(addr);
        Ok(
            serde_json::json!({ "addr": addr_json, "addr_hex": addr_hex, "insns": partial.insns.len(), "ir": lifted, "error_at": partial.error_at }),
        )
    }
    /// Transitive callees of the function containing `addr`, paged.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::func_detail`]. `depth`
    /// bounds the walk to that many call edges (direct callees are depth
    /// 1, zero yields an empty page); values past
    /// [`crate::engine::analysis::MAX_CALL_DEPTH`] are [`Error::Invalid`]. Rows
    /// order by entry with the shortest distance in `depth`, and only
    /// the selected page resolves names, so per-page work scales with
    /// the page. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function,
    /// [`Error::Invalid`] when `depth` exceeds the hop cap.
    pub fn callees_page(
        &self,
        addr: u64,
        depth: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Page<CallNode>> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        if depth > crate::engine::analysis::MAX_CALL_DEPTH {
            return Err(Error::Invalid(format!(
                "depth {depth} exceeds {}",
                crate::engine::analysis::MAX_CALL_DEPTH
            )));
        }
        let reached = self.source.analysis().callees_transitive(entry, depth);
        let total = reached.len();
        let items: Vec<CallNode> = reached
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|(target, d)| CallNode {
                entry: target,
                depth: d,
                name: self.source.function_name(target),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Transitive callers of the function containing `addr`, paged.
    ///
    /// Mirror of [`Query::callees_page`] over incoming callgraph
    /// edges: `addr` snaps to its containing entry, `depth` bounds the
    /// reverse walk (direct callers are depth 1), rows order by entry
    /// with the shortest distance, and only the selected page resolves
    /// names. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function,
    /// [`Error::Invalid`] when `depth` exceeds the hop cap.
    pub fn callers_page(
        &self,
        addr: u64,
        depth: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Page<CallNode>> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        if depth > crate::engine::analysis::MAX_CALL_DEPTH {
            return Err(Error::Invalid(format!(
                "depth {depth} exceeds {}",
                crate::engine::analysis::MAX_CALL_DEPTH
            )));
        }
        let reached = self.source.analysis().callers_transitive(entry, depth);
        let total = reached.len();
        let items: Vec<CallNode> = reached
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|(target, d)| CallNode {
                entry: target,
                depth: d,
                name: self.source.function_name(target),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Backward slice of `addr`: every instruction that can reach it, paged.
    ///
    /// Bounded reverse walk over xref edges of every kind plus
    /// intra-function CFG predecessors (see
    /// [`Analysis::slice_to`](crate::engine::analysis::Analysis::slice_to)):
    /// `depth` bounds the walk to that many reverse hops (direct
    /// predecessors are depth 1, zero yields an empty page); values
    /// past [`crate::engine::analysis::MAX_SLICE_DEPTH`] are [`Error::Invalid`].
    /// Any mapped address is a valid root (data/string targets lie in no
    /// function); unmapped roots are [`Error::NotFound`]; rows order by
    /// address with the shortest distance in `depth`, and only the
    /// selected page resolves containing functions and names, so per-page
    /// work scales with the page. Read-only: never writes the binary or
    /// the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `depth` exceeds the hop cap.
    /// [`Error::NotFound`] when `addr` is not mapped.
    pub fn slice_page(
        &self,
        addr: u64,
        depth: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Page<SliceNode>> {
        if depth > crate::engine::analysis::MAX_SLICE_DEPTH {
            return Err(Error::Invalid(format!(
                "depth {depth} exceeds {}",
                crate::engine::analysis::MAX_SLICE_DEPTH
            )));
        }
        if self.bytes_at(addr, 1).is_err() {
            return Err(Error::NotFound(format!(
                "slice root {addr:#x} is not mapped"
            )));
        }
        let reached = self.source.analysis().slice_to(addr, depth);
        let total = reached.len();
        let items: Vec<SliceNode> = reached
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|(addr, d)| {
                let func = self.source.analysis().containing_function(addr);
                SliceNode {
                    addr,
                    depth: d,
                    name: func.and_then(|e| self.source.function_name(e)),
                    func,
                }
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Machine-readable lift coverage for `arch` plus per-range accounting.
    ///
    /// The arch-level tables come from [`crate::decode::ir::coverage`]; `range`
    /// counts come from actual per-instruction lifts of the valid prefix
    /// (see [`Query::disasm_at`]), so `decoded == lifted + unlifted`
    /// exactly and `unlifted_mnemonics` names the distinct fallback
    /// mnemonics (sorted, capped at [`MAX_COVERAGE_MNEMONICS`]) with their
    /// real warning strings. `error_at` mirrors the disassembler's first
    /// bad opcode (`None` on a clean range). Opens nothing new and never
    /// writes; range caps follow [`Query::bytes_at`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when `arch` differs from the binary's
    /// architecture; same as [`Query::disasm_at`] otherwise.
    pub fn ir_coverage_at(
        &self,
        arch: crate::arch::Arch,
        addr: u64,
        len: usize,
    ) -> Result<serde_json::Value> {
        if arch != self.source.binary().arch {
            return Err(Error::Invalid(format!(
                "ir-coverage arch {} does not match binary arch {}",
                crate::project::store::arch_name(arch),
                crate::project::store::arch_name(self.source.binary().arch),
            )));
        }
        let partial = self.disasm_at(addr, len)?;
        let mut lifted = 0usize;
        let mut unlifted = 0usize;
        let mut counts: BTreeMap<&str, (usize, String)> = BTreeMap::new();
        for insn in &partial.insns {
            let rows = crate::decode::ir::lift(arch, insn);
            let warning = rows.iter().find_map(|r| r.warning.clone());
            match warning {
                Some(w) => {
                    unlifted += 1;
                    counts
                        .entry(insn.mnem.as_str())
                        .and_modify(|(n, _)| *n += 1)
                        .or_insert((1, w));
                }
                None => lifted += 1,
            }
        }
        let (truncated, unlifted_mnemonics): (bool, Vec<serde_json::Value>) = {
            let mut rows: Vec<(&str, (usize, String))> = counts.into_iter().collect();
            let truncated = rows.len() > MAX_COVERAGE_MNEMONICS;
            rows.truncate(MAX_COVERAGE_MNEMONICS);
            let values = rows
                .into_iter()
                .map(|(mnemonic, (count, warning))| {
                    serde_json::json!({"mnemonic": mnemonic, "count": count, "warning": warning})
                })
                .collect();
            (truncated, values)
        };
        let mut value =
            serde_json::to_value(crate::decode::ir::coverage(arch)).expect("coverage serializes");
        let (range_addr, range_hex) = addr_pair(addr);
        value["range"] = serde_json::json!({
            "addr": range_addr, "addr_hex": range_hex,
            "decoded": partial.insns.len(), "lifted": lifted, "unlifted": unlifted,
            "unlifted_mnemonics": unlifted_mnemonics, "truncated": truncated,
            "error_at": partial.error_at,
        });
        Ok(value)
    }
    /// Xrefs filtered by endpoint/kind with the pre-page count, in one pass.
    ///
    /// The single call behind the CLI/MCP `xrefs` page envelope: `total` is the
    /// exact match count and `items` the requested page, computed in one
    /// index-narrowed pass instead of separate count and page scans. `limit`
    /// clips to `MAX_ROWS`, as in [`Query::xrefs`].
    #[must_use]
    pub fn xrefs_page(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<Xref>) {
        self.source
            .analysis()
            .xrefs_matching_page(to, from, kind, offset, clip_limit(limit))
    }
    /// Xrefs filtered by endpoint/kind, paged.
    #[must_use]
    pub fn xrefs(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> Vec<Xref> {
        self.xrefs_page(to, from, kind, offset, limit).1
    }
    /// Count of xrefs matching the [`Query::xrefs`] filters, before
    /// paging. The CLI/MCP `xrefs` page envelope reports this as `total` so
    /// large result sets page without scanning blind.
    #[must_use]
    pub fn count_xrefs(&self, to: Option<u64>, from: Option<u64>, kind: Option<XrefKind>) -> usize {
        self.xrefs_page(to, from, kind, 0, 0).0
    }
    /// Xrefs filtered by endpoint/kind with listing context, in one pass.
    ///
    /// The enriched single call behind the CLI/MCP `xrefs` page envelope:
    /// `total` is the exact match count and `items` the requested page of
    /// [`XrefRow`] rows, computed in one index-narrowed pass like
    /// [`Query::xrefs_page`]. The listing context (render-time
    /// symbols, imports, strings) builds once per call and every row
    /// reuses the sorted xref storage plus binary searches, so per-page
    /// work scales with the page, never with re-scans. `limit` clips to
    /// `MAX_ROWS`, as in [`Query::xrefs`].
    #[must_use]
    pub fn xref_rows_page(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<XrefRow>) {
        let (total, rows) =
            self.source
                .analysis()
                .xrefs_matching_page(to, from, kind, offset, clip_limit(limit));
        let ctx = self.enrich_ctx();
        let items = rows
            .into_iter()
            .map(|x| self.enrich_xref(&ctx, x))
            .collect();
        (total, items)
    }
    /// Xrefs filtered by endpoint/kind with listing context, under the protocol-1 envelope.
    ///
    /// Combines [`Query::xref_rows_page`] (exact `total`) with the
    /// [`Page`] envelope: `total` is the exact match count and `items`
    /// holds the requested page of [`XrefRow`] rows. The page carries a
    /// pinned-pagination token for its next page.
    #[must_use]
    pub fn xref_rows_envelope(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> Page<XrefRow> {
        let (total, rows) = self.xref_rows_page(to, from, kind, offset, limit);
        let mut page = page_envelope(total, offset, limit, rows);
        self.stamp_page_token(&mut page);
        page
    }

    /// [`Query::xref_rows_envelope`] with an optional
    /// pinned-pagination token: when `page_token` is present it must
    /// bind this snapshot (else typed [`Error::Invalid`] "stale page
    /// token"), and it determines the offset unless `offset` repeats
    /// it.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a malformed, stale, or
    /// offset-mismatched `page_token`.
    pub fn xref_rows_envelope_pinned(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: Option<usize>,
        limit: usize,
        page_token: Option<&str>,
    ) -> Result<Page<XrefRow>> {
        let offset = resolve_page_offset(
            page_token,
            offset,
            self.source.content_hash(),
            crate::engine::analysis::ANALYSIS_REVISION,
        )?;
        Ok(self.xref_rows_envelope(to, from, kind, offset, limit))
    }

    /// Extracted strings with an optional referencing-instruction list.
    ///
    /// Same filter semantics as [`Query::strings`]; with
    /// `with_xrefs` every row additionally carries the [`StringXref`]s
    /// pointing at its start (bounded at [`MAX_STRING_XREFS`] per row, in
    /// `(from, kind)` order), so agents skip the `strings` then
    /// `xrefs --to --kind string` round-trip. The reverse index builds once
    /// on first use and every row reuses it. Without the flag rows carry
    /// no list and serialize exactly like [`StringHit`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings_rows(&self, filter: &StringsFilter, with_xrefs: bool) -> Result<Vec<StringRow>> {
        let hits = self.source.analysis().strings_page_filtered(filter)?;
        if !with_xrefs {
            return Ok(hits.into_iter().map(StringRow::plain).collect());
        }
        Ok(hits.into_iter().map(|hit| self.string_row(hit)).collect())
    }
    /// Extracted strings with optional xref context, under the protocol-1 envelope.
    ///
    /// Combines [`Query::strings_envelope`] (exact `total`) with
    /// [`Query::strings_rows`] (optional per-row `xrefs`): `total`
    /// is the exact filtered count and `items` holds the requested page of
    /// [`StringRow`] rows. When `with_xrefs` is false, items serialize
    /// exactly like [`StringHit`] rows.
    ///
    /// # Errors
    /// Same as [`Query::strings`].
    pub fn strings_rows_envelope(
        &self,
        filter: &StringsFilter,
        with_xrefs: bool,
    ) -> Result<Page<StringRow>> {
        self.strings_rows_envelope_pinned(filter, with_xrefs, None, None)
    }

    /// [`Query::strings_rows_envelope`] with an optional
    /// pinned-pagination token; see [`Query::strings_envelope_pinned`]
    /// for the token semantics.
    ///
    /// # Errors
    /// Same as [`Query::strings`], plus [`Error::Invalid`] for a
    /// malformed, stale, or offset-mismatched `page_token`.
    pub fn strings_rows_envelope_pinned(
        &self,
        filter: &StringsFilter,
        with_xrefs: bool,
        requested_start: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<Page<StringRow>> {
        let filter = self.pinned_filter(filter, requested_start, page_token)?;
        let total = self.source.analysis().strings_count_filtered(&filter)?;
        let items = self.strings_rows(&filter, with_xrefs)?;
        let mut page = page_envelope(total, filter.start, filter.limit, items);
        self.stamp_page_token(&mut page);
        Ok(page)
    }
    /// Decoded-view strings with an optional referencing-instruction list.
    ///
    /// Same rows as [`Query::strings_decoded`] (re-extracted over
    /// the in-memory transform with original offsets) plus the same bounded
    /// [`StringXref`] list as [`Query::strings_rows`] when
    /// `with_xrefs` is set: references resolve against the original xref
    /// set, which shares the decoded hits' virtual addresses.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings_decoded_rows(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
        with_xrefs: bool,
    ) -> Result<Vec<StringRow>> {
        let hits =
            self.source
                .analysis()
                .strings_decoded_view(self.source.binary(), filter, decode)?;
        if !with_xrefs {
            return Ok(hits.into_iter().map(StringRow::plain).collect());
        }
        Ok(hits.into_iter().map(|hit| self.string_row(hit)).collect())
    }
    /// Decoded-view strings with optional xref context, under the protocol-1 envelope.
    ///
    /// Combines [`Query::strings_decoded_envelope`] (exact `total`)
    /// with [`Query::strings_decoded_rows`] (optional per-row
    /// `xrefs`). When `with_xrefs` is false, items serialize exactly like
    /// decoded [`StringHit`] rows.
    ///
    /// # Errors
    /// Same as [`Query::strings_decoded`].
    pub fn strings_decoded_rows_envelope(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
        with_xrefs: bool,
    ) -> Result<Page<StringRow>> {
        self.strings_decoded_rows_envelope_pinned(filter, decode, with_xrefs, None, None)
    }

    /// [`Query::strings_decoded_rows_envelope`] with an optional
    /// pinned-pagination token; see [`Query::strings_envelope_pinned`]
    /// for the token semantics.
    ///
    /// # Errors
    /// Same as [`Query::strings_decoded`], plus [`Error::Invalid`] for
    /// a malformed, stale, or offset-mismatched `page_token`.
    pub fn strings_decoded_rows_envelope_pinned(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
        with_xrefs: bool,
        requested_start: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<Page<StringRow>> {
        let filter = self.pinned_filter(filter, requested_start, page_token)?;
        let total = self.source.analysis().strings_decoded_count(
            self.source.binary(),
            &filter,
            decode.clone(),
        )?;
        let items = self.strings_decoded_rows(&filter, decode, with_xrefs)?;
        let mut page = page_envelope(total, filter.start, filter.limit, items);
        self.stamp_page_token(&mut page);
        Ok(page)
    }
    /// Recovered stack-constructed strings: runs of
    /// `mov [rsp/rbp+off], imm` within one block, reassembled with
    /// function and address (see [`crate::engine::stackstrings::recover`]).
    /// A separate surface from [`Query::strings`]: read-only,
    /// never writes the binary or the sidecar.
    #[must_use]
    pub fn stack_strings(&self) -> Vec<crate::engine::stackstrings::StackString> {
        crate::engine::stackstrings::recover(self.source.analysis())
    }
    /// Recovered stack-constructed strings, paged under the protocol-1 envelope; read-only.
    ///
    /// Same rows as [`Query::stack_strings`], with `total` the full
    /// recovery count and `items` the requested page. Never writes the
    /// binary or the sidecar.
    #[must_use]
    pub fn stack_strings_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Page<crate::engine::stackstrings::StackString> {
        let all = crate::engine::stackstrings::recover(self.source.analysis());
        let total = all.len();
        let items: Vec<crate::engine::stackstrings::StackString> = all
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .collect();
        page_envelope(total, offset, limit, items)
    }
    /// Scan mapped bytes for known crypto constants, paged.
    ///
    /// Runs the static [`crate::scan::crypto::CRYPTO_CONSTS`] table (AES
    /// S-box/T-table, SHA-1/256 round constants, MD5/CRC-32 tables,
    /// `expand 32-byte k`, Blowfish P-array, TEA delta, in LE/BE word
    /// orders) through the same bounded scan as [`Query::search_bytes`].
    /// `name` keeps one constant (e.g. `aes-sbox`); `section` keeps matches
    /// fully inside a file-backed section of that exact name. Rows order by
    /// `(addr, name)` under the protocol-1 [`Page`] envelope; `total` is
    /// exact. Each row's `xrefs_count` counts analysis xrefs (any kind) to
    /// its address, so unreferenced short hits (notably `tea-delta`) read
    /// as indicative only. Read-only: never writes the binary or the
    /// sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `name` matches no table entry or `section`
    /// names no section, [`Error::Limit`] past the per-pattern scan budget.
    pub fn crypto_scan(
        &self,
        name: Option<&str>,
        section: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<crate::scan::crypto::CryptoHit>> {
        let matched = crate::scan::crypto::scan(self.source.binary(), name, section)?;
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|(name, m)| crate::scan::crypto::CryptoHit {
                addr: m.addr,
                name,
                file_off: m.file_off,
                section: m.section,
                len: m.len,
                xrefs_count: self.count_xrefs(Some(m.addr), None, None),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Scan mapped bytes with user-supplied YARA rules, paged.
    ///
    /// Rules come from the user path (never fetched from the network) and
    /// are compiled per call; each mapped segment's file-backed bytes are
    /// scanned separately so gaps and BSS never bridge. `rule` keeps one
    /// rule identifier, `section` keeps matches whose start lies in that
    /// file-backed section. Rows order by `(addr, rule, pattern)` under
    /// the protocol-1 [`Page`] envelope; `total` is exact. Each row maps
    /// the match offset to its virtual address plus the covering section
    /// and containing function. Read-only: never writes the binary or the
    /// sidecar.
    ///
    /// Without the `yara` cargo feature this is
    /// [`Error::Unsupported`]: rebuild with `--features yara`.
    ///
    /// # Errors
    /// [`Error::NotFound`] when the rules path is missing, when `rule`
    /// matches no compiled rule, or when `section` names no section,
    /// [`Error::Invalid`] on malformed rules or a failed scan,
    /// [`Error::Limit`] past the rules-file or hit budget,
    /// [`Error::Unsupported`] without the `yara` feature.
    pub fn scan_yara(
        &self,
        rules: &Path,
        rule: Option<&str>,
        section: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<crate::scan::yara::YaraHit>> {
        if let Some(name) = section
            && !self.source.binary().sections.iter().any(|s| s.name == name)
        {
            return Err(Error::NotFound(format!("no section {name:?}")));
        }
        let text = crate::scan::yara::read_rules_file(rules)?;
        let raw = crate::scan::yara::collect_raw(self.source.binary(), &text, rule)?;
        let total = if section.is_none() {
            raw.len()
        } else {
            raw.iter()
                .filter(|m| {
                    crate::scan::yara::section_of(m.addr, self.source.binary()).as_deref()
                        == section
                })
                .count()
        };
        let items = raw
            .into_iter()
            .filter(|m| {
                section.is_none_or(|want| {
                    crate::scan::yara::section_of(m.addr, self.source.binary()).as_deref()
                        == Some(want)
                })
            })
            .skip(offset)
            .take(clip_limit(limit))
            .map(|m| {
                let func = self.source.analysis().containing_function(m.addr);
                crate::scan::yara::YaraHit {
                    rule: m.rule,
                    pattern: m.pattern,
                    addr: m.addr,
                    file_off: crate::scan::yara::file_off_of(m.addr, self.source.binary()),
                    section: crate::scan::yara::section_of(m.addr, self.source.binary()),
                    len: m.len,
                    func,
                    func_name: func.and_then(|e| self.source.function_name(e)),
                }
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Diagnostics filtered by kind and containing function, under the
    /// protocol-1 [`Page`] envelope.
    ///
    /// Filtering precedes paging (see
    /// [`Analysis::diagnostics_matching`](crate::engine::analysis::Analysis::diagnostics_matching)):
    /// `total` is the filtered count and only the selected page is
    /// materialized into rows. `func` may be any address inside a
    /// function; it snaps to the containing entry exactly like
    /// [`Query::func_detail`]. Read-only: never writes the binary or
    /// the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `func` lies in no function.
    pub fn diagnostics(
        &self,
        kind: Option<DiagnosticKind>,
        func: Option<u64>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<DiagnosticRow>> {
        let entry = func
            .map(|a| {
                self.source
                    .analysis()
                    .containing_function(a)
                    .ok_or_else(|| Error::NotFound(format!("function {a:#x}")))
            })
            .transpose()?;
        let matched = self.source.analysis().diagnostics_matching(kind, entry);
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|d| DiagnosticRow {
                kind: d.kind,
                addr: d.addr,
                func: self.source.analysis().containing_function(d.addr),
                detail: diagnostic_detail(d.kind).to_string(),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Current annotation at `addr`.
    #[must_use]
    pub fn annotation_json(&self, addr: u64) -> serde_json::Value {
        let (addr_json, addr_hex) = addr_pair(addr);
        match self.source.annotation(addr) {
            Some(a) => {
                serde_json::json!({ "addr": addr_json, "addr_hex": addr_hex, "name": a.name, "comment": a.comment })
            }
            None => {
                serde_json::json!({ "addr": addr_json, "addr_hex": addr_hex, "name": null, "comment": null })
            }
        }
    }
    /// FLIRT-like library hints: corpus signature matches over each
    /// function's leading bytes, under the protocol-1 [`Page`] envelope.
    ///
    /// Filtering precedes paging: `addr` snaps to its containing entry
    /// exactly like [`Query::func_detail`] and keeps only that function's
    /// hints (`total` is the filtered count); `None` lists every hint
    /// ordered by entry. Suggested names stay hints: this never renames,
    /// comments, or otherwise writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn flirt_hints(
        &self,
        addr: Option<u64>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<FlirtHint>> {
        self.flirt_hints_with(addr, offset, limit, &[])
    }
    /// [`Query::flirt_hints`] plus `extra` user signatures (see
    /// [`crate::engine::flirt::load_signature_file`): builtin hints come first
    /// per function (longest first), then user matches (longest first).
    ///
    /// Read-only like the base query: user files never reach the binary
    /// or the sidecar.
    ///
    /// # Errors
    /// Same as [`Query::flirt_hints`].
    pub fn flirt_hints_with(
        &self,
        addr: Option<u64>,
        offset: usize,
        limit: usize,
        extra: &[crate::engine::flirt::RuntimeSignature],
    ) -> Result<Page<FlirtHint>> {
        let entry = addr
            .map(|a| {
                self.source
                    .analysis()
                    .containing_function(a)
                    .ok_or_else(|| Error::NotFound(format!("function {a:#x}")))
            })
            .transpose()?;
        let matched: Vec<FlirtHint> = match entry {
            Some(e) => {
                let func = self
                    .source
                    .analysis()
                    .functions
                    .get(&e)
                    .ok_or_else(|| Error::NotFound(format!("function {e:#x}")))?;
                crate::engine::flirt::hints_for_function_with(
                    self.source.analysis().arch,
                    func,
                    extra,
                )
            }
            None => crate::engine::flirt::hints_for_analysis_with(self.source.analysis(), extra),
        };
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Emit a JSON signature document for the project's named functions
    /// (see [`crate::engine::flirt::SignatureFile`]): the `sig-gen` output that
    /// `--sigs` reads back.
    ///
    /// Each rename-resolved named function contributes its masked
    /// leading bytes ([`crate::engine::flirt::generate_for_function`]); unnamed,
    /// too-short, or too-masked functions are skipped, and identical
    /// `(arch, bytes)` shapes keep only the lowest entry's name.
    /// Read-only: never writes the binary or the sidecar.
    #[must_use]
    pub fn generate_signatures(&self) -> crate::engine::flirt::SignatureFile {
        let is_mapped = |va: u64| {
            self.source
                .binary()
                .segments
                .iter()
                .any(|g| va >= g.vaddr && va.saturating_sub(g.vaddr) < g.mem_size)
        };
        let mut seen = HashSet::new();
        let mut signatures = Vec::new();
        for (entry, func) in &self.source.analysis().functions {
            let Some(name) = self.source.function_name(*entry) else {
                continue;
            };
            let arch = func.decode_arch.unwrap_or(self.source.analysis().arch);
            let Some(row) =
                crate::engine::flirt::generate_for_function(arch, func, &name, is_mapped)
            else {
                continue;
            };
            if seen.insert((row.arch.clone(), row.bytes.clone())) {
                signatures.push(row);
            }
        }
        crate::engine::flirt::SignatureFile {
            version: crate::engine::flirt::SIGNATURE_FILE_VERSION,
            signatures,
        }
    }
    /// Recover Go functions from the `pclntab` table (see
    /// [`crate::format::gopclntab::recover`]): linker names plus exact
    /// `[entry, end)` ranges, in functab order.
    ///
    /// Empty when no table is located (not a Go binary); only a
    /// located-but-corrupt table errors. Read-only: never writes the
    /// binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] on a corrupt located table,
    /// [`Error::Unsupported`] on a big-endian table.
    pub fn go_funcs(&self) -> Result<Vec<crate::format::gopclntab::GoFunc>> {
        crate::format::gopclntab::recover(self.source.binary())
    }
    /// Recovered Go functions, paged under the protocol-1 envelope; read-only.
    ///
    /// Same rows as [`Query::go_funcs`], with `total` the full table
    /// count and `items` the requested page. Never writes the binary or
    /// the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] on a corrupt located table,
    /// [`Error::Unsupported`] on a big-endian table.
    pub fn go_funcs_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Page<crate::format::gopclntab::GoFunc>> {
        let all = crate::format::gopclntab::recover(self.source.binary())?;
        let total = all.len();
        let items: Vec<crate::format::gopclntab::GoFunc> = all
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Build the render-time listing context for one read.
    ///
    /// Pure derived view; building it never writes the binary or the
    /// sidecar.
    fn enrich_ctx(&self) -> EnrichCtx<'_> {
        let mut symbols: BTreeMap<u64, &str> = BTreeMap::new();
        for s in &self.source.binary().symbols {
            symbols.entry(s.address).or_insert(s.name.as_str());
        }
        let mut imports: BTreeMap<u64, &str> = BTreeMap::new();
        for imp in &self.source.binary().imports {
            if let Some(slot) = imp.address {
                imports.entry(slot).or_insert(imp.name.as_str());
            }
        }
        let mut spans: Vec<(u64, u64, &str)> = Vec::new();
        for h in &self.source.analysis().strings {
            let Some(start) = h.vaddr else {
                continue;
            };
            // Same classic-only rule as xref recovery (see `analyze`):
            // multibyte hits are listing coverage, never span participants.
            let len = match h.encoding {
                Encoding::Ascii => h.value.len() as u64,
                Encoding::Utf16Le | Encoding::Utf16Be => h.value.len() as u64 * 2,
                Encoding::Utf8 | Encoding::Utf16LeBmp | Encoding::Base64 => continue,
            };
            spans.push((start, start.wrapping_add(len), h.value.as_str()));
        }
        spans.sort();
        EnrichCtx {
            symbols,
            imports,
            slots: import_slots(self.source.binary()),
            spans,
        }
    }
    /// Display name of a branch or data target: rename-resolved function
    /// name wins, then the symbol table, then the import name. Code
    /// targets (and known function entries) degrade to `func@0x...`;
    /// unresolvable data targets report `None` rather than inventing a
    /// name. Names are escaped with
    /// [`crate::decode::ident::display`] so hostile names stay one token in
    /// rendered listing/pseudo text; plain names pass through unchanged.
    /// Pure read-only lookup for listings.
    fn target_name_in(&self, ctx: &EnrichCtx, target: u64, is_code: bool) -> Option<String> {
        if let Some(name) = self.source.function_name(target) {
            return Some(crate::decode::ident::display(&name).into_owned());
        }
        if let Some(name) = ctx.symbols.get(&target) {
            return Some(crate::decode::ident::display(name).into_owned());
        }
        if let Some(name) = ctx.imports.get(&target) {
            return Some(crate::decode::ident::display(name).into_owned());
        }
        if is_code || self.source.analysis().functions.contains_key(&target) {
            return Some(format!("func@{target:#x}"));
        }
        None
    }
    /// Preview of the recovered string containing `addr`, if any.
    ///
    /// Matches the analysis string-xref rule: the address may point
    /// anywhere inside the span, not just at its start. The preview is
    /// escaped by [`crate::decode::disasm::string_preview`] (controls and
    /// bidirectional/format characters become visible escapes); the
    /// recovered string value itself stays raw in string listings.
    /// Pure read-only lookup for listings.
    fn string_preview_in(&self, ctx: &EnrichCtx, addr: u64) -> Option<String> {
        let idx = ctx.spans.partition_point(|(start, _, _)| *start <= addr);
        ctx.spans[..idx]
            .iter()
            .rev()
            .find(|(start, end, _)| addr >= *start && addr < *end)
            .map(|(_, _, value)| crate::decode::disasm::string_preview(value))
    }
    /// Fill a listing row's additive annotation fields in place.
    ///
    /// `prev` is the address-ordered predecessor for const-pair
    /// resolution (`adrp`/`movw`/`lui`/`auipc`; `None` at a page start
    /// degrades to the row's own `mem_target`). Only absent fields are filled, so stored rows keep
    /// their decoded values and repeated reads agree. Never persists.
    fn enrich_insn(&self, ctx: &EnrichCtx, insn: &mut Insn, prev: Option<&Insn>) {
        if insn.import.is_none()
            && let Some(i) = import_index(
                &ctx.slots,
                &self.source.analysis().import_stubs,
                insn.branch_target,
                insn.mem_target,
            )
            && let Some(imp) = self.source.binary().imports.get(i)
        {
            insn.import = Some(crate::decode::ident::display(&imp.name).into_owned());
        }
        let resolved_mem = prev
            .and_then(|p| resolve_const_pair(p, insn))
            .or(insn.mem_target);
        if insn.target_name.is_none() {
            if let Some(t) = insn.branch_target {
                insn.target_name = self.target_name_in(ctx, t, true);
            } else if let Some(m) = resolved_mem {
                insn.target_name = self.target_name_in(ctx, m, false);
            }
        }
        if insn.comment.is_none() {
            insn.comment = self
                .source
                .annotation(insn.addr)
                .and_then(|a| a.comment.clone());
        }
        if insn.string.is_none()
            && let Some(m) = resolved_mem
        {
            insn.string = self.string_preview_in(ctx, m);
        }
    }
    /// Resolve one xref's listing context: containing function, display
    /// names, and the string preview for string-kind rows.
    ///
    /// Pure read-only lookup over the project; `to_name` reuses the same
    /// rename-over-symbol-over-import resolution as instruction listings
    /// (code targets fall back to `func@0x...`), and `to_string` reuses the
    /// same truncated preview.
    fn enrich_xref(&self, ctx: &EnrichCtx, x: Xref) -> XrefRow {
        let from_func = self.source.analysis().containing_function(x.from);
        let is_code = matches!(x.kind, XrefKind::Code | XrefKind::InferredCode);
        XrefRow {
            from: x.from,
            to: x.to,
            kind: x.kind,
            from_func,
            from_func_name: from_func.and_then(|e| self.source.function_name(e)),
            to_name: self.target_name_in(ctx, x.to, is_code),
            to_string: (x.kind == XrefKind::String)
                .then(|| self.string_preview_in(ctx, x.to))
                .flatten(),
        }
    }
    /// Entries matching [`Query::functions_filtered`], in entry order.
    ///
    /// Shared by the bare-array list, the exact count, and the
    /// envelope so all three agree on the match set.
    fn matching_function_entries(&self, filter: &FunctionFilter) -> Vec<u64> {
        // Resolve anchor addresses once: None = filter disabled,
        // Some(None) = anchor lies in no function (matches nothing).
        // Caller/callee target sets are materialized once as sorted arrays
        // so per-function checks binary-search instead of allocating and
        // sorting a `calls_of` Vec per row.
        let callers: Option<Option<Vec<u64>>> = filter.caller.map(|a| {
            self.source
                .analysis()
                .containing_function(a)
                .map(|c| self.source.analysis().callers_of(c))
        });
        let callee_calls: Option<Option<Vec<u64>>> = filter.callee.map(|a| {
            self.source
                .analysis()
                .containing_function(a)
                .map(|c| self.source.analysis().calls_of(c))
        });
        let range = filter
            .range
            .map(|(a, b)| if a <= b { (a, b) } else { (b, a) });
        let query = filter.query.as_deref().map(|s| s.to_lowercase());
        self.source
            .analysis()
            .functions
            .values()
            .filter(|f| range.is_none_or(|(lo, hi)| f.entry >= lo && f.entry <= hi))
            .filter(|f| match &callers {
                None => true,
                Some(None) => false,
                Some(Some(cs)) => cs.binary_search(&f.entry).is_ok(),
            })
            .filter(|f| match &callee_calls {
                None => true,
                Some(None) => false,
                Some(Some(cs)) => cs.binary_search(&f.entry).is_ok(),
            })
            .filter(|f| match &query {
                Some(q) => self
                    .source
                    .function_name(f.entry)
                    .is_some_and(|n| n.to_lowercase().contains(q.as_str())),
                None => true,
            })
            .map(|f| f.entry)
            .collect()
    }
    /// One string row with its bounded reference list, if any.
    ///
    /// References are the [`XrefKind::String`] xrefs pointing at the hit's
    /// start (the same rows `xrefs --to <addr> --kind string` reports),
    /// each resolved to its containing function and rename-resolved name.
    /// Hits with no virtual address (whole-file scans) carry an empty list.
    fn string_row(&self, hit: StringHit) -> StringRow {
        let refs = hit.vaddr.map_or_else(Vec::new, |v| {
            self.source
                .analysis()
                .xrefs_to(v)
                .into_iter()
                .filter(|x| x.kind == XrefKind::String)
                .take(MAX_STRING_XREFS)
                .map(|x| {
                    let from_func = self.source.analysis().containing_function(x.from);
                    StringXref {
                        from: x.from,
                        kind: x.kind,
                        from_func,
                        from_func_name: from_func.and_then(|e| self.source.function_name(e)),
                    }
                })
                .collect()
        });
        StringRow {
            hit,
            xrefs: Some(refs),
        }
    }
}
