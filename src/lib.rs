#![warn(missing_docs)]
//! binscout core: headless agent-first binary analysis.

pub mod annotate;
pub mod annotations;
pub mod arch;
pub mod crypto;
pub mod decode;
pub mod diff;
pub mod engine;
pub mod error;
pub mod format;
pub mod mcp;
pub mod patch;
pub mod project;
pub mod protocol;
pub mod query;
pub mod scan;
pub mod search;
pub mod yara;

pub use crate::arch::parse_raw_arch;
pub use crate::engine::analysis::model::{parse_diagnostic_kind, parse_seed_mode, parse_xref_kind};
pub use crate::project::facade::{LoaderOpened, Project, ir_coverage};
pub use crate::project::open::{
    DebugOptions, canonical_import_root, confine_to_import_root, open_mapped,
    open_mapped_loader_only, open_mapped_loader_only_with_import_root,
    open_mapped_with_import_root, parse_raw_options,
};
pub use crate::protocol::{WIRE_PROTOCOL, addr_hex, addr_pair, opt_addr_pair, parse_addr};

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::query::{BytesAs, BytesEndian};

/// Crate version, also served via CLI `--version` and MCP `project_info`.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Filters for [`crate::query::Query::functions_filtered`]: every present field must match.
///
/// `query` is a case-insensitive substring over the rename-resolved display
/// name (functions with no name never match a query). `caller` keeps the
/// functions that call the function containing that address; `callee` keeps
/// the functions called by the function containing that address. `range`
/// keeps functions whose entry lies in the inclusive bounds (normalized so
/// `lo <= hi`). An anchor address lying in no function matches nothing.
#[derive(Debug, Clone, Default)]
pub struct FunctionFilter {
    /// Case-insensitive name substring; `None` disables the filter.
    pub query: Option<String>,
    /// Keep callers of the function containing this address.
    pub caller: Option<u64>,
    /// Keep callees of the function containing this address.
    pub callee: Option<u64>,
    /// Keep functions with `entry` in `lo..=hi`.
    pub range: Option<(u64, u64)>,
}

/// Render-time listing context: name and string indexes built once per
/// read so per-row enrichment stays cheap.
///
/// A pure derived view over the project: building it writes nothing, and
/// the rows it annotates are never persisted.
struct EnrichCtx<'a> {
    /// First symbol-table name per code address.
    symbols: BTreeMap<u64, &'a str>,
    /// First import name per resolved call-pointer address.
    imports: BTreeMap<u64, &'a str>,
    /// Import slot map (see [`import_slots`](crate::engine::analysis::import_slots)).
    slots: BTreeMap<u64, usize>,
    /// Recovered string spans as `(start, end, value)`, in address order.
    spans: Vec<(u64, u64, &'a str)>,
}

/// Parse a typed byte view: `u8`, `u16`, `u32`, `u64`, `ptr`, `cstr`,
/// or `utf16` (case-insensitive, see [`BytesAs`]).
///
/// # Errors
/// [`Error::Invalid`] for anything else.
pub fn parse_bytes_as(s: &str) -> Result<BytesAs> {
    match s.to_lowercase().as_str() {
        "u8" => Ok(BytesAs::U8),
        "u16" => Ok(BytesAs::U16),
        "u32" => Ok(BytesAs::U32),
        "u64" => Ok(BytesAs::U64),
        "ptr" => Ok(BytesAs::Ptr),
        "cstr" => Ok(BytesAs::CStr),
        "utf16" => Ok(BytesAs::Utf16),
        _ => Err(Error::Invalid(format!("bad bytes view: {s:?}"))),
    }
}

/// Parse a byte order: `le` or `be` (case-insensitive, see [`BytesEndian`]).
///
/// # Errors
/// [`Error::Invalid`] for anything else.
pub fn parse_bytes_endian(s: &str) -> Result<BytesEndian> {
    match s.to_lowercase().as_str() {
        "le" => Ok(BytesEndian::Le),
        "be" => Ok(BytesEndian::Be),
        _ => Err(Error::Invalid(format!("bad byte order: {s:?}"))),
    }
}
