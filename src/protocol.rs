//! Wire limits shared by the paged CLI commands and MCP tools.
//!
//! One home for the three transport bounds so the [`Page`] envelope,
//! the analysis page helpers, and the MCP `batch` tool cannot drift apart:
//! [`MAX_ROWS`] caps rows per paged query, while [`MAX_BATCH_OPS`] and
//! [`MAX_BATCH_BYTES`] bound the `batch` document an agent must absorb.
//! Also home to the wire protocol revision ([`WIRE_PROTOCOL`]) and the
//! canonical address encodings ([`addr_hex`], [`addr_pair`],
//! [`opt_addr_pair`]) and parser ([`parse_addr`]) every row type shares.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Cap on rows per paged query.
///
/// Every [`Page`] envelope clips its `limit` to this value and derives
/// `next_offset` from the clipped limit, so clients walk large result sets
/// page by page instead of losing rows to the cap.
pub const MAX_ROWS: usize = 1024;

/// Max ops in one `batch` call: one screen of agent round
/// trips (e.g. `func`/`cfg`/`pseudo`/`xrefs` for eight functions) over a
/// single open. Larger asks split into consecutive batches.
pub const MAX_BATCH_OPS: usize = 32;

/// Cap over the compact-serialized per-op `batch` results
/// (1 MiB): per-op row/range limits still apply, and this bounds the
/// total document an agent must absorb. The op that would overflow and
/// every later op return errors instead of values (see the tool docs).
pub const MAX_BATCH_BYTES: usize = 1 << 20;

/// One page of rows under the protocol-1 envelope
/// (`docs/book/src/json-protocol.md`).
///
/// `total` is the exact row count before paging; `offset` echoes the
/// request; `limit` is the effective limit clipped to the [`MAX_ROWS`] cap;
/// `next_offset` is the next page's offset, or null when the page is
/// exhausted (`offset + limit >= total`) or the effective limit is zero;
/// `items` holds this page's rows in deterministic address order. An
/// offset past the end is a normal empty page, not an error.
///
/// On the pinned surfaces (`functions`, `strings`, `xrefs`) `page_token`
/// binds the next page to this snapshot identity; it is absent (and
/// skipped on the wire) on every other page, so pre-existing documents are
/// byte-identical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    /// Wire revision (see [`WIRE_PROTOCOL`]).
    pub protocol: u32,
    /// Exact row count before paging.
    pub total: usize,
    /// Requested offset, echoed back.
    pub offset: usize,
    /// Effective limit after the [`MAX_ROWS`] clip.
    pub limit: usize,
    /// Offset for the next page, or null when exhausted.
    pub next_offset: Option<usize>,
    /// Pinned-pagination token for the next page, present only on the
    /// pinned surfaces (`functions`, `strings`, `xrefs`): \
    /// `v1:<content_hash_hex>:<analysis_revision_hex>:<offset>`, where
    /// the offset is this page's `next_offset`. Skipped on the wire
    /// when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
    /// This page's rows.
    pub items: Vec<T>,
}

/// Clip a requested `limit` to the [`MAX_ROWS`] cap.
///
/// The single home for the wire paging bound: every paged surface
/// clips through here before slicing rows, and [`page_envelope`]
/// clips through here before deriving `next_offset`, so the sliced
/// rows and the envelope's effective limit cannot drift apart.
/// Pure `min`: `0` stays `0`, values at or below the cap pass
/// through, anything above (including `usize::MAX`) becomes
/// [`MAX_ROWS`].
#[must_use]
pub(crate) fn clip_limit(limit: usize) -> usize {
    limit.min(MAX_ROWS)
}

/// Wire protocol revision served in every [`crate::protocol::Page`] envelope.
///
/// Frozen by `docs/book/src/json-protocol.md`: additive fields do not bump
/// it, any shape change or removal does. It is distinct from the crate
/// version and the sidecar schema version.
pub const WIRE_PROTOCOL: u32 = 1;

/// Format a virtual address as canonical `0x`-hex (`0x401000`).
///
/// Every JSON address field pairs its integer value with this string form
/// (`addr` + `addr_hex`, `entry` + `entry_hex`, `from` + `from_hex`, ...),
/// so agents can join outputs without guessing the base. Lowercase, no
/// leading zeros (except `0x0` itself).
#[must_use]
pub fn addr_hex(addr: u64) -> String {
    format!("{addr:#x}")
}

/// Dual address encoding: integer value plus canonical `0x`-hex string.
///
/// Returns `(addr, addr_hex(addr))` for spreading into JSON envelopes; the
/// integer keeps numeric range queries working, the string keeps joins
/// unambiguous.
#[must_use]
pub fn addr_pair(addr: u64) -> (u64, String) {
    (addr, addr_hex(addr))
}

/// Dual encoding for optional addresses: `(None, None)` stays null on both
/// sides instead of inventing an address.
#[must_use]
pub fn opt_addr_pair(addr: Option<u64>) -> (Option<u64>, Option<String>) {
    (addr, addr.map(addr_hex))
}

/// Parse a CLI/MCP address: `0x`-prefixed hex or plain decimal.
///
/// # Errors
/// [`Error::Invalid`] when the string is neither.
pub fn parse_addr(s: &str) -> Result<u64> {
    let s = s.trim();
    let v = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        s.parse::<u64>()
    };
    v.map_err(|_| Error::Invalid(format!("bad address: {s:?}")))
}

/// Parse a `LO HI` address pair through [`parse_addr`], lower bound first.
///
/// The bounds come back verbatim, in the given order: inclusive vs
/// half-open interpretation and any normalization of reversed bounds stay
/// with the caller, so each transport keeps its own range semantics.
///
/// # Errors
/// [`Error::Invalid`] when either address is malformed (see [`parse_addr`]).
pub fn parse_range_pair(lo: &str, hi: &str) -> Result<(u64, u64)> {
    Ok((parse_addr(lo)?, parse_addr(hi)?))
}

/// Wrap `items` in the protocol-1 [`Page`] envelope.
///
/// `limit` is clipped to [`MAX_ROWS`] via [`clip_limit`]; `next_offset`
/// uses the effective limit with saturating arithmetic, so extreme
/// offsets cannot wrap.
pub(crate) fn page_envelope<T>(
    total: usize,
    offset: usize,
    limit: usize,
    items: Vec<T>,
) -> Page<T> {
    let effective = clip_limit(limit);
    let end = offset.saturating_add(effective);
    let next_offset = if effective == 0 || end >= total {
        None
    } else {
        Some(end)
    };
    Page {
        protocol: WIRE_PROTOCOL,
        total,
        offset,
        limit: effective,
        next_offset,
        page_token: None,
        items,
    }
}

/// Snapshot identity a pinned-pagination token binds a page to: the
/// binary content hash, the analysis revision, and the offset of the
/// page the token continues to.
pub(crate) struct PageTokenParts {
    pub(crate) content_hash: u64,
    pub(crate) analysis_revision: u64,
    pub(crate) offset: usize,
}

/// Mint the pinned-pagination token for the page at `offset`:
/// `v1:<content_hash_hex>:<analysis_revision_hex>:<offset>`.
///
/// This is a correctness binding, not a credential: it is printed in
/// full, and anyone who knows a snapshot's hash and revision (both are
/// in every response and in `project_info`) can construct the same
/// token — which grants nothing beyond the untokened paging that stays
/// available by design. What it prevents is silently mixing pages
/// across snapshots: a token minted for another binary or another
/// analysis revision never validates here (see
/// [`resolve_page_offset`]). No MAC or server-side map: the CLI is
/// stateless between invocations, so a per-process key or map could
/// never validate page 2, and the hash+revision binding already
/// rejects every foreign snapshot. Sidecar replay is deterministic
/// per hash+revision, so a token minted by one CLI process validates
/// in the next.
#[must_use]
pub(crate) fn mint_page_token(content_hash: u64, analysis_revision: u64, offset: usize) -> String {
    format!("v1:{content_hash:016x}:{analysis_revision:016x}:{offset}")
}

fn parse_token_hex(segment: &str) -> Option<u64> {
    if segment.is_empty() || segment.len() > 16 || !segment.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(segment, 16).ok()
}

/// Parse a token minted by [`mint_page_token`]; malformed input is a
/// typed [`Error::Invalid`], never a panic or a partial parse.
pub(crate) fn parse_page_token(token: &str) -> Result<PageTokenParts> {
    let malformed = || {
        Error::Invalid(
            "malformed page token: expected \
             v1:<content_hash_hex>:<analysis_revision_hex>:<offset>"
                .to_string(),
        )
    };
    let mut segments = token.split(':');
    let (version, hash, revision, offset) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    );
    if segments.next().is_some() || version != Some("v1") {
        return Err(malformed());
    }
    let content_hash = hash.and_then(parse_token_hex).ok_or_else(malformed)?;
    let analysis_revision = revision.and_then(parse_token_hex).ok_or_else(malformed)?;
    let offset_segment = offset.ok_or_else(malformed)?;
    if offset_segment.is_empty() || !offset_segment.bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed());
    }
    let offset = offset_segment.parse::<usize>().map_err(|_| malformed())?;
    Ok(PageTokenParts {
        content_hash,
        analysis_revision,
        offset,
    })
}

/// Resolve the effective page offset for a paged request that may
/// carry a pinned token against the current snapshot identity.
///
/// No token: the requested offset wins (0 when absent) — today's
/// behavior. Token present: its hash and revision must equal the
/// current snapshot's (a mismatch is a typed `Invalid` "stale page
/// token", never a silent fallback to untokened paging), a requested
/// offset must be absent or equal the token's, and the token's offset
/// is the effective offset.
pub(crate) fn resolve_page_offset(
    page_token: Option<&str>,
    requested: Option<usize>,
    content_hash: u64,
    analysis_revision: u64,
) -> Result<usize> {
    let Some(token) = page_token else {
        return Ok(requested.unwrap_or(0));
    };
    let parts = parse_page_token(token)?;
    if parts.content_hash != content_hash || parts.analysis_revision != analysis_revision {
        return Err(Error::Invalid(format!(
            "stale page token: token binds content_hash {:016x} \
             analysis_revision {:016x}, current snapshot is content_hash {:016x} \
             analysis_revision {analysis_revision:016x}",
            parts.content_hash, parts.analysis_revision, content_hash,
        )));
    }
    if let Some(requested) = requested
        && requested != parts.offset
    {
        return Err(Error::Invalid(format!(
            "page token offset {} does not match requested offset {requested}",
            parts.offset,
        )));
    }
    Ok(parts.offset)
}

/// Wire-facing strings request built by the CLI and MCP transports.
///
/// Every field is optional at the wire: absent values fall back to
/// [`crate::engine::analysis::StringsFilter::default`] when converted with the
/// `From` impl in [`crate::engine::analysis`]. `offset` is a deprecated alias of
/// `start` (warns on stderr); when both are present `start` wins.
#[derive(Debug, Clone, Default)]
pub struct StringsRequest {
    /// Case-sensitive substring, or `regex:`-prefixed expression.
    pub pattern: Option<String>,
    /// Keep strings with at least this many characters.
    pub min_len: Option<usize>,
    /// Keep strings in exactly this section (e.g. `.rdata`).
    pub section: Option<String>,
    /// Show strings in executable memory (hidden by default).
    pub include_code: Option<bool>,
    /// Rows to skip after filtering.
    pub start: Option<usize>,
    /// Deprecated alias of `start` (warns on stderr).
    pub offset: Option<usize>,
    /// Max rows (capped at [`MAX_ROWS`]).
    pub limit: Option<usize>,
}

/// Continuous lowercase hex of `bytes` (two digits per byte, no separators).
///
/// The single hex encoder for byte slices: digests, preview byte strings,
/// and range views all render through here so every hex string in the
/// wire output is byte-identical in form.
#[must_use]
pub fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from_digit(u32::from(*b >> 4), 16).expect("hex digit"));
        out.push(char::from_digit(u32::from(*b & 0x0f), 16).expect("hex digit"));
    }
    out
}

/// Lowercase hex SHA-256 of `bytes` (64 chars, no extra dependency).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_of(&Sha256::digest(bytes))
}

/// Agent-facing project summary; always JSON-serializable (M6 CLI/MCP).
///
/// JSON pairs `entry` with `entry_hex` (`null` on both sides when the
/// container names no entry), `base` with `base_hex` (`null` on both
/// sides in auto mode), and `content_hash` with `content_hash_hex`
/// (exact `0x`-hex; the number can lose precision in f64 JSON clients).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProjectInfo {
    /// Analyzed binary path.
    pub binary: String,
    /// Sidecar DB path.
    pub db_path: String,
    /// Crate version.
    pub version: String,
    /// Wire protocol revision (see `docs/book/src/json-protocol.md`).
    #[serde(default = "default_protocol")]
    pub protocol: u32,
    /// Effective loader mode: `"auto"`, `"raw"`, or `"fat"`.
    #[serde(default = "default_mode")]
    pub mode: String,
    /// Effective raw base address (`None` in auto mode).
    #[serde(default)]
    pub base: Option<u64>,
    /// Architecture string.
    pub arch: String,
    /// Format string.
    pub format: String,
    /// Entry-point address, if known.
    pub entry: Option<u64>,
    /// Hash of the file contents.
    pub content_hash: u64,
    /// File size in bytes.
    pub size: u64,
    /// Whether the format is supported for analysis.
    ///
    /// Always true for successfully opened projects: unsupported formats
    /// fail at open instead of returning a `supported:false` project.
    ///
    /// [`Error::Unsupported`]: crate::error::Error::Unsupported
    #[serde(default = "default_supported")]
    pub supported: bool,
    /// Why `supported` is false, if so.
    #[serde(default)]
    pub reason: Option<String>,
    /// Discovered functions.
    pub functions: usize,
    /// Basic blocks across all functions.
    pub blocks: usize,
    /// Decoded instructions.
    pub insns: usize,
    /// Recorded cross-references.
    pub xrefs: usize,
    /// Extracted strings.
    pub strings: usize,
    /// Stored annotations.
    pub annotations: usize,
    /// Retained diagnostic records (see [`crate::engine::analysis::Diagnostics`]).
    ///
    /// Evidence about where analysis is incomplete, not a completeness
    /// proof: zero retained diagnostics never means complete recovery.
    #[serde(default)]
    pub diagnostics: usize,
    /// Whether discovery produced more diagnostics than the record cap.
    #[serde(default)]
    pub diagnostics_truncated: bool,
    /// Diagnostics omitted by the record cap (zero unless truncated).
    #[serde(default)]
    pub diagnostics_omitted: usize,
    /// Whether indirect-jump resolution produced more inferred edges than
    /// the project cap (see [`crate::engine::analysis::Diagnostics`]).
    #[serde(default)]
    pub inferred_truncated: bool,
    /// Inferred edges omitted by the project cap (zero unless truncated).
    #[serde(default)]
    pub inferred_omitted: usize,
    /// Analysis revision the in-memory result was taken over (see
    /// [`crate::engine::analysis::ANALYSIS_REVISION`]).
    #[serde(default)]
    pub analysis_revision: u64,
    /// Debug-info function rows attached at open (DWARF subprograms and
    /// PDB publics/procedures): zero without debug info.
    #[serde(default)]
    pub debug_funcs: usize,
}

fn default_protocol() -> u32 {
    crate::protocol::WIRE_PROTOCOL
}

fn default_mode() -> String {
    "auto".to_string()
}

impl Serialize for ProjectInfo {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("ProjectInfo", 29)?;
        st.serialize_field("binary", &self.binary)?;
        st.serialize_field("db_path", &self.db_path)?;
        st.serialize_field("version", &self.version)?;
        st.serialize_field("protocol", &self.protocol)?;
        st.serialize_field("mode", &self.mode)?;
        st.serialize_field("base", &self.base)?;
        st.serialize_field("base_hex", &self.base.map(crate::protocol::addr_hex))?;
        st.serialize_field("arch", &self.arch)?;
        st.serialize_field("format", &self.format)?;
        st.serialize_field("entry", &self.entry)?;
        st.serialize_field("entry_hex", &self.entry.map(crate::protocol::addr_hex))?;
        st.serialize_field("content_hash", &self.content_hash)?;
        st.serialize_field(
            "content_hash_hex",
            &crate::protocol::addr_hex(self.content_hash),
        )?;
        st.serialize_field("size", &self.size)?;
        st.serialize_field("supported", &self.supported)?;
        st.serialize_field("reason", &self.reason)?;
        st.serialize_field("functions", &self.functions)?;
        st.serialize_field("blocks", &self.blocks)?;
        st.serialize_field("insns", &self.insns)?;
        st.serialize_field("xrefs", &self.xrefs)?;
        st.serialize_field("strings", &self.strings)?;
        st.serialize_field("annotations", &self.annotations)?;
        st.serialize_field("diagnostics", &self.diagnostics)?;
        st.serialize_field("diagnostics_truncated", &self.diagnostics_truncated)?;
        st.serialize_field("diagnostics_omitted", &self.diagnostics_omitted)?;
        st.serialize_field("inferred_truncated", &self.inferred_truncated)?;
        st.serialize_field("inferred_omitted", &self.inferred_omitted)?;
        st.serialize_field("analysis_revision", &self.analysis_revision)?;
        st.serialize_field("debug_funcs", &self.debug_funcs)?;
        st.end()
    }
}

fn default_supported() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::{MAX_ROWS, clip_limit, hex_of, parse_addr, parse_range_pair, sha256_hex};

    #[test]
    fn clip_limit_caps_at_max_rows() {
        assert_eq!(clip_limit(0), 0);
        assert_eq!(clip_limit(50), 50);
        assert_eq!(clip_limit(MAX_ROWS), MAX_ROWS);
        assert_eq!(clip_limit(MAX_ROWS + 1), MAX_ROWS);
        assert_eq!(clip_limit(usize::MAX), MAX_ROWS);
    }

    #[test]
    fn parse_addr_hex_equals_decimal() {
        assert_eq!(parse_addr("0x402100").expect("hex"), 0x402100);
        assert_eq!(parse_addr("0X402100").expect("upper hex"), 0x402100);
        assert_eq!(
            parse_addr("4202752").expect("decimal"),
            parse_addr("0x402100").expect("hex")
        );
        assert!(parse_addr("zz").is_err());
    }
    #[test]
    fn parse_range_pair_parses_both_bounds_verbatim() {
        assert_eq!(parse_range_pair("0x10", "16").expect("pair"), (16, 16));
        // Reversed bounds are returned as given; interpretation is the caller's.
        assert_eq!(parse_range_pair("0x10", "0x0").expect("pair"), (16, 0));
        assert!(parse_range_pair("zz", "0x10").is_err());
        assert!(parse_range_pair("0x10", "zz").is_err());
    }
    #[test]
    fn hex_of_is_continuous_lowercase() {
        assert_eq!(hex_of(b""), "");
        assert_eq!(hex_of(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(hex_of(b"abc"), "616263");
    }
    #[test]
    fn digest_is_stable_lowercase_hex() {
        let a = sha256_hex(b"abc");
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(a, sha256_hex(b"abc"));
        assert_ne!(a, sha256_hex(b"abd"));
    }
}
