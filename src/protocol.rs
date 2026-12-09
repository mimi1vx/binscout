//! Wire limits shared by the paged CLI commands and MCP tools.
//!
//! One home for the three transport bounds so the [`Page`] envelope,
//! the analysis page helpers, and the MCP `batch` tool cannot drift apart:
//! [`MAX_ROWS`] caps rows per paged query, while [`MAX_BATCH_OPS`] and
//! [`MAX_BATCH_BYTES`] bound the `batch` document an agent must absorb.

use serde::{Deserialize, Serialize};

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    /// Wire revision (see [`crate::WIRE_PROTOCOL`]).
    pub protocol: u32,
    /// Exact row count before paging.
    pub total: usize,
    /// Requested offset, echoed back.
    pub offset: usize,
    /// Effective limit after the [`MAX_ROWS`] clip.
    pub limit: usize,
    /// Offset for the next page, or null when exhausted.
    pub next_offset: Option<usize>,
    /// This page's rows.
    pub items: Vec<T>,
}

/// Wrap `items` in the protocol-1 [`Page`] envelope.
///
/// `limit` is clipped to [`MAX_ROWS`]; `next_offset` uses the effective
/// limit with saturating arithmetic, so extreme offsets cannot wrap.
pub(crate) fn page_envelope<T>(
    total: usize,
    offset: usize,
    limit: usize,
    items: Vec<T>,
) -> Page<T> {
    let effective = limit.min(MAX_ROWS);
    let end = offset.saturating_add(effective);
    let next_offset = if effective == 0 || end >= total {
        None
    } else {
        Some(end)
    };
    Page {
        protocol: crate::WIRE_PROTOCOL,
        total,
        offset,
        limit: effective,
        next_offset,
        items,
    }
}

/// Wire-facing strings request built by the CLI and MCP transports.
///
/// Every field is optional at the wire: absent values fall back to
/// [`crate::analysis::StringsFilter::default`] when converted with the
/// `From` impl in [`crate::analysis`]. `offset` is a deprecated alias of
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
