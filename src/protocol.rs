//! Wire limits shared by the paged CLI commands and MCP tools.
//!
//! One home for the three transport bounds so the [`crate::Page`] envelope,
//! the analysis page helpers, and the MCP `batch` tool cannot drift apart:
//! [`MAX_ROWS`] caps rows per paged query, while [`MAX_BATCH_OPS`] and
//! [`MAX_BATCH_BYTES`] bound the `batch` document an agent must absorb.

/// Cap on rows per paged query.
///
/// Every [`crate::Page`] envelope clips its `limit` to this value and derives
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
