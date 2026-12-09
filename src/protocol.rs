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
