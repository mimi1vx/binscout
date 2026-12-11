#![warn(missing_docs)]
//! binscout core: headless agent-first binary analysis.

pub mod arch;
pub mod decode;
pub mod engine;
pub mod error;
pub mod format;
pub mod mcp;
pub mod project;
pub mod protocol;
pub mod scan;

pub use crate::arch::parse_raw_arch;
pub use crate::engine::analysis::model::{parse_diagnostic_kind, parse_seed_mode, parse_xref_kind};
pub use crate::project::facade::{LoaderOpened, Project, ir_coverage};
pub use crate::project::open::{
    DebugOptions, canonical_import_root, confine_to_import_root, open_mapped,
    open_mapped_loader_only, open_mapped_loader_only_with_import_root,
    open_mapped_with_import_root, parse_raw_options,
};
pub use crate::project::query::rows::{parse_bytes_as, parse_bytes_endian};
pub use crate::protocol::{WIRE_PROTOCOL, addr_hex, addr_pair, opt_addr_pair, parse_addr};

/// Crate version, also served via CLI `--version` and MCP `project_info`.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
