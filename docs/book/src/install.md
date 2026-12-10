# Installation

Requires a Rust toolchain (stable).

From crates.io:

```sh
cargo install binscout
```

From the Git repository (latest `master`):

```sh
cargo install --git https://github.com/mimi1vx/binscout
```

Or from a checkout:

```sh
git clone https://github.com/mimi1vx/binscout
cd binscout
cargo install --path .
```

This installs both `binscout` (JSON CLI) and `binscout-mcp` (MCP server).
The optional `yara` feature enables YARA rule scanning: add `--features
yara` to an install command from crates.io or a checkout. Without it,
`scan-yara` and `scan_yara` return `Unsupported`.

Verify with:

```sh
binscout --help
```
