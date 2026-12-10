# Introduction

binscout is headless, agent-first binary analysis. Open a binary —
ELF, PE, Mach-O, COFF, LE, or flat raw bytes — and get functions, control-flow
graphs, cross-references, strings, symbols, and IR out.

There are two interfaces over the same engine:

- `binscout`, a JSON CLI: every command prints exactly one JSON value to
  stdout.
- `binscout-mcp`, an MCP server over stdio with 43 tools, one per
  capability (plus `blocks`/`block_insns` for bounded inspection,
  `diagnostics`, `callees`/`callers` for transitive reachability,
  `slice` for backward reachability, `structure`/`pseudo` for
  approximate views, `bytes` for the hexdump view with typed values,
  `headers`, `go_funcs`, `search_bytes`, `crypto_scan`, `scan_yara`,
  `ir_coverage`, `flirt_hints`/`sig_gen`, `diff`/`diff_func` for binary
  diffing, `batch` for multi-op calls, and annotation transfer).

Annotations (function renames, free-text comments, type-hint comments)
and user function seeds live in a `redb` sidecar next to the binary. The
analyzed binary is never written.

Start with [Installation](install.md), then the
[CLI reference](cli-reference.md).
