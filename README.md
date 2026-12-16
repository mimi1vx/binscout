# binscout

[![CI](https://github.com/mimi1vx/binscout/actions/workflows/ci.yml/badge.svg)](https://github.com/mimi1vx/binscout/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/mimi1vx/binscout#license)

Headless, agent-first binary analysis. Open a binary (ELF/PE/Mach-O/COFF/LE/raw),
get functions, CFGs, xrefs, strings, symbols, and IR — over a JSON CLI or an
MCP server over stdio. Annotations (renames, comments, type hints) and user
function seeds live in a `redb` sidecar; the binary is never written.

Full docs live in the [book](https://mimi1vx.github.io/binscout/).

## Install

From crates.io:

```sh
cargo install binscout
```

Or from git (latest `master`):

```sh
cargo install --git https://github.com/mimi1vx/binscout
```

Or from source:

```sh
git clone https://github.com/mimi1vx/binscout
cd binscout
cargo install --path .
```

This installs both `binscout` (JSON CLI) and `binscout-mcp` (MCP server).
The optional `yara` feature enables `scan-yara`/`scan_yara`: add
`--features yara` to an install command from crates.io or a checkout.

## Quickstart

```sh
binscout load fw.elf                    # open the binary, cache the analysis snapshot
binscout functions fw.elf --limit 10    # first 10 functions
binscout disasm fw.elf 0x400000 32      # decode 32 bytes at the entry point
binscout annotate fw.elf 0x400000 --rename main   # rename a known function
```

## CLI

Every command prints exactly one JSON value to stdout. Runtime failures print
`{"error": "...", "kind": "..."}` with exit 1, so stdout is always valid JSON.
(Clap usage errors for unknown flags/subcommands still go to stderr with exit 2.)

```sh
binscout [--db PATH] [--raw --arch ARCH --base ADDR [--entry ADDR]] [--fat-arch ARCH] [--pdb PATH] [--debug-file PATH] [--import-root DIR] <command> <binary> [args]
```

`--db` overrides the sidecar DB (default `<binary>.rsdbg.redb`,
appended to the full file name so `foo.exe` and `foo.dll` never share
one). `--raw`
selects explicit raw mapping for firmware/blob workflows (`arch` is one
of `x86_64`, `x86_32`, `aarch64`, `arm32`, `thumb`, `riscv32`, `riscv64`, `mips32`,
`ppc32`, `ppc64`); without it,
container auto-detection applies. `--fat-arch` selects a slice of a
fat Mach-O container (`x86_64`, `x86_32`, `aarch64`, `arm32`, plus
`lipo` aliases like `arm64`, case-insensitive); it is required for fat
inputs and exclusive with `--raw`. `--import-root DIR` (opt-in, default
off) confines every path — binary, `--db`/`--db-a`/`--db-b`, `--pdb`,
`--debug-file`, `annotations-import --input`, `flirt-hints --sigs`,
`scan-yara` rules, and `patch --out` — to canonicalized locations inside
`DIR` (symlink ancestors and `..` escapes fail with kind `invalid`); it
is required before any future shared/HTTP deployment.

| Command | Example | Output |
|---|---|---|
| `load` | `binscout load fw.elf` | project info (`protocol`, `mode`, `arch`, `base`, diagnostic totals, `analysis_revision`, `debug_funcs`); caches the analysis snapshot |
| `functions` | `binscout functions fw.elf --query main --limit 50` | function rows, renames resolved; filter with `--query` (case-insensitive name substring), `--caller`/`--callee` (addresses resolving to call-graph neighbors), `--range LO HI` (inclusive); page with `--offset`/`--limit` under the page envelope (each page carries a `page_token` pinning the next page to the same snapshot; pass `--page-token` to continue on it); rows carry `calls_count` instead of the `calls` target array plus a `noreturn` flag |
| `func` | `binscout func fw.elf 0x400000` | compact metadata: entry, name, block/insn/call counts, discovery `reasons` |
| `blocks` | `binscout blocks fw.elf 0x400000 --limit 50` | block summaries of the containing function, paged under the page envelope |
| `block-insns` | `binscout block-insns fw.elf 0x400000 0x400000` | one block's instructions in address order, paged |
| `diagnostics` | `binscout diagnostics fw.elf --kind decode-failure` | provenance records (unresolved indirect sites, noreturn cuts, decode failures) filtered by `--kind`/`--func`, paged; never writes a sidecar |
| `disasm` | `binscout disasm fw.elf 0x400000 32` | decoded instructions (`addr` = hex or decimal, then byte count); trailing bad bytes report in `error_at`, ranges cap at 1 MiB |
| `cfg` | `binscout cfg fw.elf 0x400000` | block nodes plus `(from, to)` edges; `inferred_edges` holds provenance-marked indirect-jump resolutions (single-slot absolutes in raw mappings and guard-bounded switch tables; same-function targets only) |
| `structure` | `binscout structure fw.elf 0x400000` | approximate control-flow structure: syntactic loops and ifs over the CFG plus the IR lift, with an approximation warning |
| `pseudo` | `binscout pseudo fw.elf 0x400000` | approximate pseudo-C of one function: one lossy C-like line per IR row plus assembled text, with an approximation warning |
| `decompile` | `binscout decompile fw.elf 0x400000` | decompiled C of one function with recovered parameters, locals, and basic types; `status` is `complete`/`partial`/`unsupported` with per-result `warnings`; read-only (serves the `load --decompile` cache when its key matches) |
| `callees` | `binscout callees fw.elf 0x400000 --depth 5` | transitive callees out to `--depth` hops (direct are depth 1), ordered by entry with shortest distance, paged under the page envelope |
| `callers` | `binscout callers fw.elf 0x400000 --depth 5` | transitive callers out to `--depth` hops, ordered by entry with shortest distance, paged under the page envelope |
| `slice` | `binscout slice fw.elf 0x400000 --depth 5` | backward slice of an address: every instruction that can reach it via xref edges (any kind) and intra-function CFG predecessors out to `--depth` hops (direct are depth 1, default 8), ordered by address with shortest distance, paged under the page envelope; unmapped roots are a `NotFound` error |
| `xrefs` | `binscout xrefs fw.elf --to 0x400000 --kind code` | cross-references filtered by `--to`/`--from`/`--kind` (`code`, `data`, `string`, `import`, `inferred-code`), paged with `--offset`/`--limit` under the protocol-1 page envelope (`items`) with an exact `total` and a `page_token` pinning the next page to the same snapshot (pass `--page-token` to continue) |
| `strings` | `binscout strings fw.elf --pattern SAVE --min-len 6 --limit 20` | extracted strings by address; `--pattern` (substring or `regex:` expression), `--min-len`, `--section`, `--include-code` (executable-memory hits hidden by default), `--decode` (`xor:<byte>`, `xor:0x<HEXKEY>` rolling multi-byte key, `add:<byte>`, `rot:<0-7>`, or bare `base64`, read-only in-memory transform with original offsets), `--with-xrefs` (bounded per-row reference lists); paged by `--start`/`--limit` under the page envelope (each page carries a `page_token` pinning the next page to the same snapshot; pass `--page-token` to continue) |
| `stack-strings` | `binscout stack-strings fw.elf --limit 20` | recovered stack-constructed strings with function and address, paged under the page envelope |
| `go-funcs` | `binscout go-funcs fw.elf --limit 20` | Go functions from the `pclntab` table, paged under the page envelope; empty table reads as an empty page |
| `bytes` | `binscout bytes fw.elf 0x400000 --len 32 --as u16` | raw bytes with VA/file provenance plus `bytes_hex` and typed `values` (`u8`/`u16`/`u32`/`u64`/`ptr`/`cstr`/`utf16`); integer views carry the exact `0x`-hex twin `values_hex`; `--as-type ADDR` renders the struct fields of the stored type hint at `ADDR` |
| `symbols` | `binscout symbols fw.elf` | imports, exports, and symbol-table code addresses (`symbols`: one `name`/`address`/`address_hex` row per defined text symbol, locals included, deduplicated by address); Mach-O imports carry the `address` of their `__stubs`/`__auth_stubs` entry (null when unmapped), and each mapped stub seeds its own import-named function |
| `sections` | `binscout sections fw.elf` | section table: name, `vaddr` (flat VA = `IMAGE_BASE + RVA` on PE), in-memory/file sizes, Shannon `entropy`, permissions |
| `ir` | `binscout ir fw.elf 0x400000 32` | P-code-inspired lift of the range (`error_at` on trailing bad bytes, ranges cap at 1 MiB) |
| `ir-coverage` | `binscout ir-coverage x86_64` | machine-readable lift coverage for one arch; with `BINARY ADDR LEN` adds decoded/lifted/unlifted counts from actual lifts |
| `flirt-hints` | `binscout flirt-hints fw.elf --addr 0x400000` | FLIRT-like library hints (read-only): corpus signature matches over each function's leading bytes, paged under the page envelope; suggested names stay hints, querying never writes a sidecar |
| `sig-gen` | `binscout sig-gen fw.elf` | emit a JSON signature document for the binary's named functions (masked leading bytes with `len`/`crc`): the `--sigs` input that `flirt-hints` reads back; read-only, never writes the binary or a sidecar |
| `stats` | `binscout stats fw.elf` | storage stats: binary size, sidecar DB size, analysis counts |
| `headers` | `binscout headers fw.exe` | header metadata: PE timestamp/mitigations/Rich/imphash/PDB/version-info/delay-load/forwarders, ELF interp/needed/RUNPATH/RELRO/NX/PIE/build-id, Mach-O load commands/dylibs/min-OS/codesign/entitlements/UUID, plus `sha256`/`md5`; computed on demand, never persisted |
| `annotate` | `binscout annotate fw.elf 0x400000 --rename main --comment "entry"` | read/write annotation at an address |
| `type-hint` | `binscout type-hint fw.elf 0x400000 --json '{"kind":"struct","name":"Foo","size":8,"fields":[]}'` | read/write the structured struct-layout hint at an address (`--json` stores, empty `--json` clears; `--get` or bare reads `{"addr", "addr_hex", "hint"}`); same any-address, 8 KiB-cap, immediate-persist rules as `comment` |
| `define-func` | `binscout define-func fw.elf 0x401000 [--mode thumb]` | assert "there is code here": store a user function seed and re-analyze so the function materializes; any address accepted, undecodable seeds inert; `--mode arm`/`thumb` selects the 32-bit ARM decode (other arches reject it) |
| `undefine-func` | `binscout undefine-func fw.elf 0x401000` | assert "this isn't a function": exclude the seed and re-analyze; the row is kept as data |
| `search-bytes` | `binscout search-bytes fw.elf "48 8B ??" --range 0x400000 0x401000` | paged `??`-wildcard byte-pattern matches with `--section` (exact name) and half-open `--range LO HI` filters; scans cap at 256 MiB of mapped bytes |
| `crypto-scan` | `binscout crypto-scan fw.elf --name aes-sbox --section .rdata` | paged crypto-constant matches (`addr`, `name`, `file_off`, `section`, `len`, `xrefs_count`) for the static table (AES S-box/T-table, SHA-1/256 round constants, MD5/CRC-32 tables, `expand 32-byte k`, Blowfish P-array, TEA delta, LE/BE word orders); `--name` keeps one constant, `--section` is an exact section-name match |
| `scan-yara` | `binscout scan-yara fw.elf rules.yar --rule ransom_note` | paged YARA hits (`addr`, `rule`, `pattern`, `file_off`, `section`, `len`, containing function); rules come from a local path only and are never fetched; requires building with `--features yara` (without it the command returns `Unsupported`) |
| `annotations-export` | `binscout annotations-export fw.elf` | portable annotation document (revision, SHA-256, size, mapping, sorted rows); read-only |
| `annotations-import` | `binscout annotations-import fw.elf --input doc.json [--overwrite]` | atomically merge a document; returns `rows`/`changed`, default fails on conflicts |
| `diff` | `binscout diff old.elf new.elf [--db-a A.redb --db-b B.redb]` | function-level diff between two binaries (`matched`/`added`/`removed`/`changed` with match reason, each list paged with `--offset`/`--limit`; `--transfer-renames` embeds the side-B rename document for `annotations-import`); both projects open read-only, never creating or modifying a sidecar; the global `--raw` mapping or `--fat-arch` selection (if any) applies to both, with per-side `--db-a`/`--db-b` instead of the global `--db` |
| `diff-func` | `binscout diff-func old.elf new.elf 0x401000 0x401000 [--db-a A.redb --db-b B.redb]` | block- and instruction-level delta between two functions (blocks match by hash then by position, each matched block carries a bounded edit script); addresses snap to their containing entries; read-only like `diff` |
| `patch` | `binscout patch fw.elf 0x400000 --asm "jmp 0x401020" [--out fix.json --format json]` | assemble replacement bytes at one x86 or aarch64 address and export the patch (`va`/`va_hex`, `file_off`, `old_hex`, `new_hex`, `size_ok`); `--asm` takes general-purpose integer Intel syntax on x86 (`;`-separated for multiple instructions, including the legacy `nop`, `ret`, `int3`, `jmp ADDR`, `call ADDR`) or `nop`, `ret`, `brk #IMM`, `b ADDR`, `bl ADDR` on aarch64 (4-aligned, byte count a multiple of 4), `--bytes` takes whitespace-separated hex pairs; `--out` writes a `json`/`ips` patch file that must differ from the binary; never writes the binary or the sidecar |

Paged lists cap at 1024 rows. Addresses accept `0x`-hex or decimal strings.

Annotate without flags reads; `--rename ""` / `--comment ""` clears,
omitting the flag leaves that field alone.
`rename` only accepts known function entries; `comment` accepts any address.

## MCP server

`binscout-mcp` serves 44 tools over stdio (newline-delimited JSON-RPC):
`project_info`, `load`, `functions`, `func`, `blocks`, `block_insns`,
`diagnostics`, `disasm`, `bytes`, `cfg`, `structure`, `pseudo`, `decompile`,
`callees`, `callers`, `slice`, `xrefs`, `strings`, `stack_strings`,
`symbols`, `stats`,
`sections`, `ir`, `ir_coverage`, `flirt_hints`, `sig_gen`, `go_funcs`,
`headers`, `rename`, `annotation`, `comment`, `set_type_hint`,
`get_type_hint`, `define_func`, `undefine_func`, `search_bytes`,
`crypto_scan`, `scan_yara`,
`annotations_export`, `annotations_import`, `diff`, `diff_func`,
`patch`, `batch`. Every binary-taking tool takes `binary` plus optional
`db`, `raw`, `fat_arch`, `pdb`, and `debug_file`; `ir_coverage` takes
`arch` and opens a binary only when a range is given, and
`diff`/`diff_func` take `binary_a`/`binary_b` with `db_a`/`db_b`. Each
returns one JSON document as text; failures are tool errors. `scan_yara`
requires building with `--features yara`. Server-startup confinement is
set by the `BINSSCOUT_IMPORT_ROOT` environment variable (alias
`BINSCOUT_IMPORT_ROOT`), read once when the server starts: every tool
path (binary, `db`, debug inputs, patch `out`, YARA rules, FLIRT sigs)
must then resolve inside that directory or the call fails typed
`invalid`. Unset means today's local-trust behavior; the variable is
required before any future shared/HTTP deployment.

```json
{
  "mcpServers": {
    "binscout": { "command": "/path/to/binscout-mcp" }
  }
}
```

Or run `binscout-mcp setup [--print] [--force] [--client NAME]` to register
the absolute path of the current `binscout-mcp` executable with detected
Claude Code, Claude Desktop, and Cursor configuration under `$HOME` (merge
preserves other servers/settings; a changed existing file is backed up to
`<file>.binscout-backup`; a differing existing `binscout` entry needs
`--force`; `--print` writes nothing).

## Develop

```sh
cargo test          # full suite (unit + CLI/MCP e2e over fixtures)
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo doc --no-deps # warning-free; `#![warn(missing_docs)]` is on
```

## Project database

Analysis snapshots live in a `redb` sidecar next to the binary:
`<binary>.rsdbg.redb` by default, overridden per-invocation with `--db
PATH` (CLI) or the `db` parameter (MCP). `load` writes the snapshot;
`rename`/`comment`/`type-hint`/`define-func`/`undefine-func` persist
immediately, `annotations-import` merges a document, and every other
command only reads. `patch --out` writes a patch file, never the binary
or the sidecar.
`binscout stats <binary>` reports the binary size, the sidecar size
(`db_size`, `0` before the first `load`), and the analysis counts, so the
storage cost of a snapshot stays visible.

The sidecar is a cache: delete it to drop analysis, annotations, and
user seeds, and it is rebuilt on the next `load`. Snapshots are keyed by binary
content, loader mapping (auto versus explicit raw arch/base/entry),
attached debug inputs (`--pdb`/`--debug-file`), user function seeds, and
analysis revision: the same bytes opened under a different mapping
re-analyze rather than reuse layouts, a changed debug input or seed set
re-analyzes, and opening a sidecar holding annotations under an
incompatible mapping fails with a separate-DB error instead of
remapping them. Sidecars from older schema versions rebuild the same
way. Never commit sidecars — keep them out of version control:

```gitignore
*.rsdbg.redb
```

## License

Dual-licensed under either of:

- [MIT](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
