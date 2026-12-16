# JSON protocol

Every command prints exactly one JSON value to stdout and exits 0.
A runtime failure prints a single `{"error": "...", "kind": "..."}`
value and exits 1, so stdout is always valid JSON. (Clap usage errors
for unknown flags/subcommands still go to stderr with exit 2.) `kind`
is the machine-readable [`Error`](https://docs.rs/binscout) discriminant
(`not_found`, `invalid`, `limit`, `unsupported`, `storage`, `io`):
branch on it instead of parsing `error`, which keeps the human message
unchanged.

Real example — opening the repo's `tests/fixtures/raw-x64.bin`:

```sh
$ binscout load tests/fixtures/raw-x64.bin --db /tmp/blob.redb
{"analysis_revision":…,"annotations":0,"arch":"x86_64","base":null,"base_hex":null,"binary":"tests/fixtures/raw-x64.bin","blocks":1,"content_hash":3978597713856454298,"content_hash_hex":"0x3736d18a8e985e9a","db_path":"/tmp/blob.redb","debug_funcs":0,"diagnostics":0,"diagnostics_omitted":0,"diagnostics_truncated":false,"entry":null,"entry_hex":null,"format":"raw","functions":1,"inferred_omitted":0,"inferred_truncated":false,"insns":3,"mode":"auto","protocol":1,"reason":null,"size":3,"strings":0,"supported":true,"version":"0.10.1","xrefs":0}
```

`content_hash_hex` is the exact `0x`-hex twin of `content_hash`
(for f64-precision clients); both appear on `project_info` and
`stats` alongside `content_sha256` on `stats`. `stats` also carries
`annotations_dropped` and `stale_warning`: annotations from an
unrelated sidecar lineage are dropped on open, and `stats` names
that lineage instead of silently carrying foreign renames.

`mode` is `"auto"` or `"raw"`; `base`/`base_hex` are null in auto
mode. `protocol` is the wire revision below; `analysis_revision` is
the build-derived engine revision that produced the snapshot, elided as …
in these examples because it changes with the engine sources.
`diagnostics` counts
retained provenance records (`diagnostics_truncated` plus
`diagnostics_omitted` when the 100,000-record cap drops rows);
`inferred_truncated`/`inferred_omitted` do the same for the
indirect-jump resolver's edge budget.

## Stability guarantees

These stability guarantees hold across wire revisions:

- One JSON value on CLI stdout per command. Runtime failure:
  `{"error": "...", "kind": "..."}` on stdout, exit 1 (the `kind`
  values are frozen below; new variants only add rows). Clap usage
  errors (unknown flags/subcommands, unparsable numbers): stderr,
  exit 2.
- The analyzed binary is never written. The only writes are the
  `redb` sidecar (default `<binary>.rsdbg.redb`, overridable with global
  `--db PATH` on the CLI or the `db` parameter on MCP tools) and an
  explicit `patch --out` patch file. `load`
  opens and saves a snapshot; every other read command opens without
  saving and never creates a sidecar; `rename`/`comment`/`type-hint`
  persist immediately, as do `define-func`/`undefine-func` (which
  re-analyze first so derived rows match the stored seeds) and
  `annotations-import`; `load --decompile` additionally fills the
  sidecar's `decompiled` cache table. Failed validations
  never write.
- MCP tools return one JSON document as text per call; failures are
  tool errors, never silent empty results. Calls on the same binary or
  sidecar serialize behind a per-entry lock and a per-sidecar handle
  mutex (`redb` allows a single open handle per file per process); calls
  on different binaries proceed concurrently.
  The `batch` tool is the exception that proves the rule: it still
  returns one document, but per-op failures are `{"error"}` elements of
  its `results` array (same message text the single tool would report)
  while only envelope misuse stays a tool error. See
  [MCP tools](mcp-tools.md).

## Addresses

Address inputs accept `0x`-prefixed hex (`0x401000`, case-insensitive
prefix) or plain decimal (`4198400`); surrounding whitespace is trimmed.
Anything else is an `Invalid` error.

Address outputs pair every integer field with its canonical `0x`-hex
twin: `addr`/`addr_hex`, `entry`/`entry_hex`, `from`/`from_hex`,
`vaddr`/`vaddr_hex`, and so on. The hex form is lowercase with no
leading zeros (`0x401000`, `0x0` for zero). The integer keeps numeric
range queries working; the string keeps joins unambiguous. Optional
addresses stay null on both sides instead of inventing an address.

## Three versions

- Crate `version` (e.g. `"0.10.1"`): the shipped software, also served
  via CLI `--version` and `project_info`.
- Wire `protocol` (integer, currently `1`): the JSON shape contract
  defined on this page. It appears in `project_info`, `stats`, and
  every page envelope. Additive fields do not bump it; any shape
  change or removal does.
- Sidecar schema: an internal storage detail recorded in the sidecar
  `meta` table only. It never appears on the wire and evolves
  independently of both versions above.

## Page envelope

New and revised paged queries share one envelope:

```json
{"protocol": 1, "total": 0, "offset": 0, "limit": 50, "next_offset": null, "items": []}
```

| Field | Type | Meaning |
|---|---|---|
| `protocol` | integer | Wire revision (see above). |
| `total` | integer | Exact count of filter-matched rows **before** paging. |
| `offset` | integer | Requested offset, echoed back. |
| `limit` | integer | **Effective** limit: the requested limit clipped to the 1024-row cap. |
| `next_offset` | integer or null | Offset for the next page, or null when there is none. |
| `page_token` | string (pinned surfaces only) | Token continuing this page sequence on the same snapshot; absent on every other paged surface. See below. |
| `items` | array | This page's rows, in deterministic address order. |

Rules:

- Filtering happens before paging, so `offset`/`limit` apply to dense
  matching rows and `total` is the filtered count.
- Rows order by primary address ascending: functions by entry, blocks
  by start, instructions by address, byte-search matches by virtual
  address, diagnostics by (`kind`, `addr`).
- `next_offset` is null when the page is exhausted
  (`offset + limit >= total`) or when the effective limit is zero;
  otherwise it is `offset + limit` using the **effective** limit.
- A clipped request reports the clipped `limit`, so `next_offset`
  arithmetic stays consistent (`--limit 5000` returns `"limit": 1024`).
- An offset past the end is not an error: it returns the echoed
  `offset`, `items: []`, and `next_offset: null` with the exact `total`.
- A zero limit returns the exact `total`, `items: []`, and
  `next_offset: null`. Pattern/filter validation still applies, so a
  zero-limit request with an invalid filter errors rather than
  returning an empty page.
- The pinned surfaces (`functions`, `strings`, `xrefs`) additionally
  carry `page_token` on every page:
  `v1:<content_hash_hex>:<analysis_revision_hex>:<offset>`, where the
  offset is the next page's offset (the current offset on an
  exhausted final page). Pass it back as `--page-token` (CLI) or
  `page_token` (MCP tool or `batch` op) to continue the sequence on
  the same snapshot identity — a token minted by another binary or
  revision, or a malformed token, is an `Invalid` error. `offset`
  (or `start`/`--offset` on `strings`), if given alongside a token,
  must repeat the token's offset. Plain offset paging keeps working
  without a token; the field is absent on every other paged surface.

Empty page — a query with no matches (`diagnostics` on a clean
analysis):

```json
{"protocol": 1, "total": 0, "offset": 0, "limit": 50, "next_offset": null, "items": []}
```

Zero limit — the count is exact but no rows come back (`blocks` on a
3-block function with `--limit 0`):

```json
{"protocol": 1, "total": 3, "offset": 0, "limit": 0, "next_offset": null, "items": []}
```

Clipped limit — `--limit 5000` on 2500 byte-search matches caps at
1024 rows (first row shown, remainder omitted here):

```json
{"protocol": 1, "total": 2500, "offset": 0, "limit": 1024, "next_offset": 1024, "items": [
  {"addr": 4198400, "addr_hex": "0x401000", "file_off": 4096, "section": ".text", "len": 3}
]}
```

Final page — the last row of 3 (`--offset 2 --limit 50`;
`2 + 50 >= 3`, so `next_offset` is null):

```json
{"protocol": 1, "total": 3, "offset": 2, "limit": 50, "next_offset": null, "items": [
  {"id": "block@0x401000+0x401020", "start": 4198432, "start_hex": "0x401020", "end": 4198440, "end_hex": "0x401028", "insns": 4, "succs": [4198440]}
]}
```

## Breaking-change boundary (protocol 1)

Intentional breaking changes, each with migration notes:

- `func` returns compact metadata instead of the full
  block-with-instructions dump (before/after below). Use `blocks` plus
  `block_insns` for bounded inspection; `cfg` remains the explicit
  full-graph export and can still be large.
- Paged queries (`functions`, `strings`, `stack_strings`,
  `go_funcs`, `xrefs`, `blocks`, `block_insns`, `diagnostics`,
  `search-bytes`, `crypto-scan`, `scan-yara`, `callees`, `callers`,
  `slice`, `flirt_hints`)
  use the envelope above.
- `project_info` and `stats` gain additive fields only (`protocol`,
  mapping identity, diagnostic totals, `content_hash_hex` alongside
  `content_hash`); no existing field changes.

Before — `func` today embeds every instruction of every block:

```json
{"id": "func@0x401000", "entry": 4198400, "entry_hex": "0x401000",
 "containing_entry": 4198400, "containing_entry_hex": "0x401000",
 "name": "main",
 "blocks": [{"id": "block@0x401000+0x401000", "start": 4198400, "start_hex": "0x401000",
              "end": 4198403, "end_hex": "0x401003",
              "insns": [/* every decoded instruction */], "succs": []}],
 "edges": [], "calls": [4198400]}
```

After — `func` is a bounded summary. `blocks`/`insns` are counts,
`calls` is a count (not the unbounded target array),
`inferred_edges` counts provenance-marked indirect-jump resolutions in
that function, and `reasons` is the sorted, deduplicated discovery
vocabulary (`entry`, `export`, `symbol`, `direct-call`, `prologue`,
`debug` — DWARF/PDB rows, see below — `user` for agent-defined seeds,
see `define-func` below; `pdata`, `tls-callback`, `init-array`,
`function-starts`, and `pointer` cover the remaining table-derived and
opt-in seed sources).
The redundant `containing_entry` twin is dropped; any interior address
still snaps to the canonical `entry`:

```json
{"id": "func@0x401000", "entry": 4198400, "entry_hex": "0x401000",
 "name": "main", "blocks": 1, "insns": 3, "calls": 0,
 "inferred_edges": 0, "reasons": ["entry"], "noreturn": false}
```

Function rows (the `functions` list, `func` detail, and
`func-meta`) carry an additive `noreturn`
bool: true when no path from the entry reaches a return. Calls to
known-noreturn imports (`exit`, `abort`, `ExitProcess`, and similar)
cut the fall-through CFG edge and record a `noreturn-cut` diagnostic;
wrappers around them propagate to a bounded fixpoint.

Explicitly unchanged in this contract (no style churn): the
`functions` list pages under the envelope with `--offset`/`--limit`
(`--envelope`/`envelope` are accepted but ignored, compact
`calls_count` rows, and a pinned `page_token`, see
[Page envelope](#page-envelope) and [migration](migration.md)); `xrefs` pages
under the envelope with `items` (rows gain the additive `from_func`/
`from_func_hex`/`from_func_name`/`to_name`/`to_string` context fields,
no existing field changes); the `strings` list pages under the
envelope with `--start`/`--limit` (`--offset` stays a deprecated
alias that warns on stderr; `--envelope`/`envelope` are accepted but
ignored; `--with-xrefs` adds the bounded per-row `xrefs` reference list, omitted
without the flag);
`symbols` exports keep their shape while imports carry additive
`address`/`address_hex` (the call pointer: the Mach-O `__stubs` entry,
the PE IAT slot, the ELF GOT slot named by `.rela.plt`/`.rel.plt`
`R_*_JUMP_SLOT` relocations; null when unmapped), `disasm`/`block-insns`
rows carry an additive `import` name when the instruction calls through an
import slot or stub plus the additive `target_name`/`comment`/`string`
listing annotations (target display name with a `func@0x...` fallback
for code targets, the annotation at the row address, and the referenced
string preview), and `pseudo` lines carry the same additive `import`
name plus the same `target_name`/`comment`/`string` fields, with callee
names and string literals rendered into the line text; `xrefs` gains the additive `import` kind for call sites through
an import slot or stub (alongside the retained `data`/`code` rows); a third additive array, `symbols`, carries one
`name`/`address`/`address_hex` row per defined text symbol from the
object symbol tables (locals included, deduplicated by address, Thumb
bit cleared on ARM). Symbol addresses seed analysis as
`symbol`-reasoned functions; per-address naming resolves export >
debug > symbol > stub import, with annotation renames winning over all
four at display time. Debug-info rows (DWARF `DW_TAG_subprogram` from
embedded sections or `--debug-file`, PDB publics/procedures from
`--pdb`) seed `debug`-reasoned functions with exact names and optional
ends; `project_info`/`stats` report their count as `debug_funcs`. `sections`, `disasm`/`ir` with `error_at` and the 1 MiB
range cap; `cfg` node/edge shape (plus the additive `query_addr` echo of
the requested address on `cfg`/`structure`/`pseudo`); `annotate` read/write semantics
(`rename` only on known function entries, `comment` on any address,
empty string clears, 8 KiB text cap); all exit codes and error
channels. The 0.9.0 alignment of the grandfathered list shapes
shipped at `protocol` 1: same envelope, additive rows, no bump.

## Query contracts

`B` is the binary path; every binary-taking operation also accepts the
common `--db PATH` / `db` sidecar override and the raw-mapping options.

### Raw mapping

Opt-in firmware/raw workflow. CLI global flags (like `--db`):

```sh
binscout [--db PATH] [--raw --arch ARCH --base ADDR [--entry ADDR]] [--fat-arch ARCH] <command> B [...]
```

MCP: optional `raw: {"arch": ..., "base": ..., "entry"?}` object on
every binary-taking tool. `arch` is one of `x86_64`, `x86_32`,
`aarch64`, `arm32`, `thumb`, `riscv32`, `riscv64`, `mips32`, `ppc32`, `ppc64`; `base`/`entry` parse as addresses.
`arch` and `base` are required in raw mode; raw-only options without
`--raw`/`raw` are errors, as are unknown arches, unmapped or
misaligned entries, and base-plus-length overflow. Without raw mode,
auto-detection and the raw x86-64-at-0 fallback are unchanged.
Explicit raw mode never falls back to another mode on failure.
`project_info` reports the effective mapping: `mode` (`"auto"` or
`"raw"`) plus `base`/`base_hex` (null in auto mode); `arch`,
`format`, and `entry`/`entry_hex` keep their current fields.

```sh
$ binscout --raw --arch x86_64 --base 0x400000 load tests/fixtures/raw-x64.bin --db /tmp/raw.redb
{"analysis_revision":…,"annotations":0,"arch":"x86_64","base":4194304,"base_hex":"0x400000","binary":"tests/fixtures/raw-x64.bin","blocks":1,"content_hash":3978597713856454298,"content_hash_hex":"0x3736d18a8e985e9a","db_path":"/tmp/raw.redb","debug_funcs":0,"diagnostics":0,"diagnostics_omitted":0,"diagnostics_truncated":false,"entry":null,"entry_hex":null,"format":"raw","functions":1,"inferred_omitted":0,"inferred_truncated":false,"insns":3,"mode":"raw","protocol":1,"reason":null,"size":3,"strings":0,"supported":true,"version":"0.10.1","xrefs":0}
```

Same bytes under a different mapping never reuse cached layouts: the
open re-analyzes. A sidecar holding annotations opened under an
incompatible mapping fails with a separate-DB error instead of
remapping them (see [CLI reference](cli-reference.md)).

Fat Mach-O containers need `--fat-arch ARCH` (CLI) or `fat_arch`
(MCP, on every binary-taking tool): `x86_64`, `x86_32`, `aarch64`,
`arm32`, plus `lipo` aliases like `arm64`, case-insensitive.
Without it a fat input errors listing the available archs; `--raw`
and `--fat-arch` are exclusive. Supplying `--fat-arch`/`fat_arch`
for thin (non-fat) input is an `Invalid` error, never silently
ignored. Slice spellings canonicalize (`arm64` ≡ `aarch64`,
`x86-64` ≡ `x86_64`, case-insensitive), so either spelling shares
one snapshot. `project_info` reports `mode`
`"fat"` with a null base, and slices never share snapshots.

### `blocks` / `block_insns`

```sh
binscout blocks B ADDR [--offset N] [--limit N]
binscout block-insns B ADDR BLOCK [--offset N] [--limit N]
```

MCP tools `blocks` (`binary`, `db`?, `raw`?, `addr`, `offset?`,
`limit?`) and `block_insns` (plus `block`: the block start address).
`ADDR` snaps to its containing function (`NotFound` when in no
function); `BLOCK` must be a block start belonging to that function
(`NotFound` otherwise). `blocks` pages `BlockSummary` rows
(`id`, `start`/`start_hex`, `end`/`end_hex`, `insns` count, `succs`)
by start; `block_insns` pages that block's instructions in address
order. Both use the page envelope; per-page work scales with the
page, never with whole-function size. Every instruction row carries
the render-time listing annotations (never stored, omitted when
absent): `target_name` (branch target's display name, else the data
target's; rename wins over symbol-table and import names, code targets
fall back to `func@0x...`), `comment` (the annotation at the row
address), and `string` (the referenced string preview, escaped and
clipped to 64 characters). An `adrp` pair split by a page boundary
resolves from the page's own rows only.

### `callees` / `callers`

```sh
binscout callees B ADDR [--depth N] [--offset N] [--limit N]
binscout callers B ADDR [--depth N] [--offset N] [--limit N]
```

MCP tools `callees`/`callers` (`binary`, `db`?, `raw`?, `addr`,
`depth?`, `offset?`, `limit?`). `ADDR` snaps to its containing
function (`NotFound` when in no function); `depth` bounds the walk to
that many call edges (direct neighbors are depth 1, zero yields an
empty page, past the 64-hop cap is an `Invalid` error). Items order by
entry with the shortest distance in `depth` plus the rename-resolved
`name` and the `entry`/`entry_hex` twins, paged under the envelope;
querying never writes a sidecar.

### `slice`

```sh
binscout slice B ADDR [--depth N] [--offset N] [--limit N]
```

MCP tool `slice` (`binary`, `db`?, `raw`?, `addr`, `depth?`,
`offset?`, `limit?`). Any mapped address is a valid
root (data/string targets lie in no function, which is still a valid
root, not an error); unmapped roots are a `NotFound` error. `depth`
bounds the reverse walk over xref edges of every kind plus
intra-function CFG predecessors to that many hops (direct
predecessors are depth 1, zero yields an empty page, past the 64-hop
cap is an `Invalid` error); it defaults to 8 when omitted.
Items order by address with the shortest distance in `depth`, each
carrying `addr`/`addr_hex`, the containing function (`func`/`func_hex`,
null when in no function) plus its rename-resolved `name`, paged under
the envelope; querying never writes a sidecar.

### `structure`

```sh
binscout structure B ADDR
```

MCP tool `structure` (`binary`, `db`?, `raw`?, `addr`). `ADDR` snaps to
its containing function (`NotFound` when in no function). The result
carries `entry`/`entry_hex` plus `structure`: syntactic `loops`
(back-edge targets as `header`/`header_hex` with sorted `latches`) and
`ifs` (two-successor `CBranch` sites with `cond` and taken/fallthrough
`then_target`/`else_target` twins) with a top-level `warning`
(`approximate ...; not a decompiler`). Loops are direct-CFG back edges
found by one deterministic DFS; ifs need a `CBranch` lift plus exactly
two direct successors; inferred edges never participate.
Read-only: querying never writes a sidecar.

### `pseudo`

```sh
binscout pseudo B ADDR
```

MCP tool `pseudo` (`binary`, `db`?, `raw`?, `addr`). `ADDR` snaps to
its containing function (`NotFound` when in no function). The result
carries `entry`/`entry_hex` plus `pseudo`: one lossy C-like `lines` row
per IR lift (`addr`/`addr_hex`, `text`, propagated `warning`) and the
assembled `text` (`{addr:#x}: {text}` rows) with a top-level `warning`
(`approximate ...; not a decompiler`). Data operations keep operand
strings verbatim inside assignments or `OP(args)` calls; control renders
as `goto`/`if`/`call`/`return` over direct targets (indirect sites keep
operands, except indirect calls through a known import, which render
under the import name). Direct call/branch targets render under their
display name (`call strcpy();`, rename wins over symbol-table and
import names, code targets fall back to `func@0x...`); data references
append their string preview as `// "..."` and annotations append as
`// ...`. Lines also carry the additive `target_name`/`comment`/
`string` fields (omitted when absent). Read-only: querying never writes
a sidecar.

### `decompile`

```sh
binscout decompile B ADDR
```

MCP tool `decompile` (`binary`, `db`?, `raw`?, `addr`), also a `batch`
op. `ADDR` snaps to its containing function (`NotFound` when in no
function; unparsable addresses are `Invalid`). See
[Decompiler](decompiler.md) for the pipeline, statuses, coverage
limits, and cache. The result carries `entry`/`entry_hex`,
`containing_entry`/`containing_entry_hex`, and
`query_addr`/`query_addr_hex` twins, a top-level `cached` bool, and
the `decompile` object: `entry` (integer, no hex twin inside the
object), `arch`, `conv` (the calling convention — `"SysV64"`,
`"Win64"`, `"Cdecl32"`, `"Aapcs64"`, or `{"Stdcall32": {"pop": <n>}}`
with the callee-cleaned byte count — or null), `status`
(`complete`/`partial`/`unsupported`), `signature` (the first line's
text, empty when there are no lines), `lines` (each `addr`/`addr_hex`
— null for braces and declarations — `indent`, and `text` with names
resolved at render time), `warnings`, and `text` (the lines joined
with four spaces per indent level). An unsupported architecture is a
normal result with `status` `unsupported` and empty `text`, not an
error. Read-only: querying never writes a sidecar. `load --decompile`
(CLI) / `load` with `decompile: true` (MCP) is the only command that
fills the cache; it adds a `decompile` summary (`functions`,
`written`, `complete`, `partial`, `unsupported`) to the `load`
result.

### `diagnostics`

```sh
binscout diagnostics B [--kind KIND] [--func ADDR] [--offset N] [--limit N]
```

MCP tool `diagnostics` (`binary`, `db`?, `raw`?, `kind?`, `func?`,
`offset?`, `limit?`). `kind` is one of `unresolved-indirect-jump`,
`unresolved-indirect-call`, `noreturn-cut`, `decode-failure`; anything else is an
`Invalid` error. `func` snaps to its containing function and keeps
only that function's sites (`NotFound` when in no function). Items
order by (`kind`, `addr`); each row carries `kind`, `addr`/`addr_hex`,
and the containing function entry (or null) plus kind-specific
detail. Filtering precedes pagination under the page envelope, and
querying never writes a sidecar. Compact `func` rows carry the
`reasons` set; `project_info`/`stats` gain `diagnostics` (retained
record count), `diagnostics_truncated` (bool),
`diagnostics_omitted` (rows dropped at the record cap), and
`analysis_revision`. Zero retained diagnostics is not proof of
complete recovery.

### `flirt-hints`

```sh
binscout flirt-hints B [--addr ADDR] [--sigs SIGS] [--offset N] [--limit N]
```

MCP tool `flirt_hints` (`binary`, `db`?, `raw`?, `addr`?, `sigs`?,
`offset?`, `limit?`). Each row pairs a function entry (`entry`/`entry_hex`) with
the matched corpus `signature` id, its `suggested_name`, and the
`reason` that keeps the row a hint rather than an identity. `addr`
snaps to its containing function and keeps only that function's hints
(`NotFound` when in no function). `sigs` adds a user signature file:
our JSON document (as emitted by `sig-gen`, validated: `len`/`crc`
must agree, patterns cap at the 32-byte match window, unset arch means
any-x86) or an IDA `.pat` file (by extension; head bytes and primary
name only, crc/references/tail ignored). Suggested names are never applied:
renaming stays an explicit `rename`/`annotate` write. Querying never
writes a sidecar.

### `sig-gen`

```sh
binscout sig-gen B
```

MCP tool `sig_gen` (`binary`, `db`?, `raw`?). Emits the JSON signature
document for the binary's named functions (`{"version": 1,
"signatures": [{"name", "arch", "bytes", "len", "crc"}]}`): masked
leading bytes (`??` where a call/jump displacement or a mapped-memory
data address varies per build), the rename-resolved name, and the
`len`/`crc` integrity pair that `--sigs` revalidates. Unnamed,
too-short, or all-masked functions are skipped; identical shapes keep
only the lowest entry's name. Read-only: never writes the binary or
the sidecar.

### `go-funcs`

```sh
binscout go-funcs B [--offset N] [--limit N]
```

MCP tool `go_funcs` (`binary`, `db`?, `raw`?, `offset?`,
`limit?`). Recovers Go functions from the `pclntab` table (`f0`/`f1`/`fa`/`fb` magics for Go 1.18+ back
to 1.2, little-endian): linker names plus exact entry/end ranges from
`functab`/`funcnametab`, in functab order, paged under the envelope.
Prefers the `.gopclntab` section and otherwise scans readable segments
for the magic, so stripped (section-less) binaries still resolve; 1.18+ PCs anchor at
the `.text` VA (or the lowest executable segment). No located
table reads as an empty `items` page, not a bare `[]`; a located-but-corrupt table (or a big-endian table)
errors. Read-only: never writes the binary or the sidecar.

### `ir-coverage`

```sh
binscout ir-coverage ARCH [B ADDR LEN]
```

MCP tool `ir_coverage` (`arch`, `binary`?, `db`?, `addr`?, `len`?):
no binary is opened unless a range is given, and a range requires all
of `binary`/`addr`/`len`. The response names the `arch`, the
implemented opcode families, the explicitly partial mappings, and the
limitations (operand strings, flags, stack/calling-convention
effects, no SSA/PHI production); unknown mnemonics stay a `NOP` with
a warning, distinguishable from a genuine `NOP`. With a range, it
adds per-range `decoded`/`lifted`/`unlifted` counts from actual lift
results plus a bounded mnemonic summary. (`ARCH` is positional on the
CLI because `--arch` is the global raw-mapping flag.)

### `xrefs`

```sh
binscout xrefs B [--to ADDR] [--from ADDR] [--kind KIND] [--offset N] [--limit N] [--page-token TOKEN]
```

MCP tool `xrefs` (`binary`, `db`?, `raw`?, `to`?, `from`?, `kind?`,
`offset?`, `limit?`, `page_token?`). `kind` is one of `code`, `data`, `string`,
`import`, `inferred-code` (case-insensitive); anything else is an
`Invalid` error. Filtering precedes pagination under the page
envelope with `items`; an offset past the end is a normal
empty page. Pass a previous page's `page_token` to continue on the
same snapshot (stale tokens are `Invalid`; `offset`, if given, must
repeat the token's). Every row carries the stored triple (`from`/`from_hex`,
`to`/`to_hex`, `kind`) plus additive listing context, so agents skip
the follow-up lookups: `from_func`/`from_func_hex` (the entry of the
function containing `from`, null when in no function) with its
rename-resolved `from_func_name`, `to_name` (the rename-resolved
display name of the target: function or import; code targets fall back
to `func@0x...`, unresolvable data targets stay null), and `to_string`
(the truncated string preview, only for `string`-kind rows). The
context builds once per call and rows reuse the sorted xref storage
plus binary searches, so per-page work scales with the page.

```sh
$ binscout xrefs tests/fixtures/pe32-basic.exe --to 0x402100 --kind string --limit 2 --db /tmp/p.redb
{"items":[{"from":4198403,"from_func":4198400,"from_func_hex":"0x401000","from_func_name":"basic_entry","from_hex":"0x401003","kind":"String","to":4202752,"to_hex":"0x402100","to_name":null,"to_string":"SAVE%d.GAM is invalid"},{"from":4198408,"from_func":4198400,"from_func_hex":"0x401000","from_func_name":"basic_entry","from_hex":"0x401008","kind":"String","to":4202752,"to_hex":"0x402100","to_name":null,"to_string":"SAVE%d.GAM is invalid"}],"limit":2,"next_offset":null,"offset":0,"page_token":"v1:55ce74416b68b9fd:f88bb313247a362a:0","protocol":1,"total":2}
```

### `strings`

```sh
binscout strings B [--pattern P] [--min-len N] [--section S] [--include-code] [--with-xrefs] [--decode SPEC] [--start N] [--offset N] [--limit N] [--page-token TOKEN]
```

MCP tool `strings` (`binary`, `db`?, `raw`?, `pattern`?, `min_len`?,
`section`?, `include_code`?, `decode`?, `with_xrefs`?, `start`?,
`offset`?, `limit`?, `page_token`?). Rows page under the envelope
with an exact `total`.
`--offset` is a deprecated alias of `--start` (warns on stderr).
Pages carry `page_token` (see [Page envelope](#page-envelope));
pass `--page-token`/`page_token` to continue on the same snapshot,
with `--start`/`--offset`, if given, repeating the token's offset.
Without `--with-xrefs` rows are the string hits
(`offset`, `vaddr`/`vaddr_hex`, `encoding`, `value`, `section`,
`executable`); with it, every row additionally carries `xrefs`: the
instructions referring to that string's start, each with
`from`/`from_hex`, `kind`, and the containing function
(`from_func`/`from_func_hex` plus its rename-resolved
`from_func_name`). The list is the same rows
`xrefs --to <vaddr> --kind string` reports, capped at 64 refs per row
in `(from, kind)` order, so one call replaces the `strings` then
`xrefs --to --kind string` round-trip. `--decode` and `--with-xrefs`
compose: decoded hits keep their original offsets, and references
resolve against the original xref set at the same addresses.

### `search-bytes`

```sh
binscout search-bytes B PATTERN [--section S] [--range LO HI] [--offset N] [--limit N]
```

MCP tool `search_bytes` (`binary`, `db`?, `raw`?, `pattern`,
`section`?, `range_lo`?, `range_hi`?, `range_start`?, `range_end`?,
`offset?`, `limit?`). `range_lo`/`range_hi` bound the inclusive
`[lo, hi]` range; `range_start`/`range_end` bound the half-open
`[lo, hi)` range. Give exactly one pair per call: mixing the pairs is
an error, and each pair must be given together. `functions` offers
the same two spellings with the same inclusive/half-open meanings,
over entries rather than match addresses; see [migration](migration.md).
`PATTERN` is a positional whitespace-separated full-byte token
string, each two hex digits (case-insensitive) or a `??` wildcard
(e.g. `48 8B ?? ??`). Empty, all-wildcard, odd-length, non-hex, or
over-4096-byte patterns are `Invalid` errors. `--range` is half-open
`[LO, HI)` over virtual addresses (unlike the inclusive `--range` on
`functions`); `--section` is an exact section-name match. Matches
report `addr` / `addr_hex`, `file_off` (null when unavailable),
`section` (null when unmapped to a named section), and match `len`,
ordered by virtual address with overlapping matches included. Gaps
between mappings are never bridged, virtual BSS is never
materialized, and scans past 256 MiB of unique file-backed mapped
bytes fail with `Limit` instead of truncating silently. Results page
under the envelope (capped at 1024 rows); the exact `total` may
require a full bounded scan.

```sh
$ binscout search-bytes fw.bin 90 --range 0x0 0x2
{"items":[{"addr":0,"addr_hex":"0x0","file_off":0,"len":1,"section":null},{"addr":1,"addr_hex":"0x1","file_off":1,"len":1,"section":null}],"limit":50,"next_offset":null,"offset":0,"protocol":1,"total":2}
```

### `crypto-scan`

```sh
binscout crypto-scan B [--name NAME] [--section S] [--offset N] [--limit N]
```

MCP tool `crypto_scan` (`binary`, `db`?, `raw`?, `name`?, `section`?,
`offset`?, `limit`?). Scans mapped file bytes for the static table of
crypto constants (AES S-box/T-table, SHA-1/256 round constants,
MD5/CRC-32 tables, ChaCha `expand 32-byte k`, Blowfish P-array, TEA
delta, and LE/BE word orders). `name` keeps one table entry
(`NotFound` when it names none); `section` is an exact file-backed
section-name match. Rows order by (`addr`, `name`) under the protocol-1
page envelope, each carrying `addr`/`addr_hex`, `name`, `file_off`,
`section`, `len` (the matching table prefix), and `xrefs_count` (all
xref kinds to `addr`; unreferenced short rows such as `tea-delta` read
as indicative only). Querying never writes a sidecar.

### `scan-yara`

```sh
binscout scan-yara B RULES [--rule RULE] [--section S] [--offset N] [--limit N]
```

MCP tool `scan_yara` (`binary`, `db`?, `raw`?, `rules`, `rule`?,
`section`?, `offset`?, `limit`?). Compiles a local YARA rules file
(never fetched, capped at 1 MiB) and scans each mapped segment's
file-backed bytes separately, so gaps, BSS, and overlapping views never
bridge or double-report. `rule` keeps one rule identifier (`NotFound`
when it matches none); `section` keeps matches whose start lies in that
file-backed section. Hits deduplicate by (`addr`, `rule`, `pattern`)
and page under the envelope ordered by the same tuple, each carrying
`rule`, `pattern`, `addr`/`addr_hex`, `file_off`, `section`, `len`, and
the containing function (`func`/`func_hex` plus its rename-resolved
`func_name`). Total hits cap at 100,000 (`Limit`, not truncation).
Missing or oversized rules files are `NotFound`/`Limit`; malformed
rules are `Invalid`. The scanner requires the `yara` cargo feature:
without it the command and tool return `Unsupported` and no `yara-x`
code is linked.

### `bytes`

```sh
binscout bytes B ADDR --len N [--as VIEW] [--endian le|be] [--as-type ADDR]
```

MCP tool `bytes` (`binary`, `db`?, `raw`?, `addr`, `len`, `as`?,
`endian?`, `as_type`?). Reads `len` bytes at `addr` with the same 1 MiB range cap
as `disasm`/`ir` (empty and over-cap ranges error; unmapped ranges
are `NotFound`): BSS/zero-fill tails read as zeros. `as` selects the
typed `values` decoding (`u8` default; `u16`, `u32`, `u64`, `ptr`
for pointer-width integers, `cstr` for one NUL-terminated lossy UTF-8
string, `utf16` for one NUL-terminated lossy UTF-16 string);
`endian` (`le` default, `be`) orders multi-byte units. Trailing
partial units are dropped. Integer views (`u8`/`u16`/`u32`/`u64`/`ptr`)
carry `values_hex`: the exact `0x`-hex twin of each decoded `values`
entry (absent on the `cstr`/`utf16` string views). `file_off` is the range start's file
offset (null when the start byte is zero-fill or otherwise
unbacked); `section` is the covering file-backed section name (null
for zero-fill and section-less ranges); `bytes_hex` is the range as
continuous lowercase hex. The provenance converts either direction
(`file_off_of` for VA-to-offset, `va_of_file_off` for the reverse;
raw mappings use the blob offset). Querying never writes a sidecar.

```sh
$ binscout bytes fw.elf 0x401000 --len 3 --as u16 --endian be
{"addr":4198400,"addr_hex":"0x401000","bytes_hex":"5589e5","file_off":512,"len":3,"section":".text","values":[21897],"values_hex":["0x5589"]}
```

### `headers`

```sh
binscout headers B
```

MCP tool `headers` (`binary`, `db`?, `raw`?). On-demand header
metadata: triage staples plus file hashes, parsed from the container
bytes on every call and never persisted. Reads never save or create a
sidecar. The top level carries `protocol`, the detected container
`format` (`pe`/`elf`/`macho`/`coff`/`le`/`raw`), `size`, `sha256` (the
project's content identity) and `md5` (hex, e.g. for VirusTotal
lookups); exactly one of `pe`/`elf`/`macho` is non-null.
`container` is null except for ZIP-class containers reachable
through explicit-raw opens, where it carries a capped
`{kind, members}` list. Unknown
fields degrade to `null`/empty rather than erroring, and every string
clips to 256 characters with per-list caps, so hostile headers cannot
blow up the document (additive-only: the wire `protocol` is unchanged).

- `pe`: `timestamp` (`TimeDateStamp`), `subsystem` plus
  `subsystem_name`, `dll_characteristics` plus decoded `aslr` (DYNAMIC_BASE),
  `dep` (NX_COMPAT), `cfg` (GUARD_CF) and `high_entropy_va` mitigations,
  `rich` (`present`, up to 256 `entries` of `comp_id`/`count`, `md5` over
  the unmasked entries), `imphash` (lowercase `library.name` pairs in
  table order, comma-joined, MD5-hashed; ordinal-only imports render as
  `library.N`; null when there are no imports), `authenticode`
  (`present`, `size`), `pdb` (`path`, `guid`, `age`, null when no CodeView
  record), `version_info` (`present`, `file_version` like `"1.2.3.4"`),
  `resources` (`present`, `types` with per-type `id`/`name`/`count` plus
  bounded `names`/`languages` key lists, decoded `RT_STRING` `strings` of
  `id`/`text`, `truncated` when a cap hits, and total leaf `count`; MUI,
  icon and manifest payloads are enumerated only, never decoded),
  `delay_load` (libraries with bounded `functions` plus `count`) and
  `export_forwarders` (`name`/`forward` rows for RVAs landing inside the
  export directory).
- `elf`: `interp` (`PT_INTERP`, null for static binaries), `needed`
  (`DT_NEEDED`), `runpath`/`rpath`, `relro` (`none`/`partial`/`full`:
  `PT_GNU_RELRO` plus `DF_BIND_NOW`/`DF_1_NOW` for full), `nx`
  (`PT_GNU_STACK` without the execute flag; false when the segment is
  absent), `pie` (`ET_DYN` with an interpreter), `build_id` (hex, from
  `PT_NOTE`), `stripped` (no `.symtab` section).
- `macho`: `commands` (load-command names in order), `dylibs`
  (`LC_LOAD_DYLIB`-family names), `platform`, `min_os`/`sdk`
  (`LC_BUILD_VERSION` preferred, else `LC_VERSION_MIN_*`), `uuid`,
  `code_signature` (`present`, `size`) and `entitlements` (`present`,
  `size`, from slot 5 of the signature superblob). Fat containers report
  the slice matching the loaded arch.

MD5 and imphash/Rich hashes are fingerprints, never security controls,
and are implemented inline so no new dependency enters the supply chain;
`tlsh`/`ssdeep` stay out for the same reason (new deps need a
`deny.toml` review first).

### `annotations-export` / `annotations-import`

```sh
binscout annotations-export B
binscout annotations-import B --input PATH [--overwrite]
```

MCP tools `annotations_export` (`binary`, `db`?, `raw`?) returning
the document, and `annotations_import` (`binary`, `db`?, `raw`?,
`document`, `overwrite`?) taking it. The export is read-only and
capped at 16 MiB serialized:

```json
{"revision": 1, "sha256": "…64 hex…", "size": 3,
 "mapping": {"mode": "auto"},
 "annotations": [{"addr": 4198400, "rename": "main"}],
 "func_seeds": [{"addr": 4198404, "excluded": false}]}
```

Rows sort by address and only nonempty annotations appear; unset
fields are omitted (no nulls). Seed rows export in `func_seeds`,
including excluded rows (`excluded: true`; the row's `mode`, if any,
is `"arm"` or `"thumb"`). Host paths and analysis snapshots are
excluded. Under explicit raw mapping the document records
`"mapping": {"mode": "explicit", "arch": "x86_64", "base": 4194304,
"entry": null}`. Import validates the whole document before a single
atomic write: identity (`sha256` + `size` + `mapping`) must match
exactly, duplicate addresses and oversized documents are rejected,
`rename` targets must be known function entries while comments and
seed rows keep the any-address contract (seed modes are restricted to
32-bit ARM projects). Importing changed seeds re-analyzes before
saving, so derived rows match the stored seeds. Default merge fails on
differing existing field values (equal values are idempotent);
`--overwrite` replaces supplied fields only, absent fields leave
existing values alone, and empty strings clear. Untouched annotations
remain; a failure in the last row leaves the DB unchanged. Import
returns merge counts:

```json
{"rows": 2, "changed": 1}
```

### `define-func` / `undefine-func`

```sh
binscout define-func B ADDR [--mode arm|thumb]
binscout undefine-func B ADDR
```

MCP tools `define_func` (`binary`, `db`?, `raw`?, `addr`, `mode`?)
and `undefine_func` (`binary`, `db`?, `raw`?, `addr`). `define-func`
asserts "there is code at `ADDR`" (shellcode, firmware vectors,
obfuscated code, missed callbacks): the address joins the
authoritative seed set with the `user` discovery reason, and the
project re-analyzes immediately so the function materializes when the
bytes decode. `undefine-func` asserts "this isn't a function": the
address is excluded from seeding (kept as data) and the project
re-analyzes. Both accept any address — undecodable seeds are inert,
never errors — and both persist a full snapshot rewrite at once, so
the stored seeds hash always matches the derived rows. `--mode`
selects the 32-bit ARM decode for the seed's function (`thumb`
decodes Thumb code inside an `arm32` project and vice versa); other
architectures reject it. On success both print the seed row:

```json
{"addr": 4198404, "addr_hex": "0x401004", "mode": "thumb", "excluded": false}
```

### Type-hint comments (hint only, no type system)

Struct-layout/`sizeof` metadata travels in the comment channel as a
`type-hint:`-prefixed JSON comment, e.g.
`type-hint:{"kind":"struct","name":"Foo","size":24,
"fields":[{"name":"a","offset":0,"size":8}]}`. Hints store via
`annotate --comment` / `comment` / `set_type_hint` under the same
any-address, 8 KiB-cap rules as any comment, survive export/import as
opaque strings, and are never validated against the binary: a wrong
hint misleads exactly like a wrong free-text comment. Readers parse
them with `annotations::parse_type_hint` / `Query::type_hint_at`
(wire JSON in and out via `annotations::parse_type_hint_json` /
`annotations::type_hint_json` / `Annotate::set_type_hint_json`);
ordinary comments without the prefix decode to "no hint", never an
error. Free text may follow the hint's first line. Raw `type-hint:`
comments written before the dedicated surface keep working: they read
back through `type-hint --get` / `get_type_hint` unchanged.

The dedicated surface is `binscout type-hint B ADDR --json '{...}'`
to store (empty `--json` clears the hint, leaving plain comments
alone) and `binscout type-hint B ADDR --get` to read (bare
`type-hint` reads too; `--json` with `--get` is an error); MCP mirrors
it with `set_type_hint` (`hint` string, empty clears) and
`get_type_hint`. Both return `{"addr", "addr_hex", "hint"}` where
`hint` is the wire `{"kind":"struct",..}` object or null, and both
persist exactly like `comment`. `bytes B ADDR --len N --as-type H`
renders the hint stored at `H` as struct `fields` over the range start
(`--len` must cover the struct size; extra bytes read normally; each
field carries its own `addr`/`addr_hex` twins, `bytes_hex`, and the
endian-decoded integer `value` with its exact `0x`-hex twin
`value_hex` (both null past 8 bytes). `pseudo` and
`disasm` do not consume hints yet: `[reg+off]` stays unannotated until
the structured-IR work this rendering depends on lands.

### Inferred edges (indirect-jump resolver)

Six conservative indirect-jump shapes resolve to real edges, all
with targets on executable mapped bytes in the same function:

- a single-slot absolute indirect jump (x86-32 `jmp m32` through an
  absolute slot, x86-64 `jmp m64` through a RIP-relative slot) in
  explicit raw mappings only — container slot values are not final
  until relocations apply, which never happens to segment bytes;
- guarded absolute scaled-index tables (`jmp [index*scale+base]`,
  x86-only: scale 4 on x86-32, scale 8 on x86-64) in any format;
- GCC/Clang PIE x86-64 relative tables (`cmp` guard, then
  `lea`/`movsxd`/`add`/`jmp reg`; 32-bit signed offsets from the
  table base);
- MSVC x64 image-base-relative tables (`cmp` guard, then
  `mov`/`add`/`jmp reg` over 32-bit RVAs from the image base);
- ARM Thumb `tbb`/`tbh` tables (byte/halfword offsets from the
  table immediately following the branch);
- AArch64 `adrp`/`adr` relative tables (`ldrb`/`ldrh` byte or
  halfword offsets scaled by 4).

Table sites need a dominating `cmp idx, max` guard with a direct
conditional branch within 10 decoded predecessors (an optional
`mov` index copy is accepted where the shape allows it); the guard
bound fixes the entry count. Everything else — unguarded indexes,
cross-function targets, truncated or unmapped slots,
non-executable targets, and single-slot sites outside raw x86
mappings — keeps its `unresolved-indirect-jump` diagnostic and
stays edgeless, e.g.:

```json
{"addr": 4194304, "addr_hex": "0x400000", "detail": "indirect jump without a direct target; the site stays edgeless", "func": 4194304, "func_hex": "0x400000", "kind": "unresolved-indirect-jump"}
```

Resolved edges carry their provenance separately from direct flow:
`cfg` lists them in `inferred_edges` (never in `edges`), compact
`func` counts them in `inferred_edges`, and `xrefs` tags them
`inferred-code` alongside one `Data` xref per scanned slot:

```json
{"containing_entry": 4194304, "containing_entry_hex": "0x400000", "edges": [], "entry": 4194304, "entry_hex": "0x400000", "inferred_edges": [[4194304, 4194322]], "nodes": [{"end": 4194310, "end_hex": "0x400006", "insns": 1, "start": 4194304, "start_hex": "0x400000", "succs": []}, {"end": 4194325, "end_hex": "0x400015", "insns": 3, "start": 4194322, "start_hex": "0x400012", "succs": []}]}
{"items": [
  {"from": 4194304, "from_hex": "0x400000", "kind": "Data", "to": 4194314, "to_hex": "0x40000a"},
  {"from": 4194304, "from_hex": "0x400000", "kind": "inferred-code", "to": 4194322, "to_hex": "0x400012"}]}
```

Caps: one edge per single-slot site; table sites take the guard
bound (2–1024 entries — singleton and over-cap bounds stay
unresolved rather than partially recovered) and must validate
every slot, so one bad slot rejects the whole site; 100,000
recovered edges per project, one per unique entry target at a
table site. When
the project budget exhausts, the site stays unresolved with its
diagnostic retained and the excess counted in `inferred_omitted`
with `inferred_truncated` set — never silently clipped from the
inferred graph.

### Import call sites

Indirect calls through a PE IAT or ELF GOT slot (`call [slot]`,
`jmp [slot]`, including `bnd`-prefixed and CET-`endbr` PLT shapes)
and direct calls to ELF PLT stubs (`sym@plt` functions) or PE import
thunks resolve to `import`-kind xrefs whose `to` is the import's slot
address — the same address the `symbols` import row carries:

```json
{"items": [
  {"from": 4198400, "from_hex": "0x401000", "kind": "Data", "to": 4202496, "to_hex": "0x402100"},
  {"from": 4198400, "from_hex": "0x401000", "kind": "Import", "to": 4202496, "to_hex": "0x402100"}]}
```

The `data` row (indirect sites) and the `code` row (direct stub
calls) are retained alongside, so `import` rows are purely additive;
`xrefs --to <slot> --kind import` lists exactly the import's
callers. `disasm`/`block-insns` rows and `pseudo` lines at such
sites carry the additive `import` name. Import rows share the
1,000,000-per-kind xref budget with their own cap. Uncalled PLT
stubs seed no function: with no caller there is nothing to xref.

### `patch`

```sh
binscout patch B ADDR --asm "jmp 0x401020" | --bytes "90 90" [--out fix.json --format json]
```

MCP tool `patch` (`binary`, `db`?, `raw`?, `addr`, `asm`?/`bytes`?,
`out`?, `format`?). Assembles replacement bytes at one x86 or
aarch64 address
and exports the patch without writing the binary. Exactly one of
`asm` (x86: general-purpose integer Intel syntax, `;`-separated
for multiple instructions, including the legacy `nop`, `ret`,
`int3`, `jmp ADDR`, `call ADDR` forms; aarch64: one of `nop`,
`ret`, `brk #IMM`, `b ADDR`, `bl ADDR`; encoded at the address so
branch displacements are exact) or `bytes`
(whitespace-separated hex pairs) is required. The first decode at
the address sets the instruction boundary: shorter replacements
NOP-pad to it, longer ones report `size_ok: false`. Aarch64
replacements must be a multiple of 4 bytes at a 4-aligned address.
`file_off` is
the file offset (null when the address is not file-backed);
non-x86/non-aarch64 binaries are `Unsupported`, undecodable or unmapped
addresses error. `out` writes the patch as `json` (default: the
preview fields plus `arch`) or `ips` (`PATCH` + one 24-bit-offset
record + `EOF`); the path must differ from the binary, and
overflowing or non-file-backed previews refuse the file write. The
binary and the sidecar are never written; `patch` is rejected in
`batch`.

```sh
$ binscout patch fw.elf 0x401000 --bytes "90 90"
{"va":4198400,"va_hex":"0x401000","file_off":512,"old_hex":"5589e5","new_hex":"9090","size_ok":true}
```

## Errors and validation

Library variants, their machine-readable `kind`, and their surfaces.
Every MCP tool error carries `{"kind": ...}` in the JSON-RPC error
`data`, so agents branch on `kind` instead of parsing the message:
`not_found` (retry with a snapped address), `limit` (narrow the
query), `unsupported` (give up).

| `Error` | `kind` | CLI | MCP |
|---|---|---|---|
| `NotFound` (`not found: …`) | `not_found` | `{"error", "kind"}`, exit 1 | `resource_not_found` |
| `Unsupported` (`unsupported: …`) | `unsupported` | `{"error", "kind"}`, exit 1 | `internal_error` |
| `Invalid` (`invalid opcode: …`) | `invalid` | `{"error", "kind"}`, exit 1 | `invalid_params` |
| `Limit` (`limit exceeded: …`) | `limit` | `{"error", "kind"}`, exit 1 | `invalid_params` |
| `Storage` (`storage: …`) | `storage` | `{"error", "kind"}`, exit 1 | `internal_error` |
| `Io` (`io: …`) | `io` | `{"error", "kind"}`, exit 1 | `internal_error` |

Validation rules: bad addresses, unknown xref/diagnostic kinds,
overlong or uncompilable string patterns, malformed byte-search
patterns, unmapped or over-cap (`> 1 MiB`) decode/byte ranges, unknown
functions/blocks, rename of a non-entry, seed modes off 32-bit ARM,
over-8 KiB annotation text, raw-option misuse, and annotation identity/conflict
failures all error as above without writing. Clipping a limit to 1024 rows,
paging past the end, and zero limits are normal pages, not errors.
Non-numeric `--offset`/`--limit` values never reach validation:
`clap` rejects them on stderr with exit 2.
