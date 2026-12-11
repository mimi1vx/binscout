# Architecture

One engine, two interfaces. The pipeline runs `format/loader` → `decode/disasm` →
{`decode/ir` ∥ `engine/analysis`} → `project/snapshot`/`project/store` → `project/query`/`project/annotate` → `project/diff`/transports, and
both the CLI (`binscout`) and the MCP server (`binscout-mcp`) are thin
adapters over it. The `decode/ir` and `engine/analysis` branches are parallel, both
off `decode/disasm`: analysis consumes decoded `Insn`s and loader output
directly (plus `protocol::clip_limit`), never IR lifts, while `decode/ir` is
lifted on demand by `project/query` (ir view), `engine/pseudo`, `engine/stackstrings`, and
`project/diff`. `protocol` and `error` are leaf kernels the other modules
depend on.

- **Loader** (`format/loader`): sniffs ELF, PE, Mach-O, COFF, and LE, falling back to
  flat raw bytes when nothing matches: unrecognized input opens as
  x86-64 at base 0, LE images analyze as 32-bit x86. Fat Mach-O
  containers analyze one explicitly selected slice (`--fat-arch` /
  `fat_arch`; slices never share snapshots). Mach-O `__stubs` /
  `__auth_stubs` entries pair with imports in bind order under
  all-or-none guards, so each mapped stub carries its import's
  address. Explicit
  base/architecture mapping goes through `open_raw`, exposed as CLI
  `--raw --arch ARCH --base ADDR [--entry ADDR]` and the MCP `raw`
  object on every binary-taking tool. Produces
  segments, sections, imports/exports, and printable strings (ASCII,
  UTF-16LE/BE over the ASCII subset, UTF-8 runs holding non-ASCII text,
  and script-consistent UTF-16LE runs over non-ASCII BMP letters with
  degenerate-run and ASCII-shadow guards). `strings --decode`
  re-extracts over a read-only view: single-byte `xor`/`add`/`rot`,
  rolling multi-byte `xor:0x<HEXKEY>`, or bare `base64` blob-plaintext
  detection. Inputs over 512 MiB are rejected
  before parsing.
- **Disassembler** (`decode/disasm`): `x86_64` and `x86_32` via iced-x86,
  `aarch64`, `arm32`, and `thumb` via yaxpeax-arm, `riscv32`/`riscv64` via
  rvdasm, `mips32` via rabbitizer, and `ppc32`/`ppc64` via the `powerpc`
  crate. Each instruction becomes an `Insn` with its bytes,
  mnemonic, operand strings, and resolved branch/data targets
  (including typed absolute-slot targets for single-slot indirect
  jumps, which the resolver below consumes). An AArch64 `adrp` decodes
  to its 4K page base; an adjacent same-block `adrp` + `add`/`ldr`
  pair resolves to the final address for xref recovery, IR, and
  pseudo rendering. On 32-bit ARM each row records its decode mode
  (`thumb`); an adjacent same-block `movw` + `movt` pair resolves the
  same way, and ARM literal-pool loads resolve their pool word plus
  the pointer stored there.
- **IR** (`decode/ir`): lifts one instruction to one P-code-inspired `IrInsn`
  (`COPY`, `LOAD`, `BRANCH`, `CALL`, ...). Unknown mnemonics become `NOP`
  with a warning instead of failing; a partial lift affects only the
  IR-derived views that consume it (`project/query`'s ir view, `engine/pseudo`,
  `engine/stackstrings`, `project/diff`), never analysis, which does not consume
  lifts. `ir_coverage` reports the implemented opcode families,
  explicit partial mappings, and limits (operand strings, flags,
  stack/calling-convention effects, no SSA/PHI) without opening a
  binary; with a range it adds decoded/lifted/unlifted counts from
  actual lifts.
- **Analysis** (`engine/analysis`): recursive descent from the entry point and
  export addresses over decoded instructions, plus a prologue scan for
  functions unreachable from those seeds. Mach-O stub entries seed
  their own functions under their import's name. Builds per-function CFGs, a
  callgraph, and code/data/string cross-references. Records discovery
  `reasons` per function (`entry`, `export`, `symbol`, `direct-call`,
  `prologue`, `user`, `pdata`, `tls-callback`, `init-array`,
  `function-starts`, `pointer`, `debug`), retains bounded diagnostics (unresolved indirect
  sites, decode failures; 100,000-record cap with truncation counts),
  and resolves single-slot absolute indirect jumps (raw x86
  mappings only) and guard-bounded switch tables (absolute x86
  scaled-index, GCC/Clang PIE and MSVC relative, Thumb `tbb`/`tbh`,
  and AArch64 `adrp` relative shapes) to
  provenance-marked `inferred-code` edges and xrefs (one edge per
  single-slot site, the guard bound per table site up to 1024
  entries, 100,000 per project; unprovable sites stay unresolved
  and edgeless). On 32-bit ARM, seeds carry their decode mode (Thumb-bit
  addresses, `$a`/`$t` mapping symbols, Thumb-function marks), direct
  `blx` targets and resolved `bx`-register constants switch state,
  and switch targets start their own function so no function spans
  both modes. Where an `adrp` + `add`/`ldr` pair resolves, the second
  instruction also carries a `Data` xref at the final address alongside
  the page-base row. The analysis revision is a build-derived hash of the engine source tree and
  locked dependency versions, so any engine change re-analyzes older snapshots.

  **User seeds: two-phase incorporation (intentional feedback).**
  Phase 1 is seed-free discovery: `analyze` runs this same descent over
  loader-derived seeds alone — entry, exports, symbols, Mach-O stubs,
  debug info, `.pdata`, TLS/init/function-starts tables, and the like.
  Phase 2 merges in the sidecar's user seeds: at open they join that
  loader seed set (on a cache hit the persisted analysis over the same
  seeds is replayed instead), and on every seed write the merged set is
  re-hashed and re-analyzed before saving when it diverges from the set
  the in-memory analysis was taken over. The persisted snapshot is
  therefore always taken over an identified seed set, recorded as
  `seeds_hash` over the non-excluded rows in the snapshot metadata
  (part of cache identity; see [Sidecar format](sidecar-format.md)).
  Renaming, commenting, and type hints never re-analyze on their own:
  they change no seeds, type hints travel as ordinary comments, and the
  annotation overlay is applied at query time. Only seed writes —
  `define-func`, `undefine-func`, and annotation imports carrying seed
  rows — trigger re-analysis. Ordering: loader seeds → analysis →
  persist (store seeds) → annotate (edit seeds) → re-analysis. This is
  a deliberate cycle at the system level, decoupled when seen as two
  FRs: discover (phase 1), then incorporate-user-seeds (phase 2).
- **Search** (`scan/search`): bounded literal/`??`-wildcard scan over mapped
  file-backed bytes (pattern cap 4096 bytes, 256 MiB scan cap,
  1024-row pages; gaps never bridged, BSS never materialized).
- **Annotations** (`project/annotations`): versioned JSON export/import
  (revision 1, SHA-256 + size + mapping identity, 16 MiB document
  cap, atomic all-or-nothing merge with fail-on-conflict default).
- **Database** (`project/store`): caches the snapshot and the user annotations in a
  `redb` sidecar; see [Sidecar format](sidecar-format.md). Cache
  identity covers content, loader mapping, explicit debug inputs, user
  function seeds, and analysis revision — a changed binary, a different
  raw mapping, a changed debug input or seed set, or an older sidecar
  schema re-analyzes instead of replaying layouts.

## Format support

| Format | Entry | Layout | Imports | Function seeds |
|---|---|---|---|---|
| ELF linked | `e_entry` | segments at link VAs | dynamic table; GOT slots via `.rela.plt` | entry, exports, symbols, init arrays |
| ELF relocatable (`.o`) | none | synthetic: mapped sections in file order from `0x10000`, 16-aligned; relocations patched | undefined symbols referenced from executable code, each with a synthetic stub address | symbols, direct-call targets, prologue scan |
| PE | entry RVA + ImageBase | sections at `ImageBase + RVA` | IAT slots | entry, exports, symbols, `.pdata`, TLS callbacks |
| Mach-O | `LC_MAIN`/`LC_UNIXTHREAD` | segments at `vmaddr` | `__stubs`/`__auth_stubs` entries | entry, exports, symbols, stubs, function starts |
| COFF relocatable (`.obj`) | none | synthetic, same as ELF `.o` | same as ELF `.o` | symbols, direct-call targets, prologue scan |
| LE | bundle entry | objects at `reloc_base` | fixup targets (`#ordinal`, `@0xoff`) | entry, exports, prologue scan |
| Raw | `--entry` or none | one `RWX` segment at `--base` | none | entry or first byte, prologue scan |

## Licensing

binscout is MIT OR Apache-2.0 overall, except files ported from zword
are Apache-2.0 only and are not relicensed under MIT. See
`THIRD-PARTY-NOTICES.md` at the repository root for the pinned zword
commit and the ported-file list.
