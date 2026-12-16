# Decompiler

`decompile` lifts one function to semantic IR and emits C-like text with
recovered parameters, locals, basic types, and structured control flow
(`if`/`else`, `while`, `do`/`while`, `break`/`continue`, with `goto`
fallbacks). `pseudo` stays the lossy per-instruction view: one C-like
line per IR row built from verbatim operand strings, with flag and
stack-pointer effects unmodeled. Reach for `pseudo` for a quick listing
and `decompile` when the shape of the function matters. Both are
read-only; neither writes the binary or the sidecar.

## Pipeline

- `lift` — decode each instruction again with a dedicated decoder and
  lift it to semantic IR statements (registers, stack slots, flags,
  loads/stores, calls, branches).
- `frame` — track the stack pointer as `entry sp + constant` and rewrite
  sp/fp-relative accesses into named stack slots.
- `abi` — apply the calling convention: fill call arguments, return
  register, and caller-saved clobbers (32-bit stack-passed arguments come
  from the slots written since the previous call).
- `ssa` — build SSA form (dominators, phi placement, renaming); blocks
  unreachable from the entry are dropped.
- `simplify` — constant folding, flag fusion, propagation, single-use
  inlining, dead-code elimination, call trimming against known
  prototypes, and parameter / void-return discovery.
- `types` — infer a basic C type per variable, parameter, and return
  value (see [Types](#types)).
- `structure` — recover structured control flow from the SSA CFG,
  falling back to labeled `goto` where the flow is irreducible or a loop
  has multiple exits.
- `emit` — render C lines: structured when structuring succeeds, the
  flat labels-and-gotos SSA form when the structure budget runs out,
  and the pre-SSA lifted form for the earlier budget fallback.

## Status

Every result carries `status`: `complete`, `partial`, or
`unsupported`, plus `warnings`. Status and warnings are independent:
some warnings do not change the status (see the note below the table),
so check both.

| Status | Meaning | Triggers |
|---|---|---|
| `complete` | The pipeline ran to the structured emitter with no loss | Default. No unlifted instruction and no exhausted budget |
| `partial` | Output exists but something was left unmodeled, or a fallback emitter ran | An instruction the lifter does not cover: one `unlifted '<mnem>' at 0x<addr>` warning each, rendered as `__asm__("<mnem>");`. A budget exceeded before structure: `decompile budget exceeded at stage <stage>: <resource> limit <n>`, one retry at 4x limits, then the pre-SSA lifted form — or empty output when even the retry lift fails. A budget exceeded at `structure`: the same warning, flat SSA output instead of structured. An internal failure caught by the pipeline's safety net: `internal decompiler error: <message>`, empty output |
| `unsupported` | The architecture has no lifter | `arm32`, `thumb`, `riscv32`, `riscv64`, `mips32`, `ppc32`, or `ppc64`: warning `unsupported arch: <arch>`, `conv` null, empty `text`. This is a result, not an error — exit 0. An address in no function is a `NotFound` error instead |

Warnings that keep the status at `complete`: an invalid `proto:`
comment (`invalid proto comment at 0x<addr>: …`, the override is
ignored), an inconsistent frame (`stack pointer not tracked; stack
slots may be wrong`), and structuring fallbacks (`irreducible control
flow at 0x<addr>: goto emitted`, `multi-exit loop at 0x<addr>: goto
emitted`).

## Coverage by architecture

| Arch | Status | Calling convention |
|---|---|---|
| `x86_64` | supported | `Win64` for PE, `SysV64` otherwise (ELF, Mach-O, raw) |
| `x86_32` | supported | `Cdecl32` by default; `Stdcall32` with the callee-cleaned byte count when a `ret imm` shows the function is stdcall |
| `aarch64` | supported | `Aapcs64` |
| `arm32`, `thumb`, `riscv32`, `riscv64`, `mips32`, `ppc32`, `ppc64` | unsupported | — |

Lifted instruction families (anything else stays unlifted and renders
as `__asm__`):

- x86_32 / x86_64 (same lifter; the stack slot is 4 bytes on 32-bit and
  8 bytes on 64-bit): `mov`, `movzx`, `movsx`, `movsxd`, `lea`; `add`,
  `sub`, `and`, `or`, `xor`, `cmp`, `test`, `inc`, `dec`, `neg`, `not`,
  `imul` (two- and three-operand forms), `div`/`idiv` (one-operand,
  quotient/remainder through the accumulator pair), `shl`, `shr`,
  `sar`; `setcc` and `cmovcc` for every condition code; `push`, `pop`,
  `call` (direct and indirect), `jmp` (direct and indirect), every
  conditional branch, `ret` (including `ret imm`), `leave`; `nop`,
  `endbr64`, and `int3` lift to nothing. Partial-register reads and
  writes (8/16/32-bit views, high-byte registers) are modeled.
- aarch64: `add`/`adds`, `sub`/`subs`, `and`/`ands`, `orr`, `eor`,
  `bic`, `orn`, `eon`, `bics` (including shifted/extended register
  operands); `movz`, `movk`, `movn`; `madd`, `msub`; `sdiv`, `udiv`;
  `lslv`, `lsrv`, `asrv`; `ubfm`/`sbfm` only in their pure shift
  aliases; `adr`, `adrp`; loads `ldr`, `ldrb`, `ldrh`, `ldrsb`,
  `ldrsh`, `ldrsw` and the `ldur`/`ldtr` forms; stores `str`, `strb`,
  `strh` and the `stur`/`sttr` forms; pairs `ldp`, `ldnp`, `ldpsw`,
  `stp`, `stnp`; `b`, `b.cc`, `cbz`, `cbnz`, `tbz`, `tbnz`, `bl`,
  `blr`, `br`, `ret`; `csel`, `csinc`, `csneg`, `csinv`; `hint`
  (`nop`/`bti`), `paciasp`, and `autiasp` lift to nothing.

## Types

Inference works per SSA phi web (variables joined by phi edges share
one type):

- Width: the widest member width, narrowed when every definition is a
  narrow value (a zero-extended narrow operand or a narrow constant)
  and every use is a matching truncation, the return value, or
  internal to the web. Parameters narrow only on truncation uses.
- Signedness: evidence from signed/unsigned comparisons, signed and
  unsigned divide/remainder and shifts, and sign-extension. Conflicting
  or absent evidence renders unsigned (`uint<n>_t`).
- Pointers: a variable used as a load/store address (directly or plus a
  constant offset) becomes a pointer whose pointee width is the access
  width (`uint8_t` when accesses disagree).
- `bool`: a web defined only by stored comparisons (an assignment
  exists, no call definition, no entry value).
- Parameters and return: parameter types come from their webs; the
  return type combines every return expression (void when there is
  none).

Known prototypes override inference: a function's own prototype sets
its parameter and return types; a callee's prototype sets the types of
the call arguments and the call result, and fixes the argument count
(a variadic prototype keeps at least its declared parameters). Two
sources, in order:

1. A `proto:` comment on the function or a direct callee (see below).
2. The built-in table, looked up by display name (rename wins, then
   symbol-table name, then import name; `__imp_`/`_` prefixes, `@plt`,
   and `@<digits>` decoration are stripped). Built-ins: `strlen`,
   `strcmp`, `strncmp`, `strcpy`, `strcat`, `strncpy`, `strchr`,
   `strrchr`, `strstr`, `memcpy`, `memmove`, `memset`, `memcmp`,
   `malloc`, `calloc`, `realloc`, `free`, `printf` (variadic),
   `fprintf` (variadic), `sprintf` (variadic), `snprintf` (variadic),
   `puts`, `fputs`, `fopen`, `fclose`, `fread`, `fwrite`, `fgets`,
   `exit`, `abort`, `atoi`, `strtol`, `strtoul`, `getenv`, `open`
   (variadic), `close`, `read`, `write`, `GetProcAddress`,
   `LoadLibraryA`, `LoadLibraryW`, `GetModuleHandleA`,
   `GetModuleHandleW`, `VirtualAlloc`, `VirtualFree`,
   `VirtualProtect`, `CreateFileA`, `CreateFileW`, `ReadFile`,
   `WriteFile`, `CloseHandle`, `ExitProcess`, `GetLastError`, `Sleep`,
   `MessageBoxA`, `MessageBoxW`.

### `proto:` comments

A comment starting with `proto:` at a function's entry overrides its
signature; the same comment on a direct callee overrides that call.
The grammar is `type name? '(' params? ')' ';'?` where a parameter is
a type with an optional name and the list may end in `...`. Types are
`void`, `bool`, `char`, `int`, `unsigned`, `size_t`, `int8_t`,
`int16_t`, `int32_t`, `int64_t`, `uint8_t`, `uint16_t`, `uint32_t`,
`uint64_t`, each followed by any number of `*` pointers; `const` is
accepted and ignored. Names are parsed and discarded — the emitted
parameters are positional (`a1`, `a2`, …). A lone `void` parameter
list means no parameters. Text outside the grammar fails with
`unexpected token '<t>' at <col>`, reported as an `invalid proto
comment` warning; the override is then ignored and inference stands.

```sh
binscout annotate fw.elf 0x401000 --comment 'proto: int64_t f(int64_t x)'
binscout annotate fw.elf 0x402000 --comment 'proto: char *dup(const char *s);'
```

`type-hint:` struct-layout comments are not used by the decompiler;
they remain `bytes --as-type` metadata only.

## Limits

Decompilation runs under fixed per-function limits (no CLI or MCP knob
exists): 20,000 instructions, 4,096 blocks, 200,000 SSA values, and
10,000 structuring iterations. Spending exactly the limit is allowed;
exceeding it fails that stage with the budget warning above. Before
the structure stage the pipeline retries once at 4x every limit and
emits the lifted form if that fits — empty output when it does not.
At the structure stage it falls back to the flat SSA form. Both paths
report `partial`.

## Cache

`load --decompile` (CLI) or `load` with `decompile: true` (MCP)
decompiles every function into the sidecar's `decompiled` table and
adds a `decompile` summary (`functions`, `written`, `complete`,
`partial`, `unsupported`) to the `load` result. It is the only write:
`decompile` reads never write the binary or the sidecar. A read serves
the stored row when its key still matches (`cached: true`) and
computes fresh otherwise (`cached: false`; an unreadable row is also
a miss, with a `decompile cache unreadable: …` warning appended). Plain
`load` does not fill the cache.

Rows store the unresolved body plus a validity key. The key covers the
binary content hash, the analysis revision, the entry, the function's
block starts and instruction bytes, the direct callees' display names,
the raw `proto:` texts at the entry and direct callees, and the limits
the run used. Ordinary entry renames resolve at render time. Renaming
the function to or from a built-in such as `strlen` invalidates its row
unless a `proto:` comment overrides the built-in. Renaming a callee also invalidates it: the
callee name selects the built-in prototype, which can change argument
counts and types. Changing a callee's instructions or a `proto:`
comment likewise misses.

## Example

```sh
$ binscout decompile tests/fixtures/pdb-mini.exe 0x140001000 --db /tmp/pdb.redb
```

The `text` field of the result:

```c
uint32_t helper(uint32_t a1)
{
    return (a1 << 1) + 1;
}
```

See [JSON protocol](json-protocol.md) for the full `decompile`
envelope.
