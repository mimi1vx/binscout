use super::Insn;

/// Final address of an `adrp` + `add`/`ldr` pair, if any.
///
/// `adrp` materializes only the 4K page base (see [`Insn::mem_target`]);
/// the page offset rides in the next instruction, so the referenced address
/// spans two instructions. Returns the `adrp` page plus the second
/// instruction's immediate when `first` is an `adrp` with a decoded page
/// base and `second` consumes the same register:
///
/// - `add <dst>, <base>, #<imm>` with exactly three operands (`<base>`
///   equals the `adrp` destination; shifted forms such as `lsl #12` add a
///   fourth operand and are rejected) and
/// - `ldr <dst>, [<base>, #<imm>]`, plus the zero-offset `ldr <dst>,
///   [<base>]` form (final address is the page itself).
///
/// The `add`/`ldr` destination may differ from the `adrp` register (e.g.
/// `ldr w0, [x0, #..]`); only the consumed base register must match.
/// Anything else (wrong mnemonics, register mismatch, unparseable
/// immediates, missing page base) returns `None`; the function never
/// guesses. Pairing (adjacency, same block) is the caller's job.
pub(crate) fn resolve_adrp_pair(first: &Insn, second: &Insn) -> Option<u64> {
    if first.mnem != "adrp" {
        return None;
    }
    let page = first.mem_target?;
    let base = first.ops.first()?;
    match second.mnem.as_str() {
        "add" => {
            if second.ops.len() != 3 || second.ops[1] != *base {
                return None;
            }
            let off = parse_hash_imm(&second.ops[2])?;
            Some(page.wrapping_add(off))
        }
        "ldr" => {
            if second.ops.len() == 2 {
                // Single-operand shape from depth-aware splitting:
                // `[<base>]` (final address is the page) or
                // `[<base>, #<imm>]` (page plus offset).
                if let Some(inner) = second.ops[1]
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                {
                    let mut parts = inner.split(',');
                    let reg = parts.next()?.trim();
                    if reg != base.as_str() {
                        return None;
                    }
                    return match parts.next() {
                        None => Some(page),
                        Some(imm) => {
                            if parts.next().is_some() {
                                return None;
                            }
                            let off = parse_hash_imm(imm.trim())?;
                            Some(page.wrapping_add(off))
                        }
                    };
                }
                // Not a bracketed memory operand: fall through to the
                // legacy three-operand shape below, which rejects len 2.
                return None;
            }
            // Legacy three-operand shape (`[<base>`, `#<imm>]`) from
            // comma-oblivious splitting; kept so hand-built rows still
            // resolve.
            if second.ops.len() != 3 {
                return None;
            }
            let reg = second.ops[1].strip_prefix('[')?;
            if reg.contains(['[', ']']) || reg != base.as_str() {
                return None;
            }
            let off = parse_hash_imm(second.ops[2].strip_suffix(']')?)?;
            Some(page.wrapping_add(off))
        }
        _ => None,
    }
}

/// Strict `#`-immediate (`#0x10`, `#16`): anything else is `None`.
fn parse_hash_imm(op: &str) -> Option<u64> {
    parse_digits(op.strip_prefix('#')?)
}

/// Strict bare immediate (`0x10`, `16`): anything else is `None`.
///
/// ARM `mov`/`movt` immediates print without the `#` prefix (`mov r0,
/// 0x1234`), unlike AArch64 `add`/`ldr` forms, so the pair resolver takes
/// the operand as printed. An optional `#` is accepted so both shapes
/// resolve.
pub(super) fn parse_bare_imm(digits: &str) -> Option<u64> {
    parse_digits(digits.strip_prefix('#').unwrap_or(digits))
}

fn parse_digits(digits: &str) -> Option<u64> {
    if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u64>().ok()
    }
}

/// Final address of a `movw` + `movt` pair materializing a 32-bit constant,
/// if any.
///
/// `movw` writes the low halfword (yaxpeax-arm prints it as plain `mov`:
/// `mov r0, 0x1234`) and `movt` the high halfword, so the referenced
/// address spans two instructions — the ARM32 equivalent of
/// [`resolve_adrp_pair`]. Returns `(hi << 16) | lo` when `first` is a
/// two-operand `mov` with a bare-hex immediate destination-equal to
/// `second`'s `movt` destination, else `None`. A plain `mov rX, #imm`
/// first row resolves identically: it fully writes the register, so the
/// following `movt` still determines the high halfword. Register sources
/// (`mov r0, r1`), extra operands, mismatched destinations, and
/// halfwords wider than 16 bits return `None`; the function never
/// guesses. Pairing (adjacency, same block) is the caller's job.
pub(crate) fn resolve_movw_pair(first: &Insn, second: &Insn) -> Option<u64> {
    if !matches!(first.mnem.as_str(), "mov" | "movw") || second.mnem != "movt" {
        return None;
    }
    if first.ops.len() != 2 || second.ops.len() != 2 {
        return None;
    }
    if first.ops[0] != second.ops[0] {
        return None;
    }
    let lo = parse_bare_imm(&first.ops[1])?;
    let hi = parse_bare_imm(&second.ops[1])?;
    if lo > 0xffff || hi > 0xffff {
        return None;
    }
    Some((hi << 16) | lo)
}

/// Final address of a two-instruction constant pair ending at `second`,
/// if any: an AArch64 `adrp`+`add`/`ldr` pair, an ARM32 `movw`+`movt`
/// pair (see [`resolve_adrp_pair`] and [`resolve_movw_pair`]), a
/// MIPS32 `lui` pair (see [`resolve_mips_pair`]), or a RISC-V `auipc`
/// pair (see [`resolve_auipc_pair`]). The arches never share a row, so
/// trying each in turn never double-resolves.
pub(crate) fn resolve_const_pair(first: &Insn, second: &Insn) -> Option<u64> {
    resolve_adrp_pair(first, second)
        .or_else(|| resolve_movw_pair(first, second))
        .or_else(|| resolve_mips_pair(first, second))
        .or_else(|| resolve_auipc_pair(first, second))
}

/// Final address of an `auipc` + second-instruction pair, if any.
///
/// `auipc` materializes only the PC-relative page base (see
/// [`Insn::mem_target`]); the low 12 bits ride in the next instruction,
/// so the referenced address spans two instructions. Returns the `auipc`
/// page plus the second instruction's signed offset when `first` is an
/// `auipc` with a decoded page base and `second` consumes the same
/// register:
///
/// - `addi`/`addiw <dst>, <base>, <simm>` with exactly three operands
///   (`<base>` equals the `auipc` destination; `<dst>` may differ) and
/// - `lw`/`ld` loads `<dst>, <simm>(<base>)` plus `sw` stores `<src>,
///   <simm>(<base>)` (the final address is the referenced global).
///
/// These are the linker-relaxation shapes (`PCREL_HI20` paired with
/// `PCREL_LO12_I/S`: what `la` and global data accesses expand to).
/// Anything else (wrong mnemonics, register mismatch, unparseable
/// offsets, missing page base) returns `None`; the function never
/// guesses. Pairing (adjacency, same block) is the caller's job.
pub(crate) fn resolve_auipc_pair(first: &Insn, second: &Insn) -> Option<u64> {
    if first.mnem != "auipc" {
        return None;
    }
    let page = first.mem_target?;
    let base = first.ops.first()?;
    match second.mnem.as_str() {
        "addi" | "addiw" => {
            if second.ops.len() != 3 || second.ops[1] != *base {
                return None;
            }
            let off = parse_riscv_simm(&second.ops[2])?;
            Some(page.wrapping_add_signed(off))
        }
        "lw" | "ld" | "sw" => {
            if second.ops.len() != 2 {
                return None;
            }
            let (off, reg) = split_riscv_offset(&second.ops[1])?;
            if reg != base.as_str() {
                return None;
            }
            Some(page.wrapping_add_signed(off))
        }
        _ => None,
    }
}

/// Signed RISC-V immediate as printed (`52`, `-4`, `0x34`): an optional
/// sign, then decimal or `0x`-hex digits. Anything else is `None`.
fn parse_riscv_simm(op: &str) -> Option<i64> {
    let (neg, digits) = match op.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, op.strip_prefix('+').unwrap_or(op)),
    };
    let mag = i64::try_from(parse_digits(digits)?).ok()?;
    Some(if neg { mag.wrapping_neg() } else { mag })
}

/// Signed offset and base register of an `off(base)` memory operand, if
/// it has that shape.
fn split_riscv_offset(slot: &str) -> Option<(i64, &str)> {
    let (off, rest) = slot.split_once('(')?;
    let reg = rest.strip_suffix(')')?;
    if reg.is_empty() || reg.contains(['(', ')']) {
        return None;
    }
    Some((parse_riscv_simm(off)?, reg))
}

/// MIPS32 mnemonics with an `off($base)` memory operand: the integer and
/// coprocessor load/store families (mirrors the `MIPS_LOAD`/`MIPS_STORE`
/// lift tables in [`crate::decode::ir`]).
const MIPS_PAIR_MEM: &[&str] = &[
    "lb", "lh", "lw", "lbu", "lhu", "lwl", "lwr", "ll", "lwc1", "ldc1", "ld", "lld", "ldl", "ldr",
    "lwu", "sb", "sh", "sw", "swl", "swr", "sc", "swc1", "sdc1", "sd", "scd", "sdl", "sdr",
];

/// Signed MIPS32 16-bit immediate as printed (`0x10`, `-0x10`):
/// rabbitizer prints hex with an optional `-` sign for sign-extended
/// fields. Anything else (unparseable, wider than 16 bits) is `None`.
fn parse_mips_simm(op: &str) -> Option<i32> {
    let (neg, digits) = match op.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, op),
    };
    let mag = parse_bare_imm(digits)?;
    if mag > 0xffff {
        return None;
    }
    let v = mag as i32;
    Some(if neg { -v } else { v })
}

/// Split a MIPS32 `off($base)` memory operand into its signed offset and
/// base register: `0x10($t0)` splits to `(0x10, "$t0")`. A bare `($base)`
/// reads as a zero offset. Anything else is `None`.
fn parse_mips_mem(op: &str) -> Option<(i32, &str)> {
    let (off, rest) = op.split_once('(')?;
    let reg = rest.strip_suffix(')')?;
    if reg.is_empty() || reg.contains(['(', ')']) {
        return None;
    }
    let off = if off.is_empty() {
        0
    } else {
        parse_mips_simm(off)?
    };
    Some((off, reg))
}

/// Final address of a MIPS32 `lui` pair, if any.
///
/// `lui` materializes only the high halfword (see [`super::mips::mips_lui_base`]);
/// the low half rides in the next instruction, so the referenced address
/// spans two instructions — the MIPS32 equivalent of
/// [`resolve_adrp_pair`]. Returns the `lui` base combined with the second
/// instruction's low part when `first` is a `lui` and `second` consumes
/// the same register:
///
/// - `addiu`/`addi` (plus `daddiu`/`daddi`): `addiu $dst, $base, $simm`
///   with exactly three operands; the immediate is signed, added with
///   32-bit wraparound like the hardware ALU;
/// - `addu`/`add` (plus `daddu`/`dadd`): the `move` idiom
///   `addu $dst, $base, $zero` (either operand order), copying the base;
/// - loads and stores (`lw`, `sw`, and the rest of [`MIPS_PAIR_MEM`]):
///   `lw $dst, off($base)` with a signed offset.
///
/// Anything else (wrong mnemonics, register mismatch, unparseable
/// immediates, wide `lui` halves) returns `None`; the function never
/// guesses. Pairing (adjacency, same block) is the caller's job.
pub(crate) fn resolve_mips_pair(first: &Insn, second: &Insn) -> Option<u64> {
    if first.mnem != "lui" || first.ops.len() != 2 {
        return None;
    }
    let base_reg = first.ops.first()?;
    let hi = parse_bare_imm(&first.ops[1])?;
    if hi > 0xffff {
        return None;
    }
    let base = (hi as u32) << 16;
    match second.mnem.as_str() {
        "addiu" | "addi" | "daddiu" | "daddi" => {
            if second.ops.len() != 3 || second.ops[1] != *base_reg {
                return None;
            }
            let lo = parse_mips_simm(&second.ops[2])?;
            Some(u64::from(base.wrapping_add_signed(lo)))
        }
        "addu" | "add" | "daddu" | "dadd" => {
            if second.ops.len() != 3 {
                return None;
            }
            let (src, other) = (&second.ops[1], &second.ops[2]);
            if (src == base_reg && other == "$zero") || (src == "$zero" && other == base_reg) {
                Some(u64::from(base))
            } else {
                None
            }
        }
        s if MIPS_PAIR_MEM.contains(&s) => {
            if second.ops.len() != 2 {
                return None;
            }
            let (off, reg) = parse_mips_mem(&second.ops[1])?;
            if reg != base_reg.as_str() {
                return None;
            }
            Some(u64::from(base.wrapping_add_signed(off)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::aarch64::disasm_aarch64;
    use super::super::armv7::disasm_arm32;
    use super::super::mips::disasm_mips;
    use super::super::riscv::disasm_riscv;
    use super::*;

    fn adrp_pair(bytes: &[u8], va: u64) -> Vec<Insn> {
        disasm_aarch64(bytes, va, 8).expect("adrp pair must decode")
    }

    fn movw_pair(bytes: &[u8], va: u64) -> Vec<Insn> {
        disasm_arm32(bytes, va, 8).expect("movw pair must decode")
    }

    fn auipc_pair(bytes: &[u8], va: u64) -> Vec<Insn> {
        disasm_riscv(bytes, va, 8, 64).expect("auipc pair must decode")
    }

    #[test]
    fn movw_movt_pair_resolves_final_address() {
        // movw r0, #0x9000; movt r0, #0x0 -> 0x9000.
        let v = movw_pair(&[0x00, 0x00, 0x09, 0xE3, 0x00, 0x00, 0x40, 0xE3], 0x8000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mnem, "mov");
        assert_eq!(v[0].ops, ["r0", "0x9000"]);
        assert_eq!(v[1].mnem, "movt");
        assert_eq!(v[1].ops, ["r0", "0x0"]);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), Some(0x9000));
        // Nonzero halves: movw r2, #0x1234; movt r2, #0x5678 -> 0x56781234.
        let v = movw_pair(&[0x34, 0x22, 0x01, 0xE3, 0x78, 0x26, 0x45, 0xE3], 0x8000);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), Some(0x5678_1234));
    }

    #[test]
    fn movw_pair_rejects_non_pairs() {
        // Register mismatch: movt writes r1.
        let v = movw_pair(&[0x00, 0x00, 0x09, 0xE3, 0x00, 0x10, 0x40, 0xE3], 0x8000);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), None);
        // Wrong second mnemonic: mov r0, #0x9000 twice.
        let v = movw_pair(&[0x00, 0x00, 0x09, 0xE3, 0x00, 0x00, 0x09, 0xE3], 0x8000);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), None);
        // Register source is not a constant: mov r0, r1.
        let v = movw_pair(&[0x01, 0x00, 0xA0, 0xE1, 0x00, 0x00, 0x40, 0xE3], 0x8000);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), None);
        // First instruction is not mov: movt; movt.
        let v = movw_pair(&[0x00, 0x00, 0x40, 0xE3, 0x00, 0x00, 0x40, 0xE3], 0x8000);
        assert_eq!(resolve_movw_pair(&v[0], &v[1]), None);
        // Unparseable immediates never resolve, never panic.
        let v = movw_pair(&[0x00, 0x00, 0x09, 0xE3, 0x00, 0x00, 0x40, 0xE3], 0x8000);
        let mut bad = v[0].clone();
        bad.ops[1] = "r1".to_string();
        assert_eq!(resolve_movw_pair(&bad, &v[1]), None);
        bad.ops[1] = "0x1_0000".to_string();
        assert_eq!(resolve_movw_pair(&bad, &v[1]), None);
        let mut wide = v[1].clone();
        wide.ops[1] = "0x10000".to_string();
        assert_eq!(resolve_movw_pair(&v[0], &wide), None);
    }

    #[test]
    fn adrp_add_pair_resolves_final_address() {
        // adrp x0, #0 at 0x4000 (page 0x4000); add x0, x0, #0x10.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x40, 0x00, 0x91], 0x4000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mem_target, Some(0x4000));
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x4010));
        // Nonzero page: adrp x2, +0x1000 (page 0x5000); add x2, x2, #0x123.
        let v = adrp_pair(&[0x02, 0x00, 0x00, 0xB0, 0x42, 0x8c, 0x04, 0x91], 0x4000);
        assert_eq!(v[0].mem_target, Some(0x5000));
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x5123));
        // Cross-destination add still resolves: add x1, x0, #0x10.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x01, 0x40, 0x00, 0x91], 0x4000);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x4010));
    }

    #[test]
    fn adrp_ldr_pair_resolves_final_address() {
        // adrp x0, #0 at 0x4000; ldr x0, [x0, #0x8].
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x04, 0x40, 0xF9], 0x4000);
        assert_eq!(v.len(), 2);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x4008));
        // Zero-offset form (ldr x0, [x0]) resolves to the page itself.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x40, 0xF9], 0x4000);
        assert_eq!(v[1].ops, ["x0", "[x0]"]);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x4000));
        // Narrow-destination load resolves too: ldr x1, [x0, #0x10].
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x01, 0x08, 0x40, 0xF9], 0x4000);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), Some(0x4010));
    }

    #[test]
    fn adrp_pair_rejects_non_pairs() {
        // Register mismatch: adrp x0 but add x0, x1, #0x10.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x20, 0x40, 0x00, 0x91], 0x4000);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), None);
        // Wrong second mnemonic: sub x0, x0, #0x10.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x40, 0x00, 0xD1], 0x4000);
        assert_eq!(v[1].mnem, "sub");
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), None);
        // Shifted add (lsl #12) changes the offset encoding: rejected.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x04, 0x40, 0x91], 0x4000);
        assert_eq!(v[1].ops.len(), 4);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), None);
        // First instruction is not adrp.
        let v = adrp_pair(&[0x00, 0x40, 0x00, 0x91, 0x00, 0x40, 0x00, 0x91], 0x4000);
        assert_eq!(resolve_adrp_pair(&v[0], &v[1]), None);
        // Missing page base never resolves.
        let v = adrp_pair(&[0x00, 0x00, 0x00, 0x90, 0x00, 0x40, 0x00, 0x91], 0x4000);
        let mut no_page = v[0].clone();
        no_page.mem_target = None;
        assert_eq!(resolve_adrp_pair(&no_page, &v[1]), None);
        // Unparseable immediates never resolve, never panic.
        let mut bad_imm = v[1].clone();
        bad_imm.ops[2] = "#zz".to_string();
        assert_eq!(resolve_adrp_pair(&v[0], &bad_imm), None);
        bad_imm.ops[2] = "x1".to_string();
        assert_eq!(resolve_adrp_pair(&v[0], &bad_imm), None);
        let mut bad_ldr = v[1].clone();
        bad_ldr.mnem = "ldr".to_string();
        bad_ldr.ops = vec!["x0".to_string(), "[x1".to_string(), "#0x8]".to_string()];
        assert_eq!(resolve_adrp_pair(&v[0], &bad_ldr), None);
    }

    #[test]
    fn auipc_addi_pair_resolves_final_address() {
        // auipc a0, 2 at 0x10000 (page 0x12000); addi a0, a0, 52.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x13, 0x05, 0x45, 0x03], 0x10000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mem_target, Some(0x12000));
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
        // addiw decodes the same shape and resolves identically.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x9B, 0x05, 0x45, 0x03], 0x10000);
        assert_eq!(v[1].ops, ["a1", "a0", "52"]);
        assert_eq!(v[1].mnem, "addiw");
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
        // Negative offsets sign-extend: addi a0, a0, -1 off the page.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x13, 0x05, 0xF5, 0xFF], 0x10000);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x11FFF));
        // Cross-destination addi still resolves: only the base must match.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x93, 0x05, 0x45, 0x03], 0x10000);
        assert_eq!(v[1].ops, ["a1", "a0", "52"]);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
    }

    #[test]
    fn auipc_load_store_pair_resolves_final_address() {
        // auipc a0, 2 at 0x10000 (page 0x12000); lw a0, 52(a0).
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x03, 0x25, 0x45, 0x03], 0x10000);
        assert_eq!(v.len(), 2);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
        // ld resolves the same slot shape.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x03, 0x35, 0x45, 0x03], 0x10000);
        assert_eq!(v[1].mnem, "ld");
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
        // sw references the stored-to global the same way.
        let v = auipc_pair(&[0x17, 0x26, 0x00, 0x00, 0x23, 0x22, 0xA6, 0x02], 0x10010);
        assert_eq!(v[0].mem_target, Some(0x12010));
        assert_eq!(v[1].mnem, "sw");
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x12034));
        // Negative load offsets sign-extend: lw a0, -4(a0) off the page.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x03, 0x25, 0xC5, 0xFF], 0x10000);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), Some(0x11FFC));
    }

    #[test]
    fn auipc_pair_rejects_non_pairs() {
        // Base mismatch: auipc a0 but addi a1, a1, 52.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x93, 0x85, 0x45, 0x03], 0x10000);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), None);
        // Wrong second mnemonic: register-register add never resolves.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x33, 0x05, 0xB5, 0x00], 0x10000);
        assert_eq!(v[1].mnem, "add");
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), None);
        // Load base mismatch: lw a0, 52(a1).
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x03, 0xA5, 0x45, 0x03], 0x10000);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), None);
        // First instruction is not auipc.
        let v = auipc_pair(&[0x13, 0x05, 0x45, 0x03, 0x13, 0x05, 0x45, 0x03], 0x10000);
        assert_eq!(resolve_auipc_pair(&v[0], &v[1]), None);
        // Missing page base never resolves.
        let v = auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x13, 0x05, 0x45, 0x03], 0x10000);
        let mut no_page = v[0].clone();
        no_page.mem_target = None;
        assert_eq!(resolve_auipc_pair(&no_page, &v[1]), None);
        // Unparseable offsets never resolve, never panic.
        let mut bad_imm = v[1].clone();
        bad_imm.ops[2] = "zz".to_string();
        assert_eq!(resolve_auipc_pair(&v[0], &bad_imm), None);
        let mut bad_slot =
            auipc_pair(&[0x17, 0x25, 0x00, 0x00, 0x03, 0x25, 0x45, 0x03], 0x10000)[1].clone();
        bad_slot.ops[1] = "52a0)".to_string();
        assert_eq!(resolve_auipc_pair(&v[0], &bad_slot), None);
        bad_slot.ops[1] = "52()".to_string();
        assert_eq!(resolve_auipc_pair(&v[0], &bad_slot), None);
    }

    fn mips_pair(bytes: &[u8], va: u64) -> Vec<Insn> {
        disasm_mips(bytes, va, 8).expect("mips pair must decode")
    }

    #[test]
    fn mips_lui_reports_high_halfword_base() {
        // lui $t0, 0x1234 writes 0x12340000; the low half rides in the
        // next row, so the row itself carries only the base.
        let v = mips_pair(&[0x34, 0x12, 0x08, 0x3C], 0x10000);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnem, "lui");
        assert_eq!(v[0].ops, ["$t0", "0x1234"]);
        assert_eq!(v[0].mem_target, Some(0x1234_0000));
        // A non-lui row carries no base.
        let v = mips_pair(&[0x10, 0x00, 0x08, 0x25], 0x10000);
        assert_eq!(v[0].mnem, "addiu");
        assert_eq!(v[0].mem_target, None);
    }

    #[test]
    fn mips_lui_addiu_pair_resolves_final_address() {
        // lui $t0, 0x4; addiu $t0, $t0, 0x10 -> 0x40010.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x08, 0x25], 0x40000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mem_target, Some(0x40000));
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40010));
        // A negative low part wraps at 32 bits: -0x10 off 0x40000.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0xF0, 0xFF, 0x08, 0x25], 0x40000);
        assert_eq!(v[1].ops, ["$t0", "$t0", "-0x10"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x3FFF0));
        // Cross-destination addiu still resolves: addiu $t1, $t0, 0x10.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x09, 0x25], 0x40000);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40010));
    }

    #[test]
    fn mips_lui_addu_move_pair_resolves_base() {
        // lui $t0, 0x4; addu $t1, $t0, $zero copies the base.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x21, 0x48, 0x00, 0x01], 0x40000);
        assert_eq!(v[1].mnem, "addu");
        assert_eq!(v[1].ops, ["$t1", "$t0", "$zero"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40000));
        // Either operand order copies: addu $t1, $zero, $t0.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x21, 0x48, 0x08, 0x00], 0x40000);
        assert_eq!(v[1].ops, ["$t1", "$zero", "$t0"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40000));
        // A real add of two live registers is not exact.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x21, 0x40, 0x09, 0x01], 0x40000);
        assert_eq!(v[1].ops, ["$t0", "$t0", "$t1"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), None);
    }

    #[test]
    fn mips_lui_mem_pair_resolves_final_address() {
        // lui $t0, 0x4; lw $t1, 0x10($t0) -> 0x40010.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x09, 0x8D], 0x40000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].ops, ["$t1", "0x10($t0)"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40010));
        // Negative offsets wrap too: lw $t1, -0x10($t0) -> 0x3FFF0.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0xF0, 0xFF, 0x09, 0x8D], 0x40000);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x3FFF0));
        // Stores reference their slot the same way: sw $t1, 0x20($t0).
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x20, 0x00, 0x09, 0xAD], 0x40000);
        assert_eq!(v[1].mnem, "sw");
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), Some(0x40020));
    }

    #[test]
    fn mips_pair_rejects_non_pairs() {
        // Register mismatch: addiu reads $t1, not the lui $t0.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x29, 0x25], 0x40000);
        assert_eq!(v[1].ops, ["$t1", "$t1", "0x10"]);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), None);
        // Wrong second mnemonic: subu $t0, $t0, $t1.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x23, 0x40, 0x09, 0x01], 0x40000);
        assert_eq!(v[1].mnem, "subu");
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), None);
        // First instruction is not lui.
        let v = mips_pair(&[0x10, 0x00, 0x08, 0x25, 0x10, 0x00, 0x08, 0x25], 0x40000);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), None);
        // Memory base mismatch: lw through $t1.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x29, 0x8D], 0x40000);
        assert_eq!(resolve_mips_pair(&v[0], &v[1]), None);
        // Unparseable immediates never resolve, never panic.
        let v = mips_pair(&[0x04, 0x00, 0x08, 0x3C, 0x10, 0x00, 0x08, 0x25], 0x40000);
        let mut bad = v[1].clone();
        bad.ops[2] = "r1".to_string();
        assert_eq!(resolve_mips_pair(&v[0], &bad), None);
        let mut wide = v[0].clone();
        wide.ops[1] = "0x1_0000".to_string();
        assert_eq!(resolve_mips_pair(&wide, &v[1]), None);
        let mut bad_mem = v[1].clone();
        bad_mem.mnem = "lw".to_string();
        bad_mem.ops = vec!["$t1".to_string(), "0x10($t1)".to_string()];
        assert_eq!(resolve_mips_pair(&v[0], &bad_mem), None);
    }
}
