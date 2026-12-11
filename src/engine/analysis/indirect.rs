use super::model::DiagnosticKind;
use super::noreturn::Flow;
use super::seeds::{AddrSpace, Decoded};
use super::walk::{Walker, function_owner};
use super::{MAX_TABLE_ENTRIES_PER_SITE, MAX_TABLE_GUARD_BACKTRACK, MIN_TABLE_ENTRIES_PER_SITE};
use crate::arch::Arch;
use crate::error::Result;
use crate::format::loader::BinaryFormat;
use std::collections::{BTreeMap, BTreeSet};

/// Recovered indirect-jump resolutions: `(site, target)` pairs in ascending
/// site order plus explicit cap accounting.
///
/// Single-slot sites contribute one pair; guarded table sites contribute one
/// pair per unique entry target (at most [`MAX_TABLE_ENTRIES_PER_SITE`]).
/// `slots` holds the scanned `(site, slot)` table addresses backing the
/// table pairs' `Data` evidence xrefs.
pub(super) struct InferredJumps {
    /// Resolved `(site, target)` pairs, unique per tuple.
    pub(super) pairs: Vec<(u64, u64)>,
    /// Scanned `(site, slot)` table addresses for resolved table sites.
    pub(super) slots: Vec<(u64, u64)>,
    /// Whether the edge budget cut resolution short.
    pub(super) truncated: bool,
    /// Sites skipped by the edge budget (each keeps its diagnostic).
    pub(super) omitted: usize,
}

/// Slot width for the single-slot resolver, or `None` when it cannot apply.
///
/// Raw x86 mappings only: container slot values are not known final until
/// relocations apply, which never happens to segment bytes. x86-32 absolute
/// slots are 4 bytes, x86-64 RIP-relative slots 8; other arches report no
/// typed slot. Tables have their own gate (see [`absolute_table_width`]).
fn indirect_slot_width(arch: Arch, format: BinaryFormat) -> Option<usize> {
    if format != BinaryFormat::Raw {
        return None;
    }
    match arch {
        Arch::X86_32 => Some(4),
        Arch::X86_64 => Some(8),
        Arch::Aarch64
        | Arch::Arm32
        | Arch::Thumb
        | Arch::Riscv32
        | Arch::Riscv64
        | Arch::Mips32
        | Arch::Ppc32
        | Arch::Ppc64 => None,
    }
}

/// Slot width for absolute-index tables (x86, any format).
///
/// Unlike the single-slot path, absolute tables are enabled for containers:
/// a linked `ET_EXEC` image holds final absolute addresses, while a `PIE`
/// image holds relocation addends that fail the decodability and
/// same-function checks, so exact-or-reject stays safe. x86-32 slots are 4
/// bytes, x86-64 slots 8; other arches have no absolute-index shape.
fn absolute_table_width(arch: Arch) -> Option<usize> {
    match arch {
        Arch::X86_32 => Some(4),
        Arch::X86_64 => Some(8),
        Arch::Aarch64
        | Arch::Arm32
        | Arch::Thumb
        | Arch::Riscv32
        | Arch::Riscv64
        | Arch::Mips32
        | Arch::Ppc32
        | Arch::Ppc64 => None,
    }
}

/// Map an x86 register name to its index family (0-15), or `None`.
///
/// `rax`/`eax` share family 0 through `r15`/`r15d` sharing 15, so a 32-bit
/// guard register aliases its 64-bit indexed use. Lowercase only; the
/// decoder already lowercases mnemonics and registers.
fn x86_reg_num(name: &str) -> Option<u8> {
    match name {
        "rax" | "eax" => Some(0),
        "rcx" | "ecx" => Some(1),
        "rdx" | "edx" => Some(2),
        "rbx" | "ebx" => Some(3),
        "rsp" | "esp" => Some(4),
        "rbp" | "ebp" => Some(5),
        "rsi" | "esi" => Some(6),
        "rdi" | "edi" => Some(7),
        "r8" | "r8d" => Some(8),
        "r9" | "r9d" => Some(9),
        "r10" | "r10d" => Some(10),
        "r11" | "r11d" => Some(11),
        "r12" | "r12d" => Some(12),
        "r13" | "r13d" => Some(13),
        "r14" | "r14d" => Some(14),
        "r15" | "r15d" => Some(15),
        _ => None,
    }
}

/// Map an iced-x86 [`iced_x86::Register`] to its index family (0-15).
///
/// Covers the 32/64-bit general registers the switch shapes use; segment,
/// control, and vector registers report `None` and never alias.
fn x86_iced_num(reg: iced_x86::Register) -> Option<u8> {
    use iced_x86::Register as R;
    match reg {
        R::RAX | R::EAX => Some(0),
        R::RCX | R::ECX => Some(1),
        R::RDX | R::EDX => Some(2),
        R::RBX | R::EBX => Some(3),
        R::RSP | R::ESP => Some(4),
        R::RBP | R::EBP => Some(5),
        R::RSI | R::ESI => Some(6),
        R::RDI | R::EDI => Some(7),
        R::R8 | R::R8D => Some(8),
        R::R9 | R::R9D => Some(9),
        R::R10 | R::R10D => Some(10),
        R::R11 | R::R11D => Some(11),
        R::R12 | R::R12D => Some(12),
        R::R13 | R::R13D => Some(13),
        R::R14 | R::R14D => Some(14),
        R::R15 | R::R15D => Some(15),
        _ => None,
    }
}

/// Map an AArch64 register name to its number (0-30), or `None`.
///
/// `xN` and `wN` alias (same number); `xzr`/`wzr`/`sp` never alias a table
/// index and report `None`.
fn aarch64_reg_num(name: &str) -> Option<u8> {
    let digits = name.strip_prefix('x').or_else(|| name.strip_prefix('w'))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u8 = digits.parse().ok()?;
    (n <= 30).then_some(n)
}

/// Decode the single x86 instruction at `addr` with iced-x86.
///
/// Typed register/memory facts for the switch-sequence matchers, which the
/// [`Insn`] rows do not carry (base/index/scale/displacement). Returns
/// `None` for unmapped addresses and invalid encodings: the site stays
/// unresolved.
fn x86_insn_at(space: &AddrSpace, addr: u64, bitness: u32) -> Option<iced_x86::Instruction> {
    let bytes = space.code_bytes(addr)?;
    let win = &bytes[..bytes.len().min(15)];
    let mut decoder = iced_x86::Decoder::new(bitness, win, iced_x86::DecoderOptions::NONE);
    decoder.set_ip(addr);
    let insn = decoder.decode();
    if insn.is_invalid() {
        return None;
    }
    Some(insn)
}

/// Check one `UnresolvedIndirectJump` site against the single-slot absolute
/// indirect-jump pattern, returning its target when every check passes.
///
/// All evidence is typed decoder facts, never operand text. Rejections:
/// - R1: `insn.mnem == "jmp"` with a `Branch { None }` lift (excludes
///   immediate-reporting `mov`/`push`, calls, and predicated forms).
/// - R2: `branch_target` is `None` (direct jumps never reach this set).
/// - R3: `mem_target == Some(slot)` (excludes indexed/multi-entry and
///   register-indirect shapes, which report no typed slot; guarded
///   scaled-index tables go through [`resolve_table_site`] instead).
/// - R4: raw mappings only (container and LE slot values are not known
///   final: relocations are never applied to segment bytes).
/// - R5: the arch-width slot bytes are fully file-backed in one segment
///   (excludes truncated slots, BSS tails, and cross-segment spans; a
///   `Data` xref via `contains` is necessary but not sufficient here).
/// - R6: the little-endian slot value lies in executable file-backed bytes.
/// - R7: those bytes decode via `disasm_first`.
/// - R8: the target attributes to the site's function under the Pass-A
///   entry set (same-function only: no new entries, no callgraph edges).
///
/// Slot width is the arch pointer width (4 for x86-32, 8 for x86-64); other
/// arches have no approved shape and are rejected outright.
fn resolve_indirect_site(
    arch: Arch,
    format: BinaryFormat,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<u64> {
    let found = decoded.get(&site)?;
    if found.insn.mnem != "jmp" {
        return None;
    }
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    if found.insn.branch_target.is_some() {
        return None;
    }
    let slot = found.insn.mem_target?;
    let width = indirect_slot_width(arch, format)?;
    let raw = space.file_bytes_at(slot, width)?;
    let target = match width {
        4 => u64::from(u32::from_le_bytes(raw.try_into().ok()?)),
        _ => u64::from_le_bytes(raw.try_into().ok()?),
    };
    let target_bytes = space.code_bytes(target)?;
    if !matches!(
        crate::decode::disasm::disasm_first(arch, target_bytes, target),
        Ok(Some(_))
    ) {
        return None;
    }
    if entries.is_empty() {
        return None;
    }
    match (
        function_owner(entries, target),
        function_owner(entries, site),
    ) {
        (Some(t), Some(s)) if t == s => {}
        _ => return None,
    }
    Some(target)
}

/// Check one `UnresolvedIndirectJump` site against the guarded absolute
/// scaled-index table pattern, returning its unique entry targets.
///
/// Covers x86 absolute tables in any format: x86-32 `jmp [T+eax*4]` and
/// x86-64 `jmp [T+rax*8]`, where the decoder reports the displacement as
/// [`Insn::table_base`]. Rejections:
/// - T1: `insn.mnem == "jmp"` with a `Branch { None }` lift.
/// - T2: `branch_target` is `None`.
/// - T3: `table_base == Some(base)` (single-slot shapes report `mem_target`
///   instead, strided scales report `None`).
/// - T4: x86 only (other arches have no absolute-index shape).
/// - T5: a `cmp idx, max` plus a direct conditional branch (the index bound
///   check) within [`MAX_TABLE_GUARD_BACKTRACK`] predecessors, with the
///   compared register aliasing the indexed register. Unguarded indexes are
///   unbounded: unrecoverable (the site keeps its diagnostic).
/// - T6: the bound `max + 1` fits [`MAX_TABLE_ENTRIES_PER_SITE`] and reaches
///   [`MIN_TABLE_ENTRIES_PER_SITE`]; oversized bounds and singleton bounds
///   stay unresolved rather than partially recovered (exact-or-reject).
/// - T7: every one of the bound slots validates (same file-backed,
///   executable, decodable, same-function rules as the single-slot R5-R8).
///   One bad slot rejects the whole site.
fn resolve_table_site(
    arch: Arch,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<TableResolution> {
    let found = decoded.get(&site)?;
    if found.insn.mnem != "jmp" {
        return None;
    }
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    if found.insn.branch_target.is_some() {
        return None;
    }
    let base = found.insn.table_base?;
    let width = absolute_table_width(arch)?;
    if entries.is_empty() {
        return None;
    }
    let owner = function_owner(entries, site)?;
    let bitness = match arch {
        Arch::X86_32 => 32,
        Arch::X86_64 => 64,
        Arch::Aarch64
        | Arch::Arm32
        | Arch::Thumb
        | Arch::Riscv32
        | Arch::Riscv64
        | Arch::Mips32
        | Arch::Ppc32
        | Arch::Ppc64 => return None,
    };
    let iced = x86_insn_at(space, site, bitness)?;
    if iced.mnemonic() != iced_x86::Mnemonic::Jmp {
        return None;
    }
    let index_num = x86_iced_num(iced.memory_index())?;
    let (bound, cmp_reg) = guard_bound(decoded, entries, site, owner)?;
    if x86_reg_num(&cmp_reg) != Some(index_num) {
        return None;
    }
    if !bound_in_range(bound) {
        return None;
    }
    let mut targets = BTreeSet::new();
    let mut slots = Vec::with_capacity(bound);
    for i in 0..bound {
        let slot = base.wrapping_add((i as u64).wrapping_mul(width as u64));
        let target = table_slot_target(arch, space, entries, owner, slot, width)?;
        slots.push(slot);
        targets.insert(target);
    }
    Some(TableResolution {
        targets: targets.into_iter().collect(),
        slots,
    })
}

/// Unique entry targets plus scanned slot addresses of one table site.
struct TableResolution {
    /// Unique entry targets in ascending order.
    targets: Vec<u64>,
    /// Scanned slot addresses in table order (evidence for `Data` xrefs).
    slots: Vec<u64>,
}

/// Parse a `cmp reg, imm` bound immediate from operand text.
///
/// x86 `cmp eax, 3` reports `["eax", "3"]` (imm8, decimal) while imm32
/// reports `["ecx", "0x100"]`; Thumb `cmp r0, 0x8`; AArch64 `cmp w0, #0x13`.
/// Strips one `#` prefix, then hex (`0x`) or decimal. Anything else
/// (negative, symbolic, malformed) is `None`: the site stays unresolved.
fn parse_cmp_imm(ops: &[String]) -> Option<u64> {
    if ops.len() != 2 {
        return None;
    }
    let raw = ops[1].strip_prefix('#').unwrap_or(&ops[1]);
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else {
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        raw.parse::<u64>().ok()
    }
}

/// Bound and compared register of the guard dominating `site`, if any.
///
/// Scans [`MAX_TABLE_GUARD_BACKTRACK`] same-function predecessors for a
/// direct conditional branch (the bound check) immediately preceded by a
/// `cmp reg, max` with a parseable immediate. Returns `max + 1` (valid
/// indexes `0..=max`) plus the compared register name for the caller's
/// alias check against the indexed register. `None` covers every
/// unbounded shape: no branch, no adjacent `cmp`, or an unparseable
/// immediate. Detected-but-unbounded sites keep their
/// [`DiagnosticKind::UnresolvedIndirectJump`].
fn guard_bound(
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
    owner: u64,
) -> Option<(usize, String)> {
    let preds: Vec<(u64, &Decoded)> = decoded
        .range(..site)
        .rev()
        .take(MAX_TABLE_GUARD_BACKTRACK)
        .take_while(|(va, _)| function_owner(entries, **va) == Some(owner))
        .map(|(va, d)| (*va, d))
        .collect();
    for (i, (_, d)) in preds.iter().enumerate() {
        if !matches!(d.flow, Flow::CBranch { target: Some(_) }) {
            continue;
        }
        for prior in preds.iter().skip(i + 1).take(2) {
            if prior.1.insn.mnem != "cmp" {
                continue;
            }
            if let Some(max) = parse_cmp_imm(&prior.1.insn.ops) {
                let bound = usize::try_from(max).ok()?.checked_add(1)?;
                return Some((bound, prior.1.insn.ops[0].clone()));
            }
        }
    }
    None
}

/// Whether a guard bound is a recoverable table size: at least a pair
/// (singleton runs are stray pointers) and at most
/// [`MAX_TABLE_ENTRIES_PER_SITE`] (oversized bounds stay unresolved rather
/// than partially recovered).
fn bound_in_range(bound: usize) -> bool {
    (MIN_TABLE_ENTRIES_PER_SITE..=MAX_TABLE_ENTRIES_PER_SITE).contains(&bound)
}

/// Validate one table slot: file-backed width bytes in a single segment,
/// a little-endian value in executable file-backed bytes that decodes and
/// attributes to the site's function. Mirrors the single-slot R5-R8 rules.
fn table_slot_target(
    arch: Arch,
    space: &AddrSpace,
    entries: &[u64],
    owner: u64,
    slot: u64,
    width: usize,
) -> Option<u64> {
    let raw = space.file_bytes_at(slot, width)?;
    let target = match width {
        4 => u64::from(u32::from_le_bytes(raw.try_into().ok()?)),
        _ => u64::from_le_bytes(raw.try_into().ok()?),
    };
    let target_bytes = space.code_bytes(target)?;
    if !matches!(
        crate::decode::disasm::disasm_first(arch, target_bytes, target),
        Ok(Some(_))
    ) {
        return None;
    }
    if function_owner(entries, target) != Some(owner) {
        return None;
    }
    Some(target)
}

/// Validate one relative-table target: executable file-backed bytes that
/// decode and attribute to the site's function. Shared by the PIE, MSVC,
/// Thumb, and AArch64 relative shapes, whose slots hold offsets rather than
/// absolute addresses.
fn relative_slot_target(
    arch: Arch,
    space: &AddrSpace,
    entries: &[u64],
    owner: u64,
    target: u64,
) -> Option<u64> {
    let target_bytes = space.code_bytes(target)?;
    if !matches!(
        crate::decode::disasm::disasm_first(arch, target_bytes, target),
        Ok(Some(_))
    ) {
        return None;
    }
    if function_owner(entries, target) != Some(owner) {
        return None;
    }
    Some(target)
}

/// Same-function predecessors of `site`, nearest first, up to `n`.
fn site_preds<'a>(
    decoded: &'a BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
    owner: u64,
    n: usize,
) -> Vec<(u64, &'a Decoded)> {
    decoded
        .range(..site)
        .rev()
        .take(n)
        .take_while(|(va, _)| function_owner(entries, **va) == Some(owner))
        .map(|(va, d)| (*va, d))
        .collect()
}

/// Whether a `mov` copying the guard index into the table index sits in
/// `preds`: destination aliases `index_num`, source aliases `cmp_num.
/// Accepts the compiler's index copy (`mov eax, edi` before the sequence)
/// as well as the copy-free shape (both registers already alias).
fn index_copy_present(preds: &[(u64, &Decoded)], index_num: u8, cmp_num: u8) -> bool {
    if index_num == cmp_num {
        return true;
    }
    preds.iter().any(|(_, d)| {
        d.insn.mnem == "mov"
            && d.insn.ops.len() == 2
            && x86_reg_num(&d.insn.ops[0]) == Some(index_num)
            && x86_reg_num(&d.insn.ops[1]) == Some(cmp_num)
    })
}

/// Check one site against the GCC/Clang PIE x86-64 switch shape, returning
/// its entry targets.
///
/// ```text
/// cmp edi, max; ja default
/// [mov eax, edi]
/// lea rcx, [rip+T]; movsxd rax, [rcx+rax*4]; add rax, rcx; jmp rax
/// ```
///
/// The table holds 32-bit signed offsets from its own base (`add` adds the
/// `lea` base back), so `target[i] = T + sext32(slot[i])`. Register linkage
/// is exact: the `jmp` register is the `add`/`movsxd` destination, the `add`
/// source is the `lea` destination, and the `movsxd` memory is
/// `[base + index*4]` with zero displacement (typed iced-x86 facts). The
/// compared register must alias the `movsxd` index, directly or through one
/// `mov` copy. The guard bound fixes the entry count; every slot must
/// validate or the site stays unresolved.
fn resolve_pie_table_site(
    arch: Arch,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<TableResolution> {
    if arch != Arch::X86_64 {
        return None;
    }
    let found = decoded.get(&site)?;
    if found.insn.mnem != "jmp" {
        return None;
    }
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    if found.insn.branch_target.is_some() || found.insn.ops.len() != 1 {
        return None;
    }
    let jmp_reg = found.insn.ops[0].clone();
    if entries.is_empty() {
        return None;
    }
    let owner = function_owner(entries, site)?;
    let preds = site_preds(decoded, entries, site, owner, MAX_TABLE_GUARD_BACKTRACK);
    if preds.len() < 3 {
        return None;
    }
    if preds[0].1.insn.mnem != "add"
        || preds[1].1.insn.mnem != "movsxd"
        || preds[2].1.insn.mnem != "lea"
    {
        return None;
    }
    let table = preds[2].1.insn.mem_target?;
    if preds[2].1.insn.ops.len() != 2 {
        return None;
    }
    let base_reg = preds[2].1.insn.ops[0].clone();
    if preds[1].1.insn.ops.len() != 2 || preds[1].1.insn.ops[0] != jmp_reg {
        return None;
    }
    if preds[0].1.insn.ops.len() != 2
        || preds[0].1.insn.ops[0] != jmp_reg
        || preds[0].1.insn.ops[1] != base_reg
    {
        return None;
    }
    let site_iced = x86_insn_at(space, site, 64)?;
    if site_iced.mnemonic() != iced_x86::Mnemonic::Jmp
        || x86_iced_num(site_iced.op_register(0)).is_none_or(|n| x86_reg_num(&jmp_reg) != Some(n))
    {
        return None;
    }
    let movsxd_iced = x86_insn_at(space, preds[1].0, 64)?;
    if movsxd_iced.mnemonic() != iced_x86::Mnemonic::Movsxd
        || movsxd_iced.memory_index_scale() != 4
        || movsxd_iced.memory_displacement32() != 0
    {
        return None;
    }
    let mem_base = x86_iced_num(movsxd_iced.memory_base())?;
    let mem_index = x86_iced_num(movsxd_iced.memory_index())?;
    if x86_reg_num(&base_reg) != Some(mem_base) {
        return None;
    }
    let (bound, cmp_reg) = guard_bound(decoded, entries, site, owner)?;
    if !bound_in_range(bound) {
        return None;
    }
    let cmp_num = x86_reg_num(&cmp_reg)?;
    if !index_copy_present(&preds, mem_index, cmp_num) {
        return None;
    }
    let mut targets = BTreeSet::new();
    let mut slots = Vec::with_capacity(bound);
    for i in 0..bound {
        let slot = table.wrapping_add((i as u64).wrapping_mul(4));
        let raw = space.file_bytes_at(slot, 4)?;
        let off = i32::from_le_bytes(raw.try_into().ok()?);
        let target = table.wrapping_add_signed(i64::from(off));
        relative_slot_target(arch, space, entries, owner, target)?;
        slots.push(slot);
        targets.insert(target);
    }
    Some(TableResolution {
        targets: targets.into_iter().collect(),
        slots,
    })
}

/// Check one site against the MSVC x64 switch shape, returning its targets.
///
/// ```text
/// cmp eax, max; ja default
/// mov ecx, [r8+rax*4+T_rva]; add rcx, r8; jmp rcx
/// ```
///
/// The table holds 32-bit RVAs from the image base (`r8`); the displacement
/// is the table RVA, so `table_va = image_base + disp` with `image_base`
/// approximated as the lowest mapped address (exact for single-segment
/// images and header-mapped PEs; anything else fails validation rather than
/// guessing). Register linkage mirrors the PIE path: the `jmp` register is
/// the `add` destination (32-bit `mov` alias accepted), the `add` source is
/// the `mov` base, and the `mov` memory is `[base + index*4]` with a typed
/// iced-x86 scale of 4. Guard-bound and exact-or-reject as above.
fn resolve_msvc_table_site(
    arch: Arch,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<TableResolution> {
    if arch != Arch::X86_64 {
        return None;
    }
    let found = decoded.get(&site)?;
    if found.insn.mnem != "jmp" {
        return None;
    }
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    if found.insn.branch_target.is_some() || found.insn.ops.len() != 1 {
        return None;
    }
    let jmp_reg = found.insn.ops[0].clone();
    let jmp_num = x86_reg_num(&jmp_reg)?;
    if entries.is_empty() {
        return None;
    }
    let owner = function_owner(entries, site)?;
    let preds = site_preds(decoded, entries, site, owner, MAX_TABLE_GUARD_BACKTRACK);
    if preds.len() < 2 {
        return None;
    }
    if preds[0].1.insn.mnem != "add" || preds[1].1.insn.mnem != "mov" {
        return None;
    }
    if preds[0].1.insn.ops.len() != 2 || preds[1].1.insn.ops.len() != 2 {
        return None;
    }
    if x86_reg_num(&preds[0].1.insn.ops[0]) != Some(jmp_num) {
        return None;
    }
    let base_reg = preds[0].1.insn.ops[1].clone();
    let base_num = x86_reg_num(&base_reg)?;
    if x86_reg_num(&preds[1].1.insn.ops[0]) != Some(jmp_num) {
        return None;
    }
    let mov_iced = x86_insn_at(space, preds[1].0, 64)?;
    if mov_iced.mnemonic() != iced_x86::Mnemonic::Mov || mov_iced.memory_index_scale() != 4 {
        return None;
    }
    if x86_iced_num(mov_iced.memory_base()) != Some(base_num) {
        return None;
    }
    let mem_index = x86_iced_num(mov_iced.memory_index())?;
    let disp = mov_iced.memory_displacement32();
    let image_base = space.all.iter().map(|s| s.vaddr).min()?;
    let table = image_base.wrapping_add(u64::from(disp));
    let (bound, cmp_reg) = guard_bound(decoded, entries, site, owner)?;
    if !bound_in_range(bound) {
        return None;
    }
    let cmp_num = x86_reg_num(&cmp_reg)?;
    if !index_copy_present(&preds, mem_index, cmp_num) {
        return None;
    }
    let mut targets = BTreeSet::new();
    let mut slots = Vec::with_capacity(bound);
    for i in 0..bound {
        let slot = table.wrapping_add((i as u64).wrapping_mul(4));
        let raw = space.file_bytes_at(slot, 4)?;
        let rva = u32::from_le_bytes(raw.try_into().ok()?);
        let target = image_base.wrapping_add(u64::from(rva));
        relative_slot_target(arch, space, entries, owner, target)?;
        slots.push(slot);
        targets.insert(target);
    }
    Some(TableResolution {
        targets: targets.into_iter().collect(),
        slots,
    })
}

/// Check one site against the ARM Thumb switch shape.
///
/// `tbb [pc, rN]` holds byte offsets, `tbh [pc, rN, lsl #1]` halfword
/// offsets, both `target = base + 2 * value` with
/// `base = (site + 4) & !3` (the table follows the 4-byte instruction).
/// The compared register must equal the indexed register; the guard bound
/// fixes the count. Every slot validates or the site stays unresolved.
fn resolve_thumb_table_site(
    arch: Arch,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<TableResolution> {
    if arch != Arch::Thumb {
        return None;
    }
    let found = decoded.get(&site)?;
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    let width = match found.insn.mnem.as_str() {
        "tbb" => 1,
        "tbh" => 2,
        _ => return None,
    };
    if found.insn.ops.len() != 1 {
        return None;
    }
    let inner = found.insn.ops[0].strip_prefix('[')?.strip_suffix(']')?;
    let mut parts = inner.split(',').map(str::trim);
    if parts.next() != Some("pc") {
        return None;
    }
    let index_reg = parts.next()?.to_string();
    match width {
        1 => {
            if parts.next().is_some() {
                return None;
            }
        }
        _ => {
            if parts.next() != Some("lsl 1") || parts.next().is_some() {
                return None;
            }
        }
    }
    if entries.is_empty() {
        return None;
    }
    let owner = function_owner(entries, site)?;
    let (bound, cmp_reg) = guard_bound(decoded, entries, site, owner)?;
    if cmp_reg != index_reg {
        return None;
    }
    if !bound_in_range(bound) {
        return None;
    }
    let table = site.wrapping_add(4) & !3;
    let mut targets = BTreeSet::new();
    let mut slots = Vec::with_capacity(bound);
    for i in 0..bound {
        let slot = table.wrapping_add((i as u64).wrapping_mul(width as u64));
        let raw = space.file_bytes_at(slot, width)?;
        let value: u64 = match width {
            1 => u64::from(raw[0]),
            _ => u64::from(u16::from_le_bytes(raw.try_into().ok()?)),
        };
        let target = table.wrapping_add(value.wrapping_mul(2));
        relative_slot_target(arch, space, entries, owner, target)?;
        slots.push(slot);
        targets.insert(target);
    }
    Some(TableResolution {
        targets: targets.into_iter().collect(),
        slots,
    })
}

/// Check one site against the AArch64 switch shape, returning its targets.
///
/// ```text
/// cmp w0, max; b.hi default
/// [mov w8, w0]
/// adrp x9, JT; add x9, x9, #lo12; adr x10, base
/// ldrb w11, [x9, x8]; add x10, x10, x11, lsl #2; br x10
/// ```
///
/// (`ldrh` with 2-byte slots decodes the same way.) The table holds byte or
/// halfword offsets scaled by 4: `target[i] = base + (slot[i] << 2`, where
/// `base` is the `adr` target and the table base reuses
/// [`crate::decode::disasm::resolve_adrp_pair`]. Register linkage is by number
/// (`xN`/`wN` alias); the `lsl #2` shift is the only accepted scale.
/// Optional `mov` index copy and guard-bound exact-or-reject as above.
fn resolve_aarch64_table_site(
    arch: Arch,
    space: &AddrSpace,
    decoded: &BTreeMap<u64, Decoded>,
    entries: &[u64],
    site: u64,
) -> Option<TableResolution> {
    if arch != Arch::Aarch64 {
        return None;
    }
    let found = decoded.get(&site)?;
    if found.insn.mnem != "br" {
        return None;
    }
    if !matches!(found.flow, Flow::Branch { target: None }) {
        return None;
    }
    if found.insn.ops.len() != 1 {
        return None;
    }
    let jmp_num = aarch64_reg_num(&found.insn.ops[0])?;
    if entries.is_empty() {
        return None;
    }
    let owner = function_owner(entries, site)?;
    let preds = site_preds(decoded, entries, site, owner, MAX_TABLE_GUARD_BACKTRACK);
    if preds.len() < 5 {
        return None;
    }
    if preds[0].1.insn.mnem != "add" || preds[0].1.insn.ops.len() != 4 {
        return None;
    }
    if aarch64_reg_num(&preds[0].1.insn.ops[0]) != Some(jmp_num)
        || preds[0].1.insn.ops[3] != "lsl #2"
    {
        return None;
    }
    let base_num = aarch64_reg_num(&preds[0].1.insn.ops[1])?;
    let slot_num = aarch64_reg_num(&preds[0].1.insn.ops[2])?;
    let load = &preds[1].1.insn;
    let width = match load.mnem.as_str() {
        "ldrb" => 1,
        "ldrh" => 2,
        _ => return None,
    };
    if load.ops.len() != 2 || aarch64_reg_num(&load.ops[0]) != Some(slot_num) {
        return None;
    }
    let inner = load.ops[1].strip_prefix('[')?.strip_suffix(']')?;
    let mut parts = inner.split(',').map(str::trim);
    let table_reg = parts.next()?.to_string();
    let table_num = aarch64_reg_num(&table_reg)?;
    let index_name = parts.next()?.to_string();
    let index_num = aarch64_reg_num(&index_name)?;
    if parts.next().is_some() {
        return None;
    }
    let adr = &preds[2].1.insn;
    if adr.mnem != "adr" || adr.ops.len() != 2 || aarch64_reg_num(&adr.ops[0]) != Some(base_num) {
        return None;
    }
    let base = adr.mem_target?;
    let add = &preds[3].1.insn;
    let adrp = &preds[4].1.insn;
    if add.mnem != "add"
        || add.ops.len() != 3
        || aarch64_reg_num(&add.ops[0]) != Some(table_num)
        || aarch64_reg_num(&add.ops[1]) != Some(table_num)
    {
        return None;
    }
    if adrp.mnem != "adrp"
        || adrp.ops.len() != 2
        || aarch64_reg_num(&adrp.ops[0]) != Some(table_num)
    {
        return None;
    }
    let table = crate::decode::disasm::resolve_adrp_pair(adrp, add)?;
    let (bound, cmp_reg) = guard_bound(decoded, entries, site, owner)?;
    if !bound_in_range(bound) {
        return None;
    }
    let cmp_num = aarch64_reg_num(&cmp_reg)?;
    if index_num != cmp_num
        && !preds.iter().any(|(_, d)| {
            d.insn.mnem == "mov"
                && d.insn.ops.len() == 2
                && aarch64_reg_num(&d.insn.ops[0]) == Some(index_num)
                && aarch64_reg_num(&d.insn.ops[1]) == Some(cmp_num)
        })
    {
        return None;
    }
    let space_table = table;
    let mut targets = BTreeSet::new();
    let mut slots = Vec::with_capacity(bound);
    for i in 0..bound {
        let slot = space_table.wrapping_add((i as u64).wrapping_mul(width as u64));
        let raw = space.file_bytes_at(slot, width)?;
        let value: u64 = match width {
            1 => u64::from(raw[0]),
            _ => u64::from(u16::from_le_bytes(raw.try_into().ok()?)),
        };
        let target = base.wrapping_add(value.wrapping_mul(4));
        relative_slot_target(arch, space, entries, owner, target)?;
        slots.push(slot);
        targets.insert(target);
    }
    Some(TableResolution {
        targets: targets.into_iter().collect(),
        slots,
    })
}

/// Resolve indirect jumps over the walker's `UnresolvedIndirectJump` sites.
///
/// Each site is checked once, in order, via [`resolve_indirect_site`]
/// (single-slot, raw x86 only), [`resolve_table_site`] (absolute x86
/// tables, any format), [`resolve_pie_table_site`] (GCC/Clang PIE x86-64),
/// [`resolve_msvc_table_site`] (MSVC x64), [`resolve_thumb_table_site`]
/// (`tbb`/`tbh`), and [`resolve_aarch64_table_site`] (`adrp`/`adr` relative
/// tables); a pass decodes each target's continuation with the existing
/// [`Walker::run`] (so case bodies decode normally) and registers the
/// targets for block splitting. Continuation decoding can surface further
/// indirect sites, which join the same ascending worklist. Single-slot
/// sites contribute at most one edge ([`MAX_INFERRED_PER_SITE`], singleton
/// by construction); table sites contribute up to
/// [`MAX_TABLE_ENTRIES_PER_SITE`] unique edges. Past `max_edges` (normally
/// [`MAX_INFERRED_EDGES`]) sites stay unresolved with `truncated` set and
/// each omission counted, never silently clipped.
///
/// # Errors
/// [`Error::Limit`] when continuation decoding exceeds the analysis
/// instruction budget (hard budgets stay errors, as in [`Walker::run`]).
pub(super) fn resolve_indirect_jumps(
    walk: &mut Walker,
    arch: Arch,
    format: BinaryFormat,
    space: &AddrSpace,
    entries: &[u64],
    max_edges: usize,
) -> Result<InferredJumps> {
    let mut pairs: Vec<(u64, u64)> = Vec::new();
    let mut slots: Vec<(u64, u64)> = Vec::new();
    let mut processed: BTreeSet<u64> = BTreeSet::new();
    // Ascending worklist (the old scan's `next()` pick was the smallest
    // unprocessed address): one initial pass over diagnostics, then only
    // the newly surfaced sites each continuation `run` reports.
    let mut pending: BTreeSet<u64> = walk
        .diagnostics
        .iter()
        .filter(|d| d.kind == DiagnosticKind::UnresolvedIndirectJump)
        .map(|d| d.addr)
        .collect();
    let mut truncated = false;
    let mut omitted: usize = 0;
    while let Some(site) = pending.pop_first() {
        // Each site contributes at most one single-slot edge, or one table
        // row set; the check returns at most one resolution per visit and
        // the processed set keeps sites single-visit.
        let inserted = processed.insert(site);
        debug_assert!(inserted);
        if let Some(target) =
            resolve_indirect_site(arch, format, space, &walk.decoded, entries, site)
        {
            if pairs.len() >= max_edges {
                truncated = true;
                omitted += 1;
                continue;
            }
            pairs.push((site, target));
            for fresh in walk.run(vec![(target, arch)])? {
                if !processed.contains(&fresh) {
                    pending.insert(fresh);
                }
            }
            walk.jump_targets.insert(target);
        } else if let Some(table) = resolve_table_site(arch, space, &walk.decoded, entries, site)
            .or_else(|| resolve_pie_table_site(arch, space, &walk.decoded, entries, site))
            .or_else(|| resolve_msvc_table_site(arch, space, &walk.decoded, entries, site))
            .or_else(|| resolve_thumb_table_site(arch, space, &walk.decoded, entries, site))
            .or_else(|| resolve_aarch64_table_site(arch, space, &walk.decoded, entries, site))
        {
            let cost = table.targets.len();
            if pairs.len().saturating_add(cost) > max_edges {
                truncated = true;
                omitted += cost;
                continue;
            }
            for target in &table.targets {
                pairs.push((site, *target));
                walk.jump_targets.insert(*target);
            }
            for slot in &table.slots {
                slots.push((site, *slot));
            }
            for fresh in walk.run(table.targets.iter().map(|&t| (t, arch)).collect())? {
                if !processed.contains(&fresh) {
                    pending.insert(fresh);
                }
            }
        }
    }
    // Unique by construction: single-slot sites resolve once, table
    // targets are a per-site set, and each site takes the first matching
    // shape.
    debug_assert_eq!(pairs.iter().collect::<BTreeSet<_>>().len(), pairs.len());
    Ok(InferredJumps {
        pairs,
        slots,
        truncated,
        omitted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::engine::analysis::seeds::{AddrSpace, authoritative_seeds, prologue_seeds};
    use crate::engine::analysis::walk::Walker;
    use crate::engine::analysis::{AnalyzeOptions, MAX_INFERRED_EDGES};
    use crate::format::loader::{BinaryFormat, RawOptions, load_raw};

    /// Drive Pass A plus entry computation over `bytes`, then resolve with
    /// an explicit edge budget. Mirrors [`analyze`] without block building.
    fn run_inferred_cap(
        bytes: &[u8],
        max_edges: usize,
    ) -> (Vec<(u64, u64)>, bool, usize, Vec<u64>) {
        let bin = load_raw(
            bytes,
            RawOptions {
                base: 0x1000,
                arch: Arch::X86_32,
                entry: Some(0x1000),
            },
        )
        .expect("raw loads");
        let space = AddrSpace::new(&bin);
        let mut walk = Walker::new(&space);
        let seeds = authoritative_seeds(&space, &bin, &[], AnalyzeOptions::default()).0;
        walk.run(seeds.clone()).expect("round one walks");
        let seeds2 = prologue_seeds(Arch::X86_32, &space, |va| walk.decoded.contains_key(&va))
            .expect("prologue scans");
        walk.run(seeds2.iter().map(|&a| (a, Arch::X86_32)).collect())
            .expect("round two walks");
        let mut entries: BTreeSet<u64> = BTreeSet::new();
        for s in seeds.iter().map(|(a, _)| a).chain(seeds2.iter()) {
            if walk.decoded.contains_key(s) {
                entries.insert(*s);
            }
        }
        let targets: Vec<u64> = walk.call_targets.iter().copied().collect();
        for t in targets {
            if walk.decoded.contains_key(&t) {
                entries.insert(t);
            }
        }
        let entry_list: Vec<u64> = entries.into_iter().collect();
        let jumps = resolve_indirect_jumps(
            &mut walk,
            Arch::X86_32,
            BinaryFormat::Raw,
            &space,
            &entry_list,
            max_edges,
        )
        .expect("resolution walks");
        (jumps.pairs, jumps.truncated, jumps.omitted, entry_list)
    }

    #[test]
    fn inferred_cap_reports_omissions_without_clipping() {
        // Two Pass-A-visible single-slot sites (x86-32, 27 bytes): the
        // entry calls 0x1010, each site jumps through its own slot at a
        // same-function ret.
        let bytes = vec![
            0xE8, 0x0B, 0x00, 0x00, 0x00, // 0x1000: call 0x1010
            0xFF, 0x25, 0x0B, 0x10, 0x00, 0x00, // 0x1005: jmp [0x100b]
            0x0F, 0x10, 0x00, 0x00, // 0x100b: dd 0x100f
            0xC3, // 0x100f: ret
            0xFF, 0x25, 0x16, 0x10, 0x00, 0x00, // 0x1010: jmp [0x1016]
            0x1A, 0x10, 0x00, 0x00, // 0x1016: dd 0x101a
            0xC3, // 0x101a: ret
        ];
        assert_eq!(bytes.len(), 27);
        // A budget of one resolves the first site and counts the skip
        // explicitly; the skipped site is left for the caller unresolved.
        let (pairs, truncated, omitted, entries) = run_inferred_cap(&bytes, 1);
        assert_eq!(entries, [0x1000, 0x1010]);
        assert_eq!(pairs, [(0x1005, 0x100F)]);
        assert!(truncated);
        assert_eq!(omitted, 1);
        // A full budget resolves both with clean accounting.
        let (pairs, truncated, omitted, _) = run_inferred_cap(&bytes, MAX_INFERRED_EDGES);
        assert_eq!(pairs, [(0x1005, 0x100F), (0x1010, 0x101A)]);
        assert!(!truncated);
        assert_eq!(omitted, 0);
    }

    #[test]
    fn table_cap_counts_unique_edges_against_shared_budget() {
        // One guarded x86-32 table site (base 0x1000): two slots, two
        // unique same-function ret targets, probe slot past the cap
        // window holding nop bytes (unmapped value, exact end).
        let mut bytes = vec![
            0x83, 0xF8, 0x01, // 0x1000: cmp eax,1
            0x73, 0x07, // 0x1003: jae 0x100c
            0xFF, 0x24, 0x85, 0x12, 0x10, 0x00, 0x00, // 0x1005: jmp [eax*4+0x1012]
            0xB8, 0x01, 0x00, 0x00, 0x00, // 0x100c: mov eax,1
            0xC3, // 0x1011: ret
            0x22, 0x10, 0x00, 0x00, // 0x1012: slot 0 -> 0x1022
            0x23, 0x10, 0x00, 0x00, // 0x1016: slot 1 -> 0x1023
        ];
        bytes.extend([0x90; 8]); // 0x101a: probe window (value unmapped)
        bytes.extend([0xC3, 0xC3]); // 0x1022/0x1023: bodies
        assert_eq!(bytes.len(), 36);
        // A budget below the unique-edge cost skips the whole site and
        // counts every edge that would have resolved, never a prefix.
        let (pairs, truncated, omitted, entries) = run_inferred_cap(&bytes, 1);
        assert_eq!(entries, [0x1000]);
        assert!(pairs.is_empty());
        assert!(truncated);
        assert_eq!(omitted, 2);
        // A full budget resolves both edges with clean accounting.
        let (pairs, truncated, omitted, _) = run_inferred_cap(&bytes, MAX_INFERRED_EDGES);
        assert_eq!(pairs, [(0x1005, 0x1022), (0x1005, 0x1023)]);
        assert!(!truncated);
        assert_eq!(omitted, 0);
    }
}
