use super::model::{AnalyzeOptions, Diagnostic, SeedMode, UserSeed};
use super::noreturn::Flow;
use super::{MAX_POINTER_SEEDS, MAX_SEEDS};
use crate::arch::Arch;
use crate::decode::disasm::Insn;
use crate::error::{Error, Result};
use crate::format::loader::{ArmHints, BinaryFormat, LoadedBinary, Section, Segment};
use memchr::{memchr2, memchr3};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

/// Resolve a string hit's section name and executability.
///
/// The first section containing `vaddr` wins; hits outside every section
/// (raw blobs, which have no table) inherit their segment's flags, and
/// unmapped hits fail open as non-executable data.
pub(super) fn locate_hit(
    sections: &[Section],
    seg: &Segment,
    vaddr: Option<u64>,
) -> (Option<String>, bool) {
    let Some(va) = vaddr else {
        return (None, false);
    };
    if let Some(sec) = sections
        .iter()
        .find(|s| va >= s.vaddr && va.wrapping_sub(s.vaddr) < s.size)
    {
        return (Some(sec.name.clone()), sec.executable);
    }
    (None, seg.executable)
}

/// Addressable view over loaded segments.
pub(super) struct AddrSpace<'a> {
    exec: Vec<&'a Segment>,
    pub(super) all: Vec<&'a Segment>,
    pub(super) hints: &'a ArmHints,
}

impl<'a> AddrSpace<'a> {
    pub(super) fn new(bin: &'a LoadedBinary) -> Self {
        let mut exec: Vec<&Segment> = bin.segments.iter().filter(|s| s.executable).collect();
        exec.sort_by_key(|s| s.vaddr);
        let mut all: Vec<&Segment> = bin.segments.iter().collect();
        all.sort_by_key(|s| s.vaddr);
        Self {
            exec,
            all,
            hints: &bin.arm_hints,
        }
    }

    fn seg_at(segs: &[&'a Segment], va: u64) -> Option<&'a Segment> {
        let idx = segs.partition_point(|s| s.vaddr <= va);
        segs.get(idx.checked_sub(1)?)
            .filter(|s| va.wrapping_sub(s.vaddr) < s.mem_size)
            .copied()
    }

    /// File-backed bytes at `va` within an executable segment, if any.
    pub(super) fn code_bytes(&self, va: u64) -> Option<&'a [u8]> {
        let seg = Self::seg_at(&self.exec, va)?;
        let off = va.wrapping_sub(seg.vaddr) as usize;
        seg.data.get(off..)
    }

    /// Exactly `len` file-backed bytes at `va` within a single segment, if
    /// any.
    ///
    /// Data slots live outside executable segments, so unlike
    /// [`AddrSpace::code_bytes`] every segment is eligible; unlike
    /// `bytes_at` this never zero-pads. BSS/zero-fill tails, truncated
    /// tables, and cross-segment spans report `None` so the single-slot
    /// resolver rejects them instead of reading phantom bytes.
    pub(super) fn file_bytes_at(&self, va: u64, len: usize) -> Option<&'a [u8]> {
        for seg in &self.all {
            let Some(off) = va.checked_sub(seg.vaddr) else {
                continue;
            };
            let Ok(off) = usize::try_from(off) else {
                continue;
            };
            let Some(end) = off.checked_add(len) else {
                continue;
            };
            if end <= seg.data.len() {
                return seg.data.get(off..end);
            }
        }
        None
    }

    /// Whether `va` lies in any loaded segment (backed or zero-fill).
    pub(super) fn contains(&self, va: u64) -> bool {
        Self::seg_at(&self.all, va).is_some()
    }

    fn first_exec_base(&self) -> Option<u64> {
        self.exec.iter().map(|s| s.vaddr).min()
    }
}

/// Decode the single instruction at `va`.
///
/// Returns `None` when `va` has no executable bytes or they do not decode;
/// undecodable bytes end that path, they are not an error. Decodes only the
/// first instruction via [`crate::decode::disasm::disasm_first`]: trailing bytes
/// cannot change the first decode, so no shrink-and-retry window over the
/// whole executable tail is needed.
pub(super) fn decode_one(arch: Arch, space: &AddrSpace, va: u64) -> Result<Option<Insn>> {
    let bytes = match space.code_bytes(va) {
        Some(b) if !b.is_empty() => b,
        _ => return Ok(None),
    };
    match crate::decode::disasm::disasm_first(arch, bytes, va) {
        Ok(v) => Ok(v),
        Err(Error::Invalid(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(super) struct Decoded {
    pub(super) insn: Insn,
    pub(super) flow: Flow,
    /// Disassembler target this address decoded with: the project arch,
    /// a Thumb-mode ARM seed, a mode-switch edge target, or a user seed's
    /// explicit [`SeedMode`] propagated along its walk.
    pub(super) arch: Arch,
}

/// Normalize a seed address for `arch`, clearing the ARM Thumb
/// interworking bit.
///
/// On ARM ELF, `e_entry` and `STT_FUNC` values carry bit 0 set for Thumb
/// functions, but ARM containers decode as [`Arch::Arm32`]: an odd seed
/// would read misaligned garbage. Returns the (possibly masked) address
/// plus whether the bit was set; [`arm_seed`] turns a set bit into a
/// Thumb-mode seed.
pub(super) fn normalize_arm_seed(arch: Arch, addr: u64) -> (u64, bool) {
    if arch == Arch::Arm32 && addr & 1 == 1 {
        (addr & !1, true)
    } else {
        (addr, false)
    }
}

/// Whether `va` lies in one of the sorted `(start, end)` mapping `ranges`.
fn range_contains(ranges: &[(u64, u64)], va: u64) -> bool {
    let idx = ranges.partition_point(|(start, _)| *start <= va);
    idx.checked_sub(1).is_some_and(|i| va < ranges[i].1)
}

/// Canonical address plus decode mode for one ARM seed.
///
/// The Thumb bit (bit 0), a loader Thumb-function mark, or a `$t`
/// mapping range selects [`Arch::Thumb`]; anything else keeps the project
/// arch. Non-ARM projects pass through unchanged.
pub(super) fn arm_seed(bin: &LoadedBinary, addr: u64) -> (u64, Arch) {
    if bin.arch != Arch::Arm32 {
        return (addr, bin.arch);
    }
    let (canon, bit) = normalize_arm_seed(bin.arch, addr);
    let thumb = bit
        || bin.arm_hints.thumb_seeds.binary_search(&canon).is_ok()
        || range_contains(&bin.arm_hints.thumb_ranges, canon);
    (canon, if thumb { Arch::Thumb } else { bin.arch })
}

/// Mode of the mapping range starting exactly at `va`, if any.
///
/// Linear fallthrough never changes mode (see [`Walker::run`]): when the
/// next address opens a range of the other mode, that range has its own
/// seed and the path stops here instead of decoding Thumb bytes as ARM
/// (or vice versa).
pub(super) fn range_start_mode(hints: &ArmHints, va: u64) -> Option<Arch> {
    if hints
        .thumb_ranges
        .binary_search_by_key(&va, |(start, _)| *start)
        .is_ok()
    {
        Some(Arch::Thumb)
    } else if hints
        .arm_ranges
        .binary_search_by_key(&va, |(start, _)| *start)
        .is_ok()
    {
        Some(Arch::Arm32)
    } else {
        None
    }
}

/// Aligned pointer-scan seeds: pointer-sized values in non-executable
/// data landing on decodable executable code.
///
/// Scans every non-executable segment at VA-aligned pointer strides (8
/// bytes on 64-bit targets, 4 otherwise), reading little-endian values.
/// A value seeds only when it lies in executable file-backed bytes that
/// decode via [`crate::decode::disasm::disasm_first`]. Zeroes, unmapped targets,
/// and undecodable targets are skipped, never guessed. Output is sorted,
/// deduplicated, and stops at [`MAX_POINTER_SEEDS`].
///
/// Lower confidence than table-derived seeds (vtables and callback tables
/// share the shape with stray pointers), so callers gate it behind
/// [`AnalyzeOptions::pointer_scan`].
pub(super) fn pointer_seeds(space: &AddrSpace, bin: &LoadedBinary) -> Vec<(u64, Arch)> {
    let ptr: usize = match bin.arch {
        Arch::X86_64 | Arch::Aarch64 | Arch::Riscv64 | Arch::Ppc64 => 8,
        _ => 4,
    };
    let mut out: Vec<(u64, Arch)> = Vec::new();
    for seg in &space.all {
        if seg.executable || seg.data.is_empty() {
            continue;
        }
        let misalign = (seg.vaddr % ptr as u64) as usize;
        let mut off = if misalign == 0 { 0 } else { ptr - misalign };
        while off.saturating_add(ptr) <= seg.data.len() {
            if out.len() >= MAX_POINTER_SEEDS {
                break;
            }
            let raw = &seg.data[off..off + ptr];
            let target: u64 = if ptr == 8 {
                u64::from_le_bytes(raw.try_into().unwrap_or([0; 8]))
            } else {
                u64::from(u32::from_le_bytes(raw.try_into().unwrap_or([0; 4])))
            };
            off += ptr;
            if target == 0 {
                continue;
            }
            // A set Thumb bit selects Thumb decode first (ARM vtables hold
            // odd function pointers); anything else decodes as the project
            // arch. The first mode that decodes wins.
            let (canon, bit) = normalize_arm_seed(bin.arch, target);
            if canon == 0 {
                continue;
            }
            let modes: &[Arch] = if bit {
                &[Arch::Thumb, Arch::Arm32]
            } else {
                &[bin.arch]
            };
            let Some(bytes) = space.code_bytes(canon) else {
                continue;
            };
            for mode in modes {
                if matches!(
                    crate::decode::disasm::disasm_first(*mode, bytes, canon),
                    Ok(Some(_))
                ) {
                    out.push((canon, *mode));
                    break;
                }
            }
        }
        if out.len() >= MAX_POINTER_SEEDS {
            break;
        }
    }
    out.sort_by_key(|(a, _)| *a);
    out.dedup();
    out.truncate(MAX_POINTER_SEEDS);
    out
}

// Mach-O header symbols mark the mach_header, not code.

const MACHO_HEADER_SYMBOLS: &[&str] = &[
    "__mh_execute_header",
    "__mh_dylib_header",
    "__mh_bundle_header",
    "__mh_dylinker_header",
    "__mh_object_header",
    "__mh_preload_header",
];

/// Seed addresses from the entry point, exports, symbol-table entries,
/// ARM mapping ranges, Mach-O stub entries, `.pdata`/`TLS`/init/
/// `LC_FUNCTION_STARTS` tables, and optional pointer-scan hits resolving
/// to executable code, plus user seeds from `define-func`. When none
/// exists (raw blobs, stripped objects), the first executable byte seeds
/// analysis so some function is always found.
///
/// Every seed carries its decode mode: the project arch, or Thumb on
/// 32-bit ARM when the seed's Thumb bit is set, a loader Thumb-function
/// mark names it, or a `$t` mapping range covers it (see [`arm_seed`]).
/// Mapping range starts seed their own mode so interworking boundaries
/// decode correctly even when nothing calls them. Same-address seeds
/// under different arches both queue; the walk decodes first-wins from a
/// stably address-sorted stack, so an explicit user mode wins over the
/// project-arch seed.
///
/// User seeds carry an explicit [`SeedMode`] instead: `Thumb` decodes as
/// Thumb (bit cleared), `Arm` masks to ARM. Modes only apply on 32-bit
/// ARM; elsewhere the project arch decodes (the project boundary rejects
/// modes there, so this is a backstop for direct API use, never a silent
/// success).
///
/// Table seeds (`.pdata` starts, TLS callbacks, ELF init/fini,
/// `LC_FUNCTION_STARTS`) are authoritative and always on; pointer-scan
/// hits join only when `options.pointer_scan` holds.
pub(super) fn authoritative_seeds(
    space: &AddrSpace,
    bin: &LoadedBinary,
    user: &[UserSeed],
    options: AnalyzeOptions,
) -> (Vec<(u64, Arch)>, Vec<Diagnostic>) {
    let mut seeds: Vec<(u64, Arch)> = Vec::new();
    let push = |seeds: &mut Vec<(u64, Arch)>, addr: u64, arch: Arch| {
        if seeds.len() < MAX_SEEDS && space.code_bytes(addr).is_some() {
            seeds.push((addr, arch));
        }
    };
    if let Some(entry) = bin.entry {
        let (addr, mode) = arm_seed(bin, entry);
        push(&mut seeds, addr, mode);
    }
    for exp in &bin.exports {
        if bin.format == BinaryFormat::MachO && MACHO_HEADER_SYMBOLS.contains(&exp.name.as_str()) {
            continue;
        }
        if let Some(addr) = exp.address {
            let (addr, mode) = arm_seed(bin, addr);
            push(&mut seeds, addr, mode);
        }
    }
    // Symbol-table code addresses (locals included): the only seed path
    // for static functions nothing calls. Loader-canonical already
    // (Thumb bit cleared); the mode still comes from the bit and the
    // loader's Thumb-function marks (see `arm_seed`).
    for sym in &bin.symbols {
        if bin.format == BinaryFormat::MachO && MACHO_HEADER_SYMBOLS.contains(&sym.name.as_str()) {
            continue;
        }
        let (addr, mode) = arm_seed(bin, sym.address);
        push(&mut seeds, addr, mode);
    }
    // Mapping ranges: each region start seeds its own mode.
    for (start, _) in &bin.arm_hints.thumb_ranges {
        push(&mut seeds, *start, Arch::Thumb);
    }
    for (start, _) in &bin.arm_hints.arm_ranges {
        push(&mut seeds, *start, bin.arch);
    }
    // PE `.pdata` starts: exact starts for every non-leaf function.
    for (start, _) in &bin.pdata_funcs {
        let (addr, mode) = arm_seed(bin, *start);
        push(&mut seeds, addr, mode);
    }
    // PE TLS callbacks: malware anti-debug entry points.
    for addr in &bin.tls_callbacks {
        let (addr, mode) = arm_seed(bin, *addr);
        push(&mut seeds, addr, mode);
    }
    // ELF init/fini addresses: constructors and destructors nothing calls.
    for addr in &bin.init_funcs {
        let (addr, mode) = arm_seed(bin, *addr);
        push(&mut seeds, addr, mode);
    }
    // Mach-O `LC_FUNCTION_STARTS`: exact starts off the `__TEXT` base.
    for addr in &bin.func_starts {
        let (addr, mode) = arm_seed(bin, *addr);
        push(&mut seeds, addr, mode);
    }
    // Debug info (DWARF subprograms, PDB publics/procedures): exact
    // compiler-emitted starts.
    for f in &bin.debug_funcs {
        let (addr, mode) = arm_seed(bin, f.address);
        push(&mut seeds, addr, mode);
    }
    // Pointer scan (opt-in): aligned data pointers to decodable code.
    if options.pointer_scan {
        for (addr, mode) in pointer_seeds(space, bin) {
            if seeds.len() >= MAX_SEEDS {
                break;
            }
            push(&mut seeds, addr, mode);
        }
    }
    // Mach-O stub entries carry their import's address (see
    // `LoadedBinary.imports`): seeding them makes each stub its own
    // function even when no call targets it. Unmapped imports
    // (`address: None`) contribute nothing. PE/ELF addresses are data
    // slots, never code, so they must not seed.
    if bin.format == BinaryFormat::MachO {
        for imp in &bin.imports {
            if let Some(addr) = imp.address {
                push(&mut seeds, addr, bin.arch);
            }
        }
    }
    if seeds.is_empty()
        && let Some(base) = space.first_exec_base()
    {
        seeds.push((base, bin.arch));
    }
    seeds.sort_by_key(|(a, _)| *a);
    seeds.dedup();
    // User seeds join the authoritative set with their explicit decode
    // mode: an agent assertion that there is code at an address the
    // loader never seeded (shellcode, firmware vectors, obfuscated code,
    // missed callbacks). Modes only apply on 32-bit ARM; elsewhere the
    // project arch decodes (the project boundary rejects modes there, so
    // this is a backstop for direct API use, never a silent success).
    let mixed = matches!(bin.arch, Arch::Arm32 | Arch::Thumb);
    for s in user {
        if seeds.len() >= MAX_SEEDS {
            break;
        }
        let seed_arch = match (mixed, s.mode) {
            (true, Some(m)) => m.arch(),
            _ => bin.arch,
        };
        let addr = match (bin.arch, s.mode) {
            (Arch::Arm32, Some(SeedMode::Thumb)) => s.addr & !1,
            (Arch::Arm32, _) => normalize_arm_seed(bin.arch, s.addr).0,
            _ => s.addr,
        };
        if space.code_bytes(addr).is_none() {
            continue;
        }
        seeds.push((addr, seed_arch));
    }
    seeds.sort_by_key(|(a, _)| *a);
    seeds.dedup();
    (seeds, Vec::new())
}

/// Prologue-scan hits outside `reached` that decode. These seed the second
/// round and become entries; hits inside already-reached code stay plain code
/// so mid-function frame setups never split their function.
///
/// Candidates stream in ascending address order through a bounded k-way
/// merge over the executable segments (see [`CandStream`]): only the heap
/// (one entry per segment), the last address, and the accepted seeds are
/// stored, so dense prologue runs cannot inflate collection memory.
/// Rejected candidates (reached or undecodable) consume no budget: the
/// emitted seeds equal the sorted, deduped, filtered prefix the old
/// collect-all pass produced. x86 inputs past the budget previously stopped
/// in collection order; they now stop in the same sorted order as
/// below-budget inputs.
pub(super) fn prologue_seeds(
    arch: Arch,
    space: &AddrSpace,
    is_reached: impl Fn(u64) -> bool,
) -> Result<Vec<u64>> {
    let mut streams: Vec<CandStream<'_>> = space
        .exec
        .iter()
        .map(|seg| CandStream::new(seg, arch))
        .collect();
    let mut heap: BinaryHeap<(Reverse<u64>, usize)> = BinaryHeap::with_capacity(streams.len());
    for (idx, stream) in streams.iter_mut().enumerate() {
        if let Some(va) = stream.next_candidate() {
            heap.push((Reverse(va), idx));
        }
    }
    let mut seeds: Vec<u64> = Vec::new();
    let mut last: Option<u64> = None;
    while seeds.len() < MAX_SEEDS {
        let Some((Reverse(va), idx)) = heap.pop() else {
            break;
        };
        if let Some(nxt) = streams[idx].next_candidate() {
            heap.push((Reverse(nxt), idx));
        }
        if last == Some(va) {
            continue;
        }
        last = Some(va);
        if !is_reached(va) && decode_one(arch, space, va)?.is_some() {
            seeds.push(va);
        }
    }
    Ok(seeds)
}

/// Multi-byte prologue patterns per architecture. Bare single-byte pushes are
/// deliberately excluded: they fire mid-function and would split functions at
/// every frame setup. `0x55`-led frames are still found via the following
/// `mov rbp, rsp`, adjusted back one byte.
fn prologue_patterns(arch: Arch) -> &'static [&'static [u8]] {
    match arch {
        Arch::X86_64 => &[
            &[0x48, 0x89, 0xE5],
            &[0x48, 0x83, 0xEC],
            &[0x48, 0x81, 0xEC],
            &[0xF3, 0x0F, 0x1E, 0xFA],
        ],
        Arch::X86_32 => &[&[0x89, 0xE5], &[0x83, 0xEC], &[0x81, 0xEC]],
        Arch::Aarch64
        | Arch::Arm32
        | Arch::Thumb
        | Arch::Riscv32
        | Arch::Riscv64
        | Arch::Mips32
        | Arch::Ppc32
        | Arch::Ppc64 => &[],
    }
}

/// How one [`CandStream`] recognizes a prologue at a byte offset.
#[derive(Debug, Clone, Copy)]
enum CandMatch {
    /// AArch64 `stp x29, x30, [sp, #imm]!` word under a mask.
    Aarch64,
    /// ARM32 `stmdb sp!, {..., lr}` word under a mask (any condition,
    /// including never-executed ones the decoder rejects).
    ArmPush,
    /// Thumb 16-bit `push {..., lr}` halfword, else the 32-bit ARM-form
    /// word, at halfword steps.
    Thumb,
    /// RISC-V `addi sp, sp, <imm>` word under a mask, else the
    /// `c.addi16sp` halfword (nonzero immediate), at halfword steps.
    Riscv,
    /// MIPS32 `addiu sp, sp, <imm>` word under a mask, at word steps.
    Mips,
    /// PowerPC `stwu rS, <imm>(r1)` big-endian word under a mask, at word
    /// steps (any source register; the base is always the stack pointer).
    Ppc,
    /// x86 byte patterns with a one-byte `push rbp`/`push ebp` step-back.
    X86,
}

/// Next offset at or after `from` (below `limit`) holding a possible x86
/// prologue first byte: `0x48`/`0xF3` on x86-64, `0x89`/`0x83`/`0x81` on
/// x86-32 (see [`prologue_patterns`]). SIMD scan via `memchr`; every
/// [`CandStream::match_at`] hit starts with one of these bytes, so skipped
/// offsets cannot match and the yielded candidates are unchanged.
fn next_x86_first_byte(arch: Arch, data: &[u8], from: usize, limit: usize) -> Option<usize> {
    let hay = data.get(from..limit)?;
    let rel = match arch {
        Arch::X86_64 => memchr2(0x48, 0xF3, hay)?,
        Arch::X86_32 => memchr3(0x89, 0x83, 0x81, hay)?,
        Arch::Aarch64
        | Arch::Arm32
        | Arch::Thumb
        | Arch::Riscv32
        | Arch::Riscv64
        | Arch::Mips32
        | Arch::Ppc32
        | Arch::Ppc64 => {
            return None;
        }
    };
    Some(from + rel)
}

/// One executable segment's prologue candidates in ascending address order.
///
/// Streams pattern matches without materializing them: offsets are visited
/// in the order their wrapped addresses sort, so merging streams with a
/// min-heap reproduces the old collect-sort-dedup order. Each address maps
/// as `vaddr.wrapping_add(offset)` (x86 additionally `wrapping_sub(1)` over
/// a leading `0x55`); offsets at or past `2^64 - vaddr` wrap low and sort
/// first, so iteration runs in two phases split at that boundary. Holds
/// only a cursor plus at most one deferred x86 edge address.
struct CandStream<'a> {
    data: &'a [u8],
    vaddr: u64,
    arch: Arch,
    kind: CandMatch,
    stride: usize,
    min_width: usize,
    split: usize,
    cur: usize,
    phase: u8,
    stash: Option<u64>,
}

impl<'a> CandStream<'a> {
    /// Stream over `seg`'s matches for `arch`, starting at the lowest
    /// sorting address.
    fn new(seg: &'a Segment, arch: Arch) -> Self {
        let (kind, stride, min_width) = match arch {
            Arch::Aarch64 => (CandMatch::Aarch64, 4, 4),
            Arch::Arm32 => (CandMatch::ArmPush, 4, 4),
            Arch::Thumb => (CandMatch::Thumb, 2, 2),
            Arch::Riscv32 | Arch::Riscv64 => (CandMatch::Riscv, 2, 2),
            Arch::Mips32 => (CandMatch::Mips, 4, 4),
            Arch::Ppc32 | Arch::Ppc64 => (CandMatch::Ppc, 4, 4),
            Arch::X86_64 | Arch::X86_32 => (CandMatch::X86, 1, 2),
        };
        let len = seg.data.len();
        // First offset whose wrapped address sorts low (`0` when `vaddr`
        // is `0`: no wrap, everything sorts in offset order).
        let wrap_off = u64::MAX.wrapping_sub(seg.vaddr).wrapping_add(1);
        let split = (wrap_off.min(len as u64) as usize)
            .div_ceil(stride)
            .saturating_mul(stride)
            .min(len);
        Self {
            data: &seg.data,
            vaddr: seg.vaddr,
            arch,
            kind,
            stride,
            min_width,
            split,
            cur: split,
            phase: 0,
            stash: None,
        }
    }

    /// Next candidate address in ascending order, if any.
    fn next_candidate(&mut self) -> Option<u64> {
        loop {
            if self.phase == 0 {
                if self.cur >= self.data.len() {
                    self.phase = 1;
                    self.cur = 0;
                    continue;
                }
                let off = if matches!(self.kind, CandMatch::X86) {
                    let Some(hit) =
                        next_x86_first_byte(self.arch, self.data, self.cur, self.data.len())
                    else {
                        self.cur = self.data.len();
                        continue;
                    };
                    self.cur = hit + 1;
                    hit
                } else {
                    let off = self.cur;
                    self.cur += self.stride;
                    off
                };
                if off + self.min_width > self.data.len() {
                    self.cur = self.data.len();
                    continue;
                }
                if let Some(va) = self.match_at(off) {
                    // An x86 step-back exactly on the wrap point lands on
                    // `u64::MAX`, which sorts after the high run: defer it
                    // past phase 1. Only x86 adjusts, so other kinds never
                    // take this branch.
                    if matches!(self.kind, CandMatch::X86)
                        && va == u64::MAX
                        && self.vaddr.wrapping_add(off as u64) == 0
                    {
                        self.stash = Some(va);
                        continue;
                    }
                    return Some(va);
                }
            } else if self.phase == 1 {
                if self.cur >= self.split {
                    self.phase = 2;
                    continue;
                }
                let off = if matches!(self.kind, CandMatch::X86) {
                    let Some(hit) = next_x86_first_byte(self.arch, self.data, self.cur, self.split)
                    else {
                        self.cur = self.split;
                        continue;
                    };
                    self.cur = hit + 1;
                    hit
                } else {
                    let off = self.cur;
                    self.cur += self.stride;
                    off
                };
                if off + self.min_width > self.data.len() {
                    self.cur = self.split;
                    continue;
                }
                if let Some(va) = self.match_at(off) {
                    return Some(va);
                }
            } else {
                return self.stash.take();
            }
        }
    }

    /// Candidate address at `off`, if the bytes match. Bounds-checked per
    /// pattern; mirrors the old eager scan's match rules exactly.
    fn match_at(&self, off: usize) -> Option<u64> {
        let va = self.vaddr.wrapping_add(off as u64);
        match self.kind {
            CandMatch::Aarch64 => {
                let raw = self.data.get(off..off + 4)?;
                let w = u32::from_le_bytes(raw.try_into().ok()?);
                ((w & 0xFFC0_7FFF) == 0xA980_7BFD).then_some(va)
            }
            CandMatch::ArmPush => {
                let raw = self.data.get(off..off + 4)?;
                let w = u32::from_le_bytes(raw.try_into().ok()?);
                is_arm_push_lr(w).then_some(va)
            }
            CandMatch::Thumb => {
                let raw = self.data.get(off..off + 2)?;
                let hw = u16::from_le_bytes(raw.try_into().ok()?);
                if (hw & 0xFF00) == 0xB500 && (hw & 0x0100) != 0 {
                    Some(va)
                } else if off + 4 <= self.data.len() {
                    let raw = self.data.get(off..off + 4)?;
                    let w = u32::from_le_bytes(raw.try_into().ok()?);
                    is_arm_push_lr(w).then_some(va)
                } else {
                    None
                }
            }
            CandMatch::Riscv => {
                let raw = self.data.get(off..off + 2)?;
                let hw = u16::from_le_bytes(raw.try_into().ok()?);
                if is_riscv_c_addi16sp(hw) {
                    Some(va)
                } else if off + 4 <= self.data.len() {
                    let raw = self.data.get(off..off + 4)?;
                    let w = u32::from_le_bytes(raw.try_into().ok()?);
                    is_riscv_addi_sp(w).then_some(va)
                } else {
                    None
                }
            }
            CandMatch::Mips => {
                let raw = self.data.get(off..off + 4)?;
                let w = u32::from_le_bytes(raw.try_into().ok()?);
                is_mips_addiu_sp(w).then_some(va)
            }
            CandMatch::X86 => {
                for pat in prologue_patterns(self.arch) {
                    let Some(win) = self.data.get(off..off + pat.len()) else {
                        continue;
                    };
                    if win == *pat {
                        // `push rbp`/`push ebp` is 0x55 on both x86 targets.
                        if off > 0 && self.data[off - 1] == 0x55 {
                            return Some(va.wrapping_sub(1));
                        }
                        return Some(va);
                    }
                }
                None
            }
            CandMatch::Ppc => {
                let raw = self.data.get(off..off + 4)?;
                let w = u32::from_be_bytes(raw.try_into().ok()?);
                is_ppc_stwu_sp(w).then_some(va)
            }
        }
    }
}

/// Whether a word is `stmdb sp!, {..., lr}` (any condition): the ARM32
/// frame-setup push, also valid as the 32-bit Thumb `push` encoding.
fn is_arm_push_lr(word: u32) -> bool {
    (word & 0x0FFF_4000) == 0x092D_4000
}

/// Whether a word is RISC-V `addi sp, sp, <imm>` for any 12-bit immediate:
/// the standard frame-setup prologue. The low 20 bits are fixed (rs1 and
/// rd both `sp`, `funct3` zero, `OP-IMM` opcode); the immediate rides in
/// the high 12.
fn is_riscv_addi_sp(word: u32) -> bool {
    word & 0x000F_FFFF == 0x0001_0113
}

/// Whether a halfword is RISC-V `c.addi16sp <nzimm>` with a nonzero
/// 16-aligned immediate: the compressed frame-setup prologue. The
/// all-zero immediate is the reserved encoding, never a prologue.
fn is_riscv_c_addi16sp(hw: u16) -> bool {
    hw & 0xEF83 == 0x6101 && hw & 0x107C != 0
}

/// Whether a word is MIPS32 `addiu sp, sp, <imm>` for any 16-bit
/// immediate: the standard frame-setup prologue. The high 16 bits are
/// fixed (opcode `addiu`, rs and rt both `sp`); the immediate rides in
/// the low 16.
fn is_mips_addiu_sp(word: u32) -> bool {
    word & 0xFFFF_0000 == 0x27BD_0000
}

/// Whether a big-endian word is PowerPC `stwu rS, <imm>(r1)` for any
/// source register and any 16-bit immediate: the standard frame-setup
/// prologue (store with update off the stack pointer `r1`). The opcode
/// (`stwu`) and base register (`r1`) are fixed; the source register and
/// immediate ride in the remaining fields.
fn is_ppc_stwu_sp(word: u32) -> bool {
    word & 0xFC1F_0000 == 0x9401_0000
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeSet;

    use crate::engine::analysis::MAX_SEEDS;

    /// Eager pre-fix oracle: collect every candidate, sort, dedup, filter,
    /// cap. For ARM this is verbatim the old behavior; for x86 it is the
    /// specified sorted-prefix contract (the old code stopped over-budget
    /// inputs in collection order instead of sorting).
    fn oracle_seeds(arch: Arch, space: &AddrSpace, reached: &BTreeSet<u64>) -> Result<Vec<u64>> {
        let mut out: Vec<u64> = Vec::new();
        for seg in &space.exec {
            if arch == Arch::Aarch64 {
                let mut off = 0usize;
                while off + 4 <= seg.data.len() {
                    let raw = seg.data.get(off..off + 4).expect("word in bounds");
                    let w = u32::from_le_bytes(raw.try_into().expect("word converts"));
                    if (w & 0xFFC0_7FFF) == 0xA980_7BFD {
                        out.push(seg.vaddr.wrapping_add(off as u64));
                    }
                    off += 4;
                }
                continue;
            }
            if arch == Arch::Arm32 {
                let mut off = 0usize;
                while off + 4 <= seg.data.len() {
                    let raw = seg.data.get(off..off + 4).expect("word in bounds");
                    let w = u32::from_le_bytes(raw.try_into().expect("word converts"));
                    if is_arm_push_lr(w) {
                        out.push(seg.vaddr.wrapping_add(off as u64));
                    }
                    off += 4;
                }
                continue;
            }
            if arch == Arch::Thumb {
                let mut off = 0usize;
                while off + 2 <= seg.data.len() {
                    let raw = seg.data.get(off..off + 2).expect("halfword in bounds");
                    let hw = u16::from_le_bytes(raw.try_into().expect("halfword converts"));
                    if (hw & 0xFF00) == 0xB500 && (hw & 0x0100) != 0 {
                        out.push(seg.vaddr.wrapping_add(off as u64));
                    } else if off + 4 <= seg.data.len() {
                        let raw = seg.data.get(off..off + 4).expect("word in bounds");
                        let w = u32::from_le_bytes(raw.try_into().expect("word converts"));
                        if is_arm_push_lr(w) {
                            out.push(seg.vaddr.wrapping_add(off as u64));
                        }
                    }
                    off += 2;
                }
                continue;
            }
            if arch == Arch::Riscv32 || arch == Arch::Riscv64 {
                let mut off = 0usize;
                while off + 2 <= seg.data.len() {
                    let raw = seg.data.get(off..off + 2).expect("halfword in bounds");
                    let hw = u16::from_le_bytes(raw.try_into().expect("halfword converts"));
                    if is_riscv_c_addi16sp(hw) {
                        out.push(seg.vaddr.wrapping_add(off as u64));
                    } else if off + 4 <= seg.data.len() {
                        let raw = seg.data.get(off..off + 4).expect("word in bounds");
                        let w = u32::from_le_bytes(raw.try_into().expect("word converts"));
                        if is_riscv_addi_sp(w) {
                            out.push(seg.vaddr.wrapping_add(off as u64));
                        }
                    }
                    off += 2;
                }
                continue;
            }
            if arch == Arch::Mips32 {
                let mut off = 0usize;
                while off + 4 <= seg.data.len() {
                    let raw = seg.data.get(off..off + 4).expect("word in bounds");
                    let w = u32::from_le_bytes(raw.try_into().expect("word converts"));
                    if is_mips_addiu_sp(w) {
                        out.push(seg.vaddr.wrapping_add(off as u64));
                    }
                    off += 4;
                }
                continue;
            }
            for pat in prologue_patterns(arch) {
                for (i, win) in seg.data.windows(pat.len()).enumerate() {
                    if win != *pat {
                        continue;
                    }
                    let mut va = seg.vaddr.wrapping_add(i as u64);
                    if i > 0 && seg.data[i - 1] == 0x55 {
                        va = va.wrapping_sub(1);
                    }
                    out.push(va);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        let mut seeds: Vec<u64> = Vec::new();
        for va in out {
            if seeds.len() >= MAX_SEEDS {
                break;
            }
            if !reached.contains(&va) && decode_one(arch, space, va)?.is_some() {
                seeds.push(va);
            }
        }
        Ok(seeds)
    }

    fn seed_test_binary(arch: Arch, entry: Option<u64>, segs: Vec<(u64, Vec<u8>)>) -> LoadedBinary {
        LoadedBinary {
            format: crate::format::loader::BinaryFormat::Raw,
            arch,
            entry,
            segments: segs
                .into_iter()
                .map(|(vaddr, data)| Segment {
                    vaddr,
                    mem_size: data.len() as u64,
                    data,
                    readable: true,
                    writable: false,
                    executable: true,
                })
                .collect(),
            sections: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            symbols: Vec::new(),
            pdata_funcs: Vec::new(),
            tls_callbacks: Vec::new(),
            init_funcs: Vec::new(),
            func_starts: Vec::new(),
            debug_funcs: Vec::new(),
            relocatable: false,
            arm_hints: Default::default(),
            rebase_xrefs: Vec::new(),
        }
    }

    /// One match (`M`), decoder-rejected match (`U`), or junk (`J`) unit.
    fn seed_words(arch: Arch) -> (&'static [u8], &'static [u8], &'static [u8]) {
        match arch {
            Arch::Aarch64 => (
                &[0xFD, 0x7B, 0x80, 0xA9],
                &[0xFD, 0x7B, 0x80, 0xA9],
                &[0x1F, 0x20, 0x03, 0xD5],
            ),
            Arch::Arm32 => (
                &[0xF0, 0x40, 0x2D, 0xE9],
                &[0xF0, 0x40, 0x2D, 0xF9],
                &[0x1E, 0xFF, 0x2F, 0xE1],
            ),
            Arch::Thumb => (&[0xF0, 0xB5], &[0xF0, 0xB5], &[0x00, 0xBF]),
            // `addi sp, sp, -16`; the reserved `c.addi16sp` zero-immediate
            // form still decodes (no rejected form exists, so U behaves
            // as a second M, like Aarch64); `c.unimp` junk.
            Arch::Riscv32 | Arch::Riscv64 => {
                (&[0x13, 0x01, 0x01, 0xFF], &[0x01, 0x61], &[0x00, 0x00])
            }
            // `addiu sp, sp, -16`; every masked word decodes (no rejected
            // form exists, so U behaves as a second M, like Aarch64);
            // all-set junk.
            Arch::Mips32 => (
                &[0xF0, 0xFF, 0xBD, 0x27],
                &[0xF0, 0xFF, 0xBD, 0x27],
                &[0xFF, 0xFF, 0xFF, 0xFF],
            ),
            // `stwu r1, -16(r1)` big-endian; every masked word decodes (no
            // rejected form exists, so U behaves as a second M, like
            // Aarch64); all-set junk.
            Arch::Ppc32 | Arch::Ppc64 => (
                &[0x94, 0x21, 0xFF, 0xF0],
                &[0x94, 0x21, 0xFF, 0xF0],
                &[0xFF, 0xFF, 0xFF, 0xFF],
            ),
            Arch::X86_64 => (&[0x48, 0x89, 0xE5], &[0x48, 0x89, 0xE5], &[0x90]),
            Arch::X86_32 => (&[0x89, 0xE5], &[0x89, 0xE5], &[0x90]),
        }
    }

    /// Adversarial layout: out-of-order file order, an overlap with
    /// identical bytes (duplicate addresses), a wrapped segment, empty and
    /// short segments, and a zero-based segment.
    fn tricky_segments(arch: Arch) -> Vec<(u64, Vec<u8>)> {
        let (m, u, j) = seed_words(arch);
        let mut hi = Vec::new();
        for w in [m, j, m, u, j, m] {
            hi.extend_from_slice(w);
        }
        hi.push(0x00);
        if arch == Arch::Thumb {
            // 32-bit ARM-form word where the halfword is not a push; kept
            // halfword-aligned so the scan's word branch can hit it.
            hi.push(0x00);
            hi.extend_from_slice(&[0xF0, 0x40, 0x2D, 0xE9]);
        }
        if arch == Arch::X86_64 || arch == Arch::X86_32 {
            // Leading `push rbp`/`push ebp` steps the next match back a byte.
            hi.push(0x55);
            hi.extend_from_slice(m);
        }
        let mut lo = Vec::new();
        lo.extend_from_slice(j);
        lo.extend_from_slice(j);
        lo.extend_from_slice(&hi[..0x18.min(hi.len())]);
        let mut wrap = Vec::new();
        while wrap.len() + m.len() + j.len() <= 16 {
            wrap.extend_from_slice(m);
            wrap.extend_from_slice(j);
        }
        // End on a match so the wrapped-low tail holds a candidate.
        wrap.truncate(16 - m.len());
        wrap.extend_from_slice(m);
        let mut zero = Vec::new();
        for w in [m, j, m] {
            zero.extend_from_slice(w);
        }
        vec![
            (0x5000, hi),
            (0x4FF0, lo),
            (u64::MAX - 8, wrap),
            (0x6000, Vec::new()),
            (0x6100, vec![0x90]),
            (0, zero),
        ]
    }

    #[test]
    fn seed_streams_match_eager_oracle() {
        for arch in [
            Arch::Aarch64,
            Arch::Arm32,
            Arch::Thumb,
            Arch::X86_64,
            Arch::X86_32,
            Arch::Riscv32,
            Arch::Riscv64,
            Arch::Mips32,
        ] {
            let bin = seed_test_binary(arch, None, tricky_segments(arch));
            let space = AddrSpace::new(&bin);
            let reached: BTreeSet<u64> = [0x5000, 0x5001, 0x5002, 0x5003, 0x4FF0, u64::MAX, 1]
                .into_iter()
                .collect();
            let got =
                prologue_seeds(arch, &space, |va| reached.contains(&va)).expect("streaming seeds");
            let want = oracle_seeds(arch, &space, &reached).expect("oracle seeds");
            assert_eq!(got, want, "seed mismatch for {arch:?}");
            assert!(
                got.windows(2).all(|w| w[0] < w[1]),
                "seeds must be sorted and deduped for {arch:?}"
            );
        }
    }

    #[test]
    fn x86_wrap_edge_step_back_sorts_last() {
        // Pattern at the wrap point with a `0x55` step-back lands on
        // `u64::MAX`; it must sort after the high run, not first.
        let vaddr = u64::MAX - 4;
        let data = vec![
            0x48, 0x89, 0xE5, 0x90, 0x55, 0x48, 0x89, 0xE5, 0x48, 0x89, 0xE5,
        ];
        let bin = seed_test_binary(Arch::X86_64, None, vec![(vaddr, data)]);
        let space = AddrSpace::new(&bin);
        let reached = BTreeSet::new();
        let got = prologue_seeds(Arch::X86_64, &space, |va| reached.contains(&va)).expect("seeds");
        // `vaddr + 8` wraps to `3`, which is unmapped (`seg_at` uses plain
        // comparison), so it is offered first and rejected; the stashed
        // `u64::MAX` still sorts after the high run.
        assert_eq!(got, [vaddr, u64::MAX]);
        let want = oracle_seeds(Arch::X86_64, &space, &reached).expect("oracle");
        assert_eq!(got, want);
    }

    #[test]
    fn seed_budget_truncates_accepted_prefix() {
        // 120k raw candidates with the first 12k reached: rejected rows must
        // not consume budget, so seeds are the next 100k accepted addresses.
        for arch in [
            Arch::Aarch64,
            Arch::Arm32,
            Arch::Thumb,
            Arch::X86_64,
            Arch::X86_32,
            Arch::Riscv32,
            Arch::Riscv64,
            Arch::Mips32,
        ] {
            let (m, _, _) = seed_words(arch);
            let base: u64 = 0x1_0000;
            let period = m.len() as u64;
            let raw: usize = 120_000;
            let mut data = Vec::with_capacity(raw * m.len());
            for _ in 0..raw {
                data.extend_from_slice(m);
            }
            let bin = seed_test_binary(arch, None, vec![(base, data)]);
            let space = AddrSpace::new(&bin);
            let reached: BTreeSet<u64> = (0..12_000).map(|i| base + i * period).collect();
            let got =
                prologue_seeds(arch, &space, |va| reached.contains(&va)).expect("streaming seeds");
            let want = oracle_seeds(arch, &space, &reached).expect("oracle seeds");
            assert_eq!(got.len(), MAX_SEEDS, "budget must fill for {arch:?}");
            assert_eq!(got, want, "truncated prefix mismatch for {arch:?}");
            assert_eq!(got[0], base + 12_000 * period);
            assert!(got.windows(2).all(|w| w[0] < w[1]));
        }
    }
}
