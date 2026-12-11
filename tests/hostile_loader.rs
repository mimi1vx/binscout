//! Hostile-input harness for the loader (zword-reuse S5): counting
//! allocator + deterministic structured mutations over hermetic
//! synthetic fixtures (ELF/PE/Mach-O/LE/COFF + ZIP/gzip/DMG/IMG4
//! containers). Tests only: no production code is exercised beyond the
//! public `loader::load` / `analysis::analyze` / `Project` surfaces.
//!
//! Caps the bounds derive from (all in `src/format/loader/mod.rs`):
//! `MAX_SEGMENTS` 256 (:24), `MAX_SECTIONS` 2048 (:26),
//! `MAX_MAPPED_BYTES` 256 MiB (:29), `MAX_IMPORTS`/`MAX_EXPORTS` 100_000
//! (:31/:33), `MAX_INPUT_BYTES` 512 MiB (:45), `MAX_METADATA_BYTES`
//! 16 MiB (:60). Fixtures here are <= 2 KiB, so per-case allocation
//! bounds are far below those caps (see `load_bound`/`analyze_bound`).
//!
//! Negative control (recorded here per the bead, and executed in
//! `negative_control_huge_length_fields_are_typed_not_panic`): flipping
//! one length field to a huge value by hand -- LE `num_pages =
//! u32::MAX`, ELF `e_phnum = 0xFFFF`, PE section count `= 0xFFFF`,
//! Mach-O `ncmds = u32::MAX` -- returns a typed `Invalid` error (the
//! LE case is rejected by header resolution before the `parse_le`
//! page cap), never a panic, on an unmutated scratch copy.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use binscout::engine::analysis::analyze;
use binscout::error::Error;
use binscout::format::loader::{
    MAX_EXPORTS, MAX_IMPORTS, MAX_MAPPED_BYTES, MAX_SECTIONS, MAX_SEGMENTS, is_recognized, load,
};

use common::{builders, cleanup, stored_zip, temp_db, tmpdir, write_bin};

// ---------------------------------------------------------------------------
// Counting global allocator (std-only, this test binary only).
// ---------------------------------------------------------------------------

static ALLOC_TOTAL_BYTES: AtomicU64 = AtomicU64::new(0);
static ALLOC_LIVE_BYTES: AtomicU64 = AtomicU64::new(0);
static ALLOC_PEAK_BYTES: AtomicU64 = AtomicU64::new(0);

struct CountingAllocator;

fn record_alloc(size: usize) {
    let size = size as u64;
    ALLOC_TOTAL_BYTES.fetch_add(size, Ordering::Relaxed);
    let live = ALLOC_LIVE_BYTES.fetch_add(size, Ordering::Relaxed) + size;
    ALLOC_PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
}

fn record_free(size: usize) {
    let size = size as u64;
    let mut cur = ALLOC_LIVE_BYTES.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(size);
        match ALLOC_LIVE_BYTES.compare_exchange_weak(
            cur,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

// SAFETY: delegates every call to the system allocator, which upholds
// the GlobalAlloc contract; accounting is atomic-only (never allocates,
// never panics) and a null result is propagated without counting.
// `alloc_zeroed`/`realloc` keep the trait defaults, which route through
// the counted `alloc`/`dealloc` above, so totals stay consistent.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `layout` comes from the caller under the trait contract.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_free(layout.size());
        // SAFETY: `ptr`/`layout` come from the caller under the trait contract.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

/// Serializes every measured section: libtest runs tests on parallel
/// threads in one process, and the counters are process-global.
static MEASURE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy)]
struct AllocSnapshot {
    total: u64,
    live: u64,
    peak: u64,
}

fn snap() -> AllocSnapshot {
    AllocSnapshot {
        total: ALLOC_TOTAL_BYTES.load(Ordering::Relaxed),
        live: ALLOC_LIVE_BYTES.load(Ordering::Relaxed),
        peak: ALLOC_PEAK_BYTES.load(Ordering::Relaxed),
    }
}

/// Starts a measurement window; returns the live-bytes base. Peak is
/// reset to the current live value so the window peak is exact (safe
/// only because callers hold `MEASURE_LOCK`).
fn begin_measure() -> AllocSnapshot {
    let base = snap();
    ALLOC_PEAK_BYTES.store(base.live, Ordering::Relaxed);
    base
}

fn total_delta(before: &AllocSnapshot, after: &AllocSnapshot) -> u64 {
    after.total.saturating_sub(before.total)
}

fn peak_delta(before: &AllocSnapshot, after: &AllocSnapshot) -> u64 {
    after.peak.saturating_sub(before.live)
}

/// Per-fixture pristine baselines, measured in-process (warmup run
/// first, so one-time lazy initialization is not charged to cases).
#[derive(Clone, Copy)]
struct Baseline {
    load_total: u64,
    load_peak: u64,
    analyze_total: u64,
    analyze_peak: u64,
}

/// Loader-phase allocation bound: 16x the pristine load baseline (or
/// baseline + 1 MiB), and 1 KiB per input byte + 1 MiB, clipped to an
/// eighth of `MAX_MAPPED_BYTES` (loader.rs:29). The loader materializes
/// file-backed bytes plus cap-bounded tables, so a claimed length must
/// never allocate past this on a <= 2 KiB fixture.
fn load_bound(baseline: u64, input_len: usize) -> u64 {
    let by_baseline = baseline
        .saturating_mul(16)
        .max(baseline.saturating_add(1024 * 1024));
    let by_input = (input_len as u64)
        .saturating_mul(1024)
        .saturating_add(1024 * 1024);
    by_baseline.max(by_input).min(MAX_MAPPED_BYTES / 8)
}

/// Analyze-phase allocation bound: analyze's cost scales with the
/// mapped bytes it decodes (a mutated LE header can map a full page of
/// dense garbage code from a 290-byte file; observed ~1 KiB of
/// allocation per mapped byte there), so the bound is baseline-relative
/// AND mapped-relative (4 KiB per mapped byte, ~4x that observed
/// rate), with a 4 MiB floor for lazy initialization. Still clipped to
/// an eighth of `MAX_MAPPED_BYTES` per phase.
fn analyze_bound(baseline: u64, mapped_bytes: u64) -> u64 {
    let by_baseline = baseline
        .saturating_mul(16)
        .max(baseline.saturating_add(4 * 1024 * 1024));
    let by_mapped = mapped_bytes
        .saturating_mul(4096)
        .saturating_add(4 * 1024 * 1024);
    by_baseline.max(by_mapped).min(MAX_MAPPED_BYTES / 8)
}

/// Acquires the measure lock, recovering from poisoning so one failed
/// test does not cascade into misleading failures in the others (the
/// original panic already fails its own test).
fn measure_guard() -> std::sync::MutexGuard<'static, ()> {
    MEASURE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ---------------------------------------------------------------------------
// Deterministic RNG + mutation generators (own code, fixed seeds).
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        assert!(n > 0, "below(0)");
        (self.next_u64() % n as u64) as usize
    }
}

const SEEDS: [u64; 4] = [0x9E37_79B9_7F4A_7C15, 42, 12_345, 0xDEAD_BEEF_CAFE_F00D];

fn put16(v: &mut [u8], off: usize, x: u16) {
    if let Some(slot) = v.get_mut(off..off + 2) {
        slot.copy_from_slice(&x.to_le_bytes());
    }
}

fn put32(v: &mut [u8], off: usize, x: u32) {
    if let Some(slot) = v.get_mut(off..off + 4) {
        slot.copy_from_slice(&x.to_le_bytes());
    }
}

fn put64(v: &mut [u8], off: usize, x: u64) {
    if let Some(slot) = v.get_mut(off..off + 8) {
        slot.copy_from_slice(&x.to_le_bytes());
    }
}

fn put_field(v: &mut [u8], off: usize, width: usize, x: u64) {
    match width {
        1 => {
            if let Some(slot) = v.get_mut(off..off + 1) {
                slot[0] = x as u8;
            }
        }
        2 => put16(v, off, x as u16),
        4 => put32(v, off, x as u32),
        8 => put64(v, off, x),
        _ => unreachable!("field widths are 1/2/4/8"),
    }
}

fn field_values(width: usize, len: usize) -> Vec<u64> {
    match width {
        1 => vec![0, 1, 0xFF],
        2 => vec![0, 1, 0x8000, 0xFFFF],
        4 => vec![0, 1, len as u64 + 1, 0x7FFF_FFFF, 0xFFFF_FFFF],
        _ => vec![0, 1, len as u64 + 1, 1 << 32, u64::MAX],
    }
}

/// One named length/count/offset field: absolute byte offset + width.
struct Field {
    name: &'static str,
    off: usize,
    width: usize,
}

fn truncation_cuts(len: usize) -> Vec<usize> {
    let mut cuts: BTreeSet<usize> = (0..=len.min(32)).collect();
    let step = if len > 512 { 64 } else { 7 };
    let mut c = 33;
    while c < len {
        cuts.insert(c);
        c += step;
    }
    for tail in [1usize, 2, 4, 8, 16] {
        cuts.insert(len.saturating_sub(tail));
    }
    cuts.into_iter().filter(|&c| c < len).collect()
}

fn truncations(name: &str, fixture: &[u8]) -> Vec<(String, Vec<u8>)> {
    truncation_cuts(fixture.len())
        .into_iter()
        .map(|cut| (format!("{name}:trunc@{cut}"), fixture[..cut].to_vec()))
        .collect()
}

fn byte_sets(name: &str, fixture: &[u8], region: usize, step: usize) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let region = region.min(fixture.len());
    let mut off = 0;
    while off < region {
        for (op, val) in [("xorff", fixture[off] ^ 0xFF), ("zero", 0x00u8)] {
            let mut b = fixture.to_vec();
            b[off] = val;
            out.push((format!("{name}:byte-{op}@{off}"), b));
        }
        off += step;
    }
    out
}

fn field_corruptions(name: &str, fixture: &[u8], fields: &[Field]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for f in fields {
        for val in field_values(f.width, fixture.len()) {
            let mut b = fixture.to_vec();
            put_field(&mut b, f.off, f.width, val);
            out.push((format!("{name}:field-{}={val:#x}", f.name), b));
        }
    }
    out
}

fn seeded_flips(name: &str, fixture: &[u8], per_seed: usize, salt: u64) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    if fixture.is_empty() {
        return out;
    }
    for (si, seed) in SEEDS.iter().enumerate() {
        let mut rng = Rng(seed ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for i in 0..per_seed {
            let mut b = fixture.to_vec();
            let flips = 1 + rng.below(4);
            for _ in 0..flips {
                let pos = rng.below(b.len());
                let bit = rng.below(8);
                b[pos] ^= 1u8 << bit;
            }
            out.push((format!("{name}:flip[s{si}]#{i}"), b));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------

fn elf_fixture() -> Vec<u8> {
    common::minimal_elf()
}

fn macho_fixture() -> Vec<u8> {
    // 64-bit Mach-O, x86-64: one LC_SEGMENT_64 (`__TEXT`) + `__text`
    // section holding `nop; nop; ret; nop` (spec offsets, cf. the
    // minimal Mach-O layout exercised by tests/loader.rs).
    let mut f = vec![0u8; 32];
    put32(&mut f, 0, 0xFEED_FACF); // MH_MAGIC_64 (little-endian on disk)
    put32(&mut f, 4, 0x0100_0007); // CPU_TYPE_X86_64
    put32(&mut f, 8, 3); // CPU_SUBTYPE_X86_64_ALL
    put32(&mut f, 12, 2); // MH_EXECUTE
    put32(&mut f, 16, 1); // ncmds
    put32(&mut f, 20, 152); // sizeofcmds
    let c = 32usize;
    f.extend(vec![0u8; 72]);
    put32(&mut f, c, 0x19); // LC_SEGMENT_64
    put32(&mut f, c + 4, 152);
    f[c + 8..c + 14].copy_from_slice(b"__TEXT");
    put64(&mut f, c + 24, 0x1000); // vmaddr
    put64(&mut f, c + 32, 0x1000); // vmsize
    put64(&mut f, c + 40, 0xB8); // fileoff
    put64(&mut f, c + 48, 4); // filesize
    put32(&mut f, c + 56, 5); // maxprot
    put32(&mut f, c + 60, 5); // initprot
    put32(&mut f, c + 64, 1); // nsects
    let s = f.len();
    f.extend(vec![0u8; 80]);
    f[s..s + 6].copy_from_slice(b"__text");
    f[s + 16..s + 22].copy_from_slice(b"__TEXT");
    put64(&mut f, s + 32, 0x1000); // addr
    put64(&mut f, s + 40, 4); // size
    put32(&mut f, s + 48, 0xB8); // offset
    put32(&mut f, s + 52, 2); // align
    put32(&mut f, s + 64, 0x8000_0400); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
    debug_assert_eq!(f.len(), 0xB8);
    f.extend_from_slice(&[0x90, 0x90, 0xC3, 0x90]);
    f
}

fn gzip_fixture() -> Vec<u8> {
    let mut b = vec![0x1F, 0x8B, 0x08, 0, 0, 0, 0, 0, 0, 3];
    b.extend_from_slice(b"not-a-real-deflate-stream");
    b
}

fn dmg_fixture() -> Vec<u8> {
    let mut b = vec![0u8; 600];
    b[596..600].copy_from_slice(b"koly");
    b
}

fn img4_fixture() -> Vec<u8> {
    let mut b = b"IMG4".to_vec();
    b.extend_from_slice(&128u32.to_be_bytes());
    b.extend_from_slice(b"not-a-real-img4-payload");
    b
}

struct FixtureSet {
    name: &'static str,
    bytes: Vec<u8>,
    byte_region: usize,
    byte_step: usize,
    fields: Vec<Field>,
    flips_per_seed: usize,
    salt: u64,
}

fn fixture_sets() -> Vec<FixtureSet> {
    let elf_fields = vec![
        Field {
            name: "e_type",
            off: 16,
            width: 2,
        },
        Field {
            name: "e_machine",
            off: 18,
            width: 2,
        },
        Field {
            name: "e_version",
            off: 20,
            width: 4,
        },
        Field {
            name: "e_entry",
            off: 24,
            width: 8,
        },
        Field {
            name: "e_phoff",
            off: 32,
            width: 8,
        },
        Field {
            name: "e_shoff",
            off: 40,
            width: 8,
        },
        Field {
            name: "e_flags",
            off: 48,
            width: 4,
        },
        Field {
            name: "e_phentsize",
            off: 54,
            width: 2,
        },
        Field {
            name: "e_phnum",
            off: 56,
            width: 2,
        },
        Field {
            name: "e_shentsize",
            off: 58,
            width: 2,
        },
        Field {
            name: "e_shnum",
            off: 60,
            width: 2,
        },
        Field {
            name: "e_shstrndx",
            off: 62,
            width: 2,
        },
        Field {
            name: "ph_type",
            off: 64,
            width: 4,
        },
        Field {
            name: "ph_offset",
            off: 72,
            width: 8,
        },
        Field {
            name: "ph_filesz",
            off: 96,
            width: 8,
        },
        Field {
            name: "ph_memsz",
            off: 104,
            width: 8,
        },
        Field {
            name: "ph_align",
            off: 112,
            width: 8,
        },
    ];
    // PE32 layout from tests/fixtures/builders.rs pe_headers: COFF at
    // 0x84, optional header at 0x98, section headers at 0x178.
    let pe_fields = vec![
        Field {
            name: "e_lfanew",
            off: 0x3C,
            width: 4,
        },
        Field {
            name: "coff_machine",
            off: 0x84,
            width: 2,
        },
        Field {
            name: "coff_nsects",
            off: 0x86,
            width: 2,
        },
        Field {
            name: "coff_optsize",
            off: 0x94,
            width: 2,
        },
        Field {
            name: "opt_magic",
            off: 0x98,
            width: 2,
        },
        Field {
            name: "opt_entry_rva",
            off: 0x98 + 16,
            width: 4,
        },
        Field {
            name: "opt_sizeofimage",
            off: 0x98 + 56,
            width: 4,
        },
        Field {
            name: "opt_sizeofheaders",
            off: 0x98 + 60,
            width: 4,
        },
        Field {
            name: "opt_numdirs",
            off: 0x98 + 92,
            width: 4,
        },
        Field {
            name: "dir_export_rva",
            off: 0x98 + 96,
            width: 4,
        },
        Field {
            name: "dir_export_size",
            off: 0x98 + 100,
            width: 4,
        },
        Field {
            name: "sect0_vsize",
            off: 0x178 + 8,
            width: 4,
        },
        Field {
            name: "sect0_rawsize",
            off: 0x178 + 16,
            width: 4,
        },
        Field {
            name: "sect0_rawptr",
            off: 0x178 + 20,
            width: 4,
        },
        Field {
            name: "sect1_vsize",
            off: 0x178 + 40 + 8,
            width: 4,
        },
        Field {
            name: "sect1_rawsize",
            off: 0x178 + 40 + 16,
            width: 4,
        },
    ];
    let macho_fields = vec![
        Field {
            name: "magic",
            off: 0,
            width: 4,
        },
        Field {
            name: "cputype",
            off: 4,
            width: 4,
        },
        Field {
            name: "filetype",
            off: 12,
            width: 4,
        },
        Field {
            name: "ncmds",
            off: 16,
            width: 4,
        },
        Field {
            name: "sizeofcmds",
            off: 20,
            width: 4,
        },
        Field {
            name: "flags",
            off: 24,
            width: 4,
        },
        Field {
            name: "cmd",
            off: 32,
            width: 4,
        },
        Field {
            name: "cmdsize",
            off: 36,
            width: 4,
        },
        Field {
            name: "seg_vmaddr",
            off: 32 + 24,
            width: 8,
        },
        Field {
            name: "seg_vmsize",
            off: 32 + 32,
            width: 8,
        },
        Field {
            name: "seg_fileoff",
            off: 32 + 40,
            width: 8,
        },
        Field {
            name: "seg_filesize",
            off: 32 + 48,
            width: 8,
        },
        Field {
            name: "seg_nsects",
            off: 32 + 64,
            width: 4,
        },
        Field {
            name: "sect_size",
            off: 104 + 40,
            width: 8,
        },
        Field {
            name: "sect_offset",
            off: 104 + 48,
            width: 4,
        },
        Field {
            name: "sect_align",
            off: 104 + 52,
            width: 4,
        },
    ];
    // LE header at 0x40; object table at 0x40 + 0xAC (builders offset).
    let le = 0x40usize;
    let obj = le + 0xAC;
    let le_fields = vec![
        Field {
            name: "e_lfanew",
            off: 0x3C,
            width: 4,
        },
        Field {
            name: "bord",
            off: le + 0x02,
            width: 1,
        },
        Field {
            name: "level",
            off: le + 0x04,
            width: 4,
        },
        Field {
            name: "cpu",
            off: le + 0x08,
            width: 2,
        },
        Field {
            name: "os",
            off: le + 0x0A,
            width: 2,
        },
        Field {
            name: "flags",
            off: le + 0x10,
            width: 4,
        },
        Field {
            name: "num_pages",
            off: le + 0x14,
            width: 4,
        },
        Field {
            name: "eip_obj",
            off: le + 0x18,
            width: 4,
        },
        Field {
            name: "page_size",
            off: le + 0x28,
            width: 4,
        },
        Field {
            name: "page_field",
            off: le + 0x2C,
            width: 4,
        },
        Field {
            name: "fixup_size",
            off: le + 0x30,
            width: 4,
        },
        Field {
            name: "obj_off",
            off: le + 0x40,
            width: 4,
        },
        Field {
            name: "num_obj",
            off: le + 0x44,
            width: 4,
        },
        Field {
            name: "page_off",
            off: le + 0x48,
            width: 4,
        },
        Field {
            name: "entry_off",
            off: le + 0x5C,
            width: 4,
        },
        Field {
            name: "data_off",
            off: le + 0x80,
            width: 4,
        },
        Field {
            name: "obj_vsize",
            off: obj,
            width: 4,
        },
        Field {
            name: "obj_flags",
            off: obj + 8,
            width: 4,
        },
        Field {
            name: "obj_page_idx",
            off: obj + 12,
            width: 4,
        },
        Field {
            name: "obj_page_cnt",
            off: obj + 16,
            width: 4,
        },
    ];
    vec![
        FixtureSet {
            name: "elf",
            bytes: elf_fixture(),
            byte_region: usize::MAX,
            byte_step: 2,
            fields: elf_fields,
            flips_per_seed: 12,
            salt: 1,
        },
        FixtureSet {
            name: "pe",
            bytes: builders::pe32_basic(),
            byte_region: 0x200,
            byte_step: 4,
            fields: pe_fields,
            flips_per_seed: 12,
            salt: 2,
        },
        FixtureSet {
            name: "macho",
            bytes: macho_fixture(),
            byte_region: usize::MAX,
            byte_step: 2,
            fields: macho_fields,
            flips_per_seed: 12,
            salt: 3,
        },
        FixtureSet {
            name: "le",
            bytes: builders::le_minimal(),
            byte_region: 0x120,
            byte_step: 3,
            fields: le_fields,
            flips_per_seed: 12,
            salt: 4,
        },
        FixtureSet {
            name: "coff",
            bytes: builders::coff_minimal(),
            byte_region: usize::MAX,
            byte_step: 3,
            fields: vec![
                Field {
                    name: "machine",
                    off: 0,
                    width: 2,
                },
                Field {
                    name: "nsects",
                    off: 2,
                    width: 2,
                },
                Field {
                    name: "symtab_ptr",
                    off: 8,
                    width: 4,
                },
                Field {
                    name: "nsyms",
                    off: 12,
                    width: 4,
                },
                Field {
                    name: "optsize",
                    off: 16,
                    width: 2,
                },
                Field {
                    name: "sect_vsize",
                    off: 28,
                    width: 4,
                },
                Field {
                    name: "sect_rawsize",
                    off: 36,
                    width: 4,
                },
                Field {
                    name: "sect_rawptr",
                    off: 40,
                    width: 4,
                },
            ],
            flips_per_seed: 8,
            salt: 5,
        },
    ]
}

/// LE fields the LE reader validates outright (`src/format/loader/le.rs`
/// `parse_le`): corruptions must be typed errors, never an Ok parse.
/// Via `loader::load` unconditionally; the Project-open raw-fallback
/// contract is asserted separately for recognized bytes.
fn le_must_err_cases() -> Vec<(String, Vec<u8>)> {
    let base = builders::le_minimal();
    let le = 0x40usize;
    let obj = le + 0xAC;
    let mut cases: Vec<(String, Vec<u8>, usize, usize, u64)> = Vec::new();
    // (label, field name, offset, width, value)
    for (label, off, width, val) in [
        ("bord=1", le + 0x02, 1usize, 1u64),
        ("level=1", le + 0x04, 4, 1),
        ("cpu=0", le + 0x08, 2, 0),
        ("cpu=5", le + 0x08, 2, 5),
        ("cpu=0xffff", le + 0x08, 2, 0xFFFF),
        ("pagesize=0", le + 0x28, 4, 0),
        ("pagesize=768", le + 0x28, 4, 768),
        ("pagesize=1000", le + 0x28, 4, 1000),
        ("pagesize=131072", le + 0x28, 4, 131_072),
        ("numpages=max", le + 0x14, 4, 0xFFFF_FFFF),
        ("numpages=cap+1", le + 0x14, 4, 1_048_577),
        ("numobj=0", le + 0x44, 4, 0),
        ("numobj=4097", le + 0x44, 4, 4097),
        ("numobj=max", le + 0x44, 4, 0xFFFF_FFFF),
        ("dataoff=max", le + 0x80, 4, 0xFFFF_FFFF),
        ("obj_pagecnt=0xffff", obj + 16, 4, 0xFFFF),
        ("obj_pageidx=0", obj + 12, 4, 0),
    ] {
        let mut b = base.clone();
        put_field(&mut b, off, width, val);
        cases.push((format!("le-musterr:{label}"), b, off, width, val));
    }
    // Multi-field: page count and object page count at their caps with
    // max page size -- segment bytes exceed the 256 MiB LE cap
    // (`parse_le` Limit when header resolution admits the fields).
    let mut b = base.clone();
    put_field(&mut b, le + 0x14, 4, 1_048_576); // num_pages = MAX_PAGES
    put_field(&mut b, le + 0x28, 4, 65_536); // page_size max
    put_field(&mut b, obj + 16, 4, 1_048_576); // obj page_cnt
    cases.push(("le-musterr:seg_bytes-over-cap".to_string(), b, 0, 0, 0));
    cases
        .into_iter()
        .map(|(label, bytes, _, _, _)| (label, bytes))
        .collect()
}

// ---------------------------------------------------------------------------
// Sweep core.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Stats {
    cases: usize,
    ok: usize,
    invalid: usize,
    unsupported: usize,
    limit: usize,
    max_load_total: u64,
    max_load_total_label: String,
    max_analyze_total: u64,
    max_analyze_total_label: String,
    max_peak: u64,
    max_peak_label: String,
}

fn classify_err(label: &str, err: &Error, stats: &mut Stats) {
    match err.kind() {
        "invalid" => stats.invalid += 1,
        "unsupported" => stats.unsupported += 1,
        "limit" => stats.limit += 1,
        other => panic!("{label}: error kind {other:?} outside Invalid|Unsupported|Limit: {err:?}"),
    }
}

/// Loads + analyzes one mutated case under the counting allocator,
/// measuring the loader and analyze phases separately (their costs
/// scale differently: tables vs decoded mapped bytes). Caller must
/// hold the measure lock. `expect_err` pins container/LE-must-err
/// cases (a sniffed container must never load, let alone decode raw).
fn run_case(label: &str, bytes: &[u8], baseline: &Baseline, expect_err: bool, stats: &mut Stats) {
    let before = begin_measure();
    let mut outcome_err: Option<Error> = None;
    let mut outcome_ok = false;
    let mut mapped_bytes: u64 = 0;
    let load_total: u64;
    let load_peak: u64;
    let mut analyze_total: u64 = 0;
    let mut analyze_peak: u64 = 0;
    {
        let loaded = load(bytes);
        let after_load = snap();
        load_total = total_delta(&before, &after_load);
        load_peak = peak_delta(&before, &after_load);
        match loaded {
            Ok(bin) => {
                // Sanity: every Ok parse respects the loader caps.
                assert!(
                    bin.segments.len() <= MAX_SEGMENTS,
                    "{label}: segments {} > cap {MAX_SEGMENTS}",
                    bin.segments.len()
                );
                assert!(
                    bin.sections.len() <= MAX_SECTIONS,
                    "{label}: sections {} > cap {MAX_SECTIONS}",
                    bin.sections.len()
                );
                assert!(
                    bin.imports.len() <= MAX_IMPORTS,
                    "{label}: imports {} > cap {MAX_IMPORTS}",
                    bin.imports.len()
                );
                assert!(
                    bin.exports.len() <= MAX_EXPORTS,
                    "{label}: exports {} > cap {MAX_EXPORTS}",
                    bin.exports.len()
                );
                mapped_bytes = bin
                    .segments
                    .iter()
                    .fold(0u64, |acc, s| acc.saturating_add(s.data.len() as u64));
                assert!(
                    mapped_bytes <= MAX_MAPPED_BYTES,
                    "{label}: mapped {mapped_bytes} > cap {MAX_MAPPED_BYTES}"
                );
                assert!(
                    !expect_err,
                    "{label}: expect-err case loaded Ok (format {:?})",
                    bin.format
                );
                // Analyze phase window: reset peak at current live.
                let a_before = begin_measure();
                match analyze(&bin) {
                    Ok(_) => outcome_ok = true,
                    Err(e) => outcome_err = Some(e),
                }
                let a_after = snap();
                analyze_total = total_delta(&a_before, &a_after);
                analyze_peak = peak_delta(&a_before, &a_after);
            }
            Err(e) => outcome_err = Some(e),
        }
        // `bin` / analysis drop here.
    }
    let l_bound = load_bound(baseline.load_total, bytes.len());
    let lp_bound = load_bound(baseline.load_peak, bytes.len());
    let a_bound = analyze_bound(baseline.analyze_total, mapped_bytes);
    let ap_bound = analyze_bound(baseline.analyze_peak, mapped_bytes);
    assert!(
        load_total <= l_bound,
        "{label}: load total alloc delta {load_total} > bound {l_bound} \
         (baseline {}, input {} bytes)",
        baseline.load_total,
        bytes.len()
    );
    assert!(
        load_peak <= lp_bound,
        "{label}: load peak alloc delta {load_peak} > bound {lp_bound} \
         (baseline {}, input {} bytes)",
        baseline.load_peak,
        bytes.len()
    );
    assert!(
        analyze_total <= a_bound,
        "{label}: analyze total alloc delta {analyze_total} > bound {a_bound} \
         (baseline {}, mapped {} bytes)",
        baseline.analyze_total,
        mapped_bytes
    );
    assert!(
        analyze_peak <= ap_bound,
        "{label}: analyze peak alloc delta {analyze_peak} > bound {ap_bound} \
         (baseline {}, mapped {} bytes)",
        baseline.analyze_peak,
        mapped_bytes
    );
    // Tier-1 ceiling: no phase combination approaches the loader caps.
    assert!(
        load_total.saturating_add(analyze_total) <= MAX_MAPPED_BYTES / 4,
        "{label}: combined alloc delta {} > MAX_MAPPED_BYTES/4",
        load_total.saturating_add(analyze_total)
    );
    stats.cases += 1;
    if load_total > stats.max_load_total {
        stats.max_load_total = load_total;
        stats.max_load_total_label = label.to_string();
    }
    if analyze_total > stats.max_analyze_total {
        stats.max_analyze_total = analyze_total;
        stats.max_analyze_total_label = label.to_string();
    }
    let case_peak = load_peak.max(analyze_peak);
    if case_peak > stats.max_peak {
        stats.max_peak = case_peak;
        stats.max_peak_label = label.to_string();
    }
    if outcome_ok {
        stats.ok += 1;
    } else if let Some(err) = &outcome_err {
        classify_err(label, err, stats);
    } else {
        panic!("{label}: neither Ok nor Err outcome");
    }
}

/// Warm pristine load+analyze, then measure a second run per phase.
fn measure_baseline(bytes: &[u8]) -> Baseline {
    let bin = load(bytes).expect("pristine fixture must load");
    let _ = analyze(&bin).expect("pristine fixture must analyze");
    drop(bin);
    let before = begin_measure();
    let bin = load(bytes).expect("pristine fixture must load (measured)");
    let after_load = snap();
    let load_total = total_delta(&before, &after_load);
    let load_peak = peak_delta(&before, &after_load);
    let a_before = begin_measure();
    let _ = analyze(&bin).expect("pristine fixture must analyze (measured)");
    let a_after = snap();
    Baseline {
        load_total,
        load_peak,
        analyze_total: total_delta(&a_before, &a_after),
        analyze_peak: peak_delta(&a_before, &a_after),
    }
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn counting_allocator_actually_counts() {
    // Live-bytes assertions carry a churn tolerance: libtest harness
    // threads allocate/free outside the measure lock (e.g. releasing a
    // finished sibling test's captured output), which moves live bytes
    // by tens of KiB. The 4 MiB allocation dwarfs that churn; total
    // allocated bytes is monotonic and needs no tolerance.
    const SIZE: usize = 4 * 1024 * 1024;
    const CHURN: u64 = 256 * 1024;
    let _guard = measure_guard();
    let before = begin_measure();
    let mut v = vec![0u8; SIZE];
    v[0] = 7;
    v[SIZE - 1] = 9;
    let mid = snap();
    assert_eq!(v[0] + v[SIZE - 1], 16, "buffer must be live");
    assert!(
        total_delta(&before, &mid) >= SIZE as u64,
        "allocator missed a {SIZE}-byte allocation: total delta {}",
        total_delta(&before, &mid)
    );
    assert!(
        peak_delta(&before, &mid) + CHURN >= SIZE as u64,
        "live peak did not rise for the allocation: peak delta {}",
        peak_delta(&before, &mid)
    );
    drop(v);
    let after = snap();
    assert!(
        after.live <= mid.live.saturating_sub(SIZE as u64) + CHURN,
        "live bytes did not fall after drop: {} -> {}",
        mid.live,
        after.live
    );
    eprintln!(
        "counting_allocator: {SIZE}-byte vec total_delta={} live {}->{}->{}",
        total_delta(&before, &mid),
        before.live,
        mid.live,
        after.live
    );
}

#[test]
fn pristine_fixtures_load_analyze_within_bounds() {
    let _guard = measure_guard();
    for fx in fixture_sets() {
        let base = measure_baseline(&fx.bytes);
        let l_bound = load_bound(base.load_total, fx.bytes.len());
        eprintln!(
            "pristine {}: len={} load_total={} load_peak={} analyze_total={} \
             analyze_peak={} load_bound={} analyze_bound={}",
            fx.name,
            fx.bytes.len(),
            base.load_total,
            base.load_peak,
            base.analyze_total,
            base.analyze_peak,
            l_bound,
            analyze_bound(base.analyze_total, 0)
        );
        assert!(
            base.load_total > 0 && base.analyze_total > 0,
            "{}: baseline measured no allocation",
            fx.name
        );
        assert!(
            l_bound >= base.load_total,
            "{}: bound below baseline",
            fx.name
        );
    }
    // Containers: pristine must be typed Unsupported, never Ok.
    for (name, bytes) in [
        ("zip", stored_zip(&[("a.txt", b"hello binscout")])),
        ("zip-empty", stored_zip(&[])),
        ("gzip", gzip_fixture()),
        ("dmg", dmg_fixture()),
        ("img4", img4_fixture()),
    ] {
        let err = load(&bytes).unwrap_err();
        assert_eq!(
            err.kind(),
            "unsupported",
            "{name}: pristine container must be Unsupported, got {err:?}"
        );
    }
}

#[test]
fn structured_mutations_never_panic_and_stay_bounded() {
    let _guard = measure_guard();
    let mut stats = Stats::default();
    for fx in fixture_sets() {
        let base = measure_baseline(&fx.bytes);
        let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
        cases.extend(truncations(fx.name, &fx.bytes));
        cases.extend(byte_sets(fx.name, &fx.bytes, fx.byte_region, fx.byte_step));
        cases.extend(field_corruptions(fx.name, &fx.bytes, &fx.fields));
        cases.extend(seeded_flips(fx.name, &fx.bytes, fx.flips_per_seed, fx.salt));
        eprintln!(
            "sweep {}: {} cases (load_total={} analyze_total={})",
            fx.name,
            cases.len(),
            base.load_total,
            base.analyze_total
        );
        for (label, bytes) in &cases {
            run_case(label, bytes, &base, false, &mut stats);
        }
    }
    // LE validated-field corruptions: must be typed errors at load.
    let le_base = builders::le_minimal();
    let le_baseline = measure_baseline(&le_base);
    for (label, bytes) in le_must_err_cases() {
        let before_cases = stats.cases;
        run_case(&label, &bytes, &le_baseline, true, &mut stats);
        assert_eq!(stats.cases, before_cases + 1, "{label}: not counted");
    }
    // Containers: every mutation must stay a typed error at load.
    let zip = stored_zip(&[("a.txt", b"hello binscout"), ("b.bin", &[0x90, 0xC3])]);
    let container_baseline = measure_baseline(&builders::pe32_basic());
    let mut container_cases: Vec<(String, Vec<u8>)> = Vec::new();
    container_cases.extend(truncations("zip", &zip));
    container_cases.extend(byte_sets("zip", &zip, usize::MAX, 3));
    container_cases.extend(seeded_flips("zip", &zip, 8, 7));
    // EOCD field corruptions: cd_offset / cd_size / total entries live
    // at EOCD+16/+12/+10; the EOCD starts 22 bytes before EOF here.
    let eocd = zip.len() - 22;
    for (fname, off, width) in [
        ("eocd_total", eocd + 10, 2usize),
        ("eocd_cd_size", eocd + 12, 4),
        ("eocd_cd_offset", eocd + 16, 4),
        ("eocd_comment_len", eocd + 20, 2),
    ] {
        for val in field_values(width, zip.len()) {
            let mut b = zip.clone();
            put_field(&mut b, off, width, val);
            container_cases.push((format!("zip:field-{fname}={val:#x}"), b));
        }
    }
    for (name, bytes) in [
        ("gzip", gzip_fixture()),
        ("dmg", dmg_fixture()),
        ("img4", img4_fixture()),
    ] {
        container_cases.extend(truncations(name, &bytes));
        container_cases.extend(seeded_flips(name, &bytes, 6, 11));
    }
    eprintln!("sweep containers: {} cases", container_cases.len());
    for (label, bytes) in &container_cases {
        run_case(label, bytes, &container_baseline, true, &mut stats);
    }

    eprintln!(
        "hostile_loader sweep: cases={} ok={} invalid={} unsupported={} limit={} \
         max_load_total={} ({}) max_analyze_total={} ({}) max_peak={} ({})",
        stats.cases,
        stats.ok,
        stats.invalid,
        stats.unsupported,
        stats.limit,
        stats.max_load_total,
        stats.max_load_total_label,
        stats.max_analyze_total,
        stats.max_analyze_total_label,
        stats.max_peak,
        stats.max_peak_label
    );
    assert!(
        stats.cases >= 500,
        "sweep ran only {} cases (< 500)",
        stats.cases
    );
    // Reach gates: the sweep must actually exercise Ok parses and
    // typed errors, not pass vacuously over one outcome class.
    assert!(stats.ok >= 10, "only {} Ok parses in sweep", stats.ok);
    assert!(
        stats.invalid >= 10,
        "only {} Invalid in sweep",
        stats.invalid
    );
    assert!(
        stats.unsupported >= 1,
        "no Unsupported outcome in sweep (containers/LE)"
    );
}

#[test]
fn negative_control_huge_length_fields_are_typed_not_panic() {
    // Negative control, executable form of the header note: each case
    // flips exactly one length/count field of a pristine fixture to an
    // extreme value in memory (the scratch-copy corruption) and must
    // come back as a typed Invalid/Limit error, never a panic/abort.
    let _guard = measure_guard();
    let check = |label: &str, mut bytes: Vec<u8>, off: usize, width: usize, val: u64| {
        put_field(&mut bytes, off, width, val);
        let before = begin_measure();
        let outcome = load(&bytes);
        let after = snap();
        let err = outcome.expect_err(&format!("{label}: huge field must not load Ok"));
        eprintln!(
            "negative-control {label}: kind={} total_delta={} ({err})",
            err.kind(),
            total_delta(&before, &after)
        );
        assert!(
            matches!(err.kind(), "invalid" | "limit" | "unsupported"),
            "{label}: non-typed outcome {err:?}"
        );
    };
    // LE num_pages = u32::MAX (header resolution rejects it: Invalid).
    check(
        "le num_pages=u32::MAX",
        builders::le_minimal(),
        0x40 + 0x14,
        4,
        0xFFFF_FFFF,
    );
    // ELF e_phnum = 0xFFFF (program-header table runs past EOF).
    check("elf e_phnum=0xffff", elf_fixture(), 56, 2, 0xFFFF);
    // PE COFF section count = 0xFFFF.
    check("pe nsects=0xffff", builders::pe32_basic(), 0x86, 2, 0xFFFF);
    // Mach-O ncmds = u32::MAX.
    check("macho ncmds=u32::MAX", macho_fixture(), 16, 4, 0xFFFF_FFFF);
}

#[test]
fn le_and_container_mutations_never_raw_fallback_through_project_open() {
    // The raw-fallback contract (lib.rs load_or_raw): fallback fires
    // only on Invalid for UNrecognized bytes. Recognized-but-corrupt
    // LE and sniffed containers must surface their typed error via
    // Project::open_with_db, never an Ok raw-x86-64 project.
    let _guard = measure_guard();
    let dir = tmpdir("hostile-project");
    let mut recognized_exercised = 0usize;
    let mut unrecognized = 0usize;
    for (i, (label, bytes)) in le_must_err_cases().into_iter().enumerate() {
        let bin = write_bin(&dir, &format!("le{i}.exe"), &bytes);
        let db = temp_db(&dir, &format!("le{i}"));
        let opened = binscout::Project::open_with_db(&bin, &db);
        if is_recognized(&bytes) {
            recognized_exercised += 1;
            let err = match opened {
                Ok(_) => panic!("{label}: recognized LE mutation raw-fell-back to Ok"),
                Err(e) => e,
            };
            assert!(
                matches!(err.kind(), "invalid" | "unsupported" | "limit"),
                "{label}: unexpected Project error kind {}",
                err.kind()
            );
        } else {
            unrecognized += 1;
            // Unrecognized bytes may legally raw-fallback (or error);
            // either outcome must be typed/no-panic. Nothing to pin.
            if let Err(e) = &opened {
                assert!(
                    matches!(e.kind(), "invalid" | "unsupported" | "limit"),
                    "{label}: unexpected Project error kind {}",
                    e.kind()
                );
            }
        }
        let _ = std::fs::remove_file(&bin);
        let _ = std::fs::remove_file(&db);
    }
    // Broader recognized-corrupt candidates: extreme writes across the
    // LE header and object table. Only cases the loader rejects AND
    // recognition still admits are pinned here -- exactly the inputs
    // where a raw fallback would be a contract violation.
    let le_base = builders::le_minimal();
    let mut cand_generated = 0usize;
    let mut cand_idx = 0usize;
    let mut try_candidate = |label: &str, bytes: &[u8], dir: &std::path::Path| {
        cand_generated += 1;
        if load(bytes).is_ok() || !is_recognized(bytes) {
            return;
        }
        recognized_exercised += 1;
        let bin = write_bin(dir, &format!("lecand{cand_idx}.exe"), bytes);
        let db = temp_db(dir, &format!("lecand{cand_idx}"));
        cand_idx += 1;
        match binscout::Project::open_with_db(&bin, &db) {
            Ok(_) => panic!("{label}: recognized LE corruption raw-fell-back to Ok"),
            Err(e) => assert!(
                matches!(e.kind(), "invalid" | "unsupported" | "limit"),
                "{label}: unexpected Project error kind {}",
                e.kind()
            ),
        }
        let _ = std::fs::remove_file(&bin);
        let _ = std::fs::remove_file(&db);
    };
    for off in (0x40..0xC8).step_by(2) {
        for val in [0u32, 0xFFFF_FFFF] {
            let mut b = le_base.clone();
            put_field(&mut b, off, 4, u64::from(val));
            try_candidate(&format!("le-cand:u32@{off:#x}={val:#x}"), &b, &dir);
        }
    }
    for off in (0xEC..0xEC + 24).step_by(4) {
        let mut b = le_base.clone();
        put_field(&mut b, off, 4, 0xFFFF_FFFF);
        try_candidate(&format!("le-cand:obj@{off:#x}=max"), &b, &dir);
    }
    eprintln!(
        "project LE fallback sweep: recognized={recognized_exercised} \
         unrecognized={unrecognized} candidates_generated={cand_generated}"
    );
    assert!(
        recognized_exercised >= 5,
        "only {recognized_exercised} recognized LE cases exercised the Project path"
    );

    // Containers through Project: pristine + magic-preserving
    // truncations must error typed, never open as raw.
    let zip = stored_zip(&[("a.txt", b"hello binscout")]);
    let mut container_cases: Vec<(String, Vec<u8>)> = vec![
        ("zip-pristine".to_string(), zip.clone()),
        ("gzip-pristine".to_string(), gzip_fixture()),
        ("dmg-pristine".to_string(), dmg_fixture()),
        ("img4-pristine".to_string(), img4_fixture()),
    ];
    for cut in [4usize, 10, 22, 40] {
        if cut < zip.len() {
            container_cases.push((format!("zip-trunc@{cut}"), zip[..cut].to_vec()));
        }
    }
    for (i, (label, bytes)) in container_cases.iter().enumerate() {
        let bin = write_bin(&dir, &format!("cont{i}.bin"), bytes);
        let db = temp_db(&dir, &format!("cont{i}"));
        let opened = binscout::Project::open_with_db(&bin, &db);
        let err = match opened {
            Ok(_) => panic!("{label}: container opened Ok via Project (raw fallback?)"),
            Err(e) => e,
        };
        assert!(
            matches!(err.kind(), "invalid" | "unsupported" | "limit"),
            "{label}: unexpected Project error kind {}",
            err.kind()
        );
        let _ = std::fs::remove_file(&bin);
        let _ = std::fs::remove_file(&db);
    }

    // Control: the pristine PE still opens Ok through the same path.
    let bin = write_bin(&dir, "control.exe", &builders::pe32_basic());
    let db = temp_db(&dir, "control");
    let proj = binscout::Project::open_with_db(&bin, &db)
        .expect("pristine PE must open Ok (positive control)");
    assert!(!proj.snapshot().analysis().functions.is_empty());
    cleanup(&dir);
}
