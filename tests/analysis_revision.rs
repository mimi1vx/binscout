//! Frozen analysis-output guard: `ANALYSIS_REVISION` must go stale loudly.
//!
//! `build.rs` derives [`binscout::engine::analysis::ANALYSIS_REVISION`] from source
//! and dependency versions, so any edit invalidates caches automatically —
//! but it cannot tell a comment-only edit from a behavior change. This test
//! records the full `analyze` output over a frozen corpus (formats plus all
//! ISAs plus one x86 inferred-edge blob) as content hashes. An intentional
//! output change updates the goldens in the same commit; an accidental one
//! fails here with ready-to-paste rows.

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use binscout::decode::disasm::Arch;
use binscout::engine::analysis::{Analysis, analyze_raw};

fn arch_name(arch: Arch) -> &'static str {
    binscout::project::store::arch_name(arch)
}

fn reason_name(r: binscout::engine::analysis::DiscoveryReason) -> &'static str {
    use binscout::engine::analysis::DiscoveryReason as R;
    match r {
        R::Entry => "entry",
        R::Export => "export",
        R::Symbol => "symbol",
        R::DirectCall => "direct-call",
        R::Prologue => "prologue",
        R::User => "user",
        R::Pdata => "pdata",
        R::TlsCallback => "tls-callback",
        R::InitArray => "init-array",
        R::FunctionStarts => "function-starts",
        R::Pointer => "pointer",
        R::Debug => "debug",
    }
}

fn xref_kind_name(k: binscout::engine::analysis::XrefKind) -> &'static str {
    use binscout::engine::analysis::XrefKind as K;
    match k {
        K::Code => "code",
        K::Data => "data",
        K::String => "string",
        K::Import => "import",
        K::InferredCode => "inferred-code",
    }
}

fn diag_kind_name(k: binscout::engine::analysis::DiagnosticKind) -> &'static str {
    use binscout::engine::analysis::DiagnosticKind as K;
    match k {
        K::UnresolvedIndirectJump => "unresolved-indirect-jump",
        K::UnresolvedIndirectCall => "unresolved-indirect-call",
        K::NoreturnCut => "noreturn-cut",
        K::DecodeFailure => "decode-failure",
    }
}

fn encoding_name(e: binscout::scan::strings::Encoding) -> &'static str {
    use binscout::scan::strings::Encoding as E;
    match e {
        E::Ascii => "ascii",
        E::Utf16Le => "utf16le",
        E::Utf16Be => "utf16be",
        E::Utf8 => "utf8",
        E::Utf16LeBmp => "utf16le-bmp",
        E::Base64 => "base64",
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Canonical newline-delimited encoding of full `analyze` output.
///
/// Covers `arch`, [`Analysis::summary`], per-function entry/name/reasons/
/// `decode_arch`/`noreturn`, every block start, every [`Insn`](binscout::decode::disasm::Insn)
/// field except the three render-only enrichments (`target_name`, `comment`,
/// `string`), sorted direct and inferred edges, sorted [`Analysis::call_edges`],
/// xrefs, strings, diagnostics (records plus truncation flags), and
/// `import_stubs`. Hashed with [`binscout::project::store::content_hash`].
fn canonical(a: &Analysis) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "arch {}", arch_name(a.arch));
    let s = a.summary();
    let _ = writeln!(
        out,
        "summary {} {} {} {} {}",
        s.functions, s.blocks, s.insns, s.xrefs, s.strings
    );
    for (entry, f) in &a.functions {
        let mut reasons: Vec<&str> = f.reasons.iter().map(|r| reason_name(*r)).collect();
        reasons.sort_unstable();
        let decode = f.decode_arch.map_or("none", arch_name);
        let _ = writeln!(
            out,
            "func {entry} name={:?} reasons={} decode={decode} noreturn={}",
            f.name,
            reasons.join(","),
            u8::from(f.noreturn),
        );
        for (start, b) in &f.blocks {
            let _ = writeln!(out, "block {start}");
            for i in &b.insns {
                let _ = writeln!(
                    out,
                    "insn {} {} {} {:?} {:?} branch={:?} mem={:?} table={:?} import={:?} operands={:?} thumb={}",
                    i.addr,
                    i.size,
                    hex_bytes(&i.bytes),
                    i.mnem,
                    i.ops,
                    i.branch_target,
                    i.mem_target,
                    i.table_base,
                    i.import,
                    i.operands,
                    u8::from(i.thumb),
                );
            }
        }
        let _ = writeln!(out, "edges");
        for (x, y) in f.edges() {
            let _ = writeln!(out, "edge {x} {y}");
        }
        let _ = writeln!(out, "inferred");
        for (x, y) in f.inferred_edges() {
            let _ = writeln!(out, "iedge {x} {y}");
        }
    }
    let mut calls = a.call_edges();
    calls.sort_unstable();
    let _ = writeln!(out, "calls");
    for (x, y) in calls {
        let _ = writeln!(out, "call {x} {y}");
    }
    let _ = writeln!(out, "xrefs");
    for x in &a.xrefs {
        let _ = writeln!(out, "xref {} {} {}", x.from, xref_kind_name(x.kind), x.to);
    }
    let _ = writeln!(out, "strings");
    for h in &a.strings {
        let _ = writeln!(
            out,
            "string {} {:?} {} {:?} {} {:?}",
            h.offset,
            h.vaddr,
            encoding_name(h.encoding),
            h.section,
            u8::from(h.executable),
            h.value,
        );
    }
    let d = &a.diagnostics;
    let _ = writeln!(
        out,
        "diags {} {} {} {}",
        u8::from(d.truncated),
        d.omitted,
        u8::from(d.inferred_truncated),
        d.inferred_omitted,
    );
    for r in &d.records {
        let _ = writeln!(out, "diag {} {}", r.addr, diag_kind_name(r.kind));
    }
    let _ = writeln!(out, "stubs");
    for (addr, idx) in &a.import_stubs {
        let _ = writeln!(out, "stub {addr} {idx}");
    }
    out
}

fn fingerprint(a: &Analysis) -> u64 {
    binscout::project::store::content_hash(canonical(a).as_bytes())
}

fn open_fixture(name: &str) -> Analysis {
    let dir = common::tmpdir("analysis-rev");
    let p = common::open_test_project(&dir, name);
    let a = p.snapshot().analysis().clone();
    common::cleanup(&dir);
    a
}

fn open_bytes(name: &str, bytes: &[u8]) -> Analysis {
    let dir = common::tmpdir("analysis-rev");
    let bin = common::write_bin(&dir, name, bytes);
    let db = common::temp_db(&dir, name);
    let p = binscout::Project::open_with_db(&bin, &db).expect("corpus binary must open");
    assert!(!db.exists(), "corpus opens must not save");
    let a = p.snapshot().analysis().clone();
    common::cleanup(&dir);
    a
}

fn raw(bytes: &[u8], base: u64, arch: Arch, entry: Option<u64>) -> Analysis {
    analyze_raw(bytes, base, arch, entry).expect("corpus blob must analyze")
}

// aarch64 `adrp`+`add` string pair plus `ret` (`tests/analysis.rs`).
fn aarch64_blob() -> Vec<u8> {
    let mut b = vec![
        0x00, 0x00, 0x00, 0x90, // adrp x0, #0
        0x00, 0x40, 0x00, 0x91, // add x0, x0, #0x10
        0xC0, 0x03, 0x5F, 0xD6, // ret
        0x1F, 0x20, 0x03, 0xD5, // nop
    ];
    b.extend(*b"hello!\0");
    b
}

// arm32 literal `ldr` plus `bx lr` (`tests/analysis.rs`).
fn arm32_blob() -> Vec<u8> {
    vec![
        0x04, 0x00, 0x9F, 0xE5, 0x1E, 0xFF, 0x2F, 0xE1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ]
}

// thumb `bl` plus `bx lr` (`tests/analysis.rs`).
fn thumb_blob() -> Vec<u8> {
    vec![0x00, 0xF0, 0x00, 0xF8, 0x70, 0x47]
}

// riscv `auipc` triple plus `ret` (`tests/riscv.rs`).
fn riscv_blob() -> Vec<u8> {
    vec![
        0x17, 0x25, 0x00, 0x00, // auipc a0, 2
        0x03, 0x25, 0x45, 0x03, // lw a0, 52(a0)
        0x97, 0x25, 0x00, 0x00, // auipc a1, 2
        0x93, 0x85, 0xC5, 0x02, // addi a1, a1, 44
        0x17, 0x26, 0x00, 0x00, // auipc a2, 2
        0x23, 0x22, 0xA6, 0x02, // sw a0, 36(a2)
        0x67, 0x80, 0x00, 0x00, // ret
    ]
}

// mips32 `jal` with delay slot plus `jr ra` leaf (`tests/mips.rs`).
fn mips_blob() -> Vec<u8> {
    vec![
        0xF0, 0xFF, 0xBD, 0x27, // addiu sp, sp, -16
        0x09, 0x40, 0x00, 0x0C, // jal 0x10024
        0x00, 0x00, 0x00, 0x00, // delay slot
        0x00, 0x00, 0xA4, 0x8F, // lw a0, 0(sp)
        0x00, 0x00, 0x00, 0x00, // padding
        0x10, 0x00, 0xBD, 0x27, // addiu sp, sp, 16
        0x00, 0x00, 0x00, 0x00, // padding
        0x08, 0x00, 0xE0, 0x03, // jr ra
        0x00, 0x00, 0x00, 0x00, // delay slot
        0x01, 0x00, 0x84, 0x24, // addiu a0, a0, 1 (leaf)
        0x08, 0x00, 0xE0, 0x03, // jr ra
        0x00, 0x00, 0x00, 0x00, // delay slot
    ]
}

// ppc `bl` plus `blr` leaf (`tests/ppc.rs`).
fn ppc_blob() -> Vec<u8> {
    vec![
        0x94, 0x21, 0xFF, 0xF0, // stwu r1, -16(r1)
        0x48, 0x00, 0x00, 0x11, // bl 0x10014
        0x80, 0x61, 0x00, 0x10, // lwz r3, 16(r1)
        0x38, 0x21, 0x00, 0x10, // addi r1, r1, 16
        0x4E, 0x80, 0x00, 0x20, // blr
        0x38, 0x63, 0x00, 0x01, // addi r3, r3, 1 (leaf)
        0x4E, 0x80, 0x00, 0x20, // blr
    ]
}

// x86-32 single-slot `jmp [slot]` with one inferred edge (`tests/jump_tables.rs`).
fn x86_inferred_blob() -> Vec<u8> {
    vec![
        0xFF, 0x25, 0x06, 0x10, 0x40, 0x00, // jmp [0x401006]
        0x0A, 0x10, 0x40, 0x00, // slot: 0x40100a
        0xC3, // ret
    ]
}

fn corpus() -> Vec<(&'static str, Analysis)> {
    vec![
        ("coff-minimal", open_fixture(common::builders::COFF_NAME)),
        (
            "minimal-elf",
            open_bytes("minimal-elf", &common::minimal_elf()),
        ),
        (
            "pdb-mini",
            open_bytes("pdb-mini.exe", include_bytes!("fixtures/pdb-mini.exe")),
        ),
        ("pe32-basic", open_fixture(common::builders::BASIC_NAME)),
        (
            "pe32-ordinals",
            open_fixture(common::builders::ORDINALS_NAME),
        ),
        (
            "raw-x64",
            open_bytes("raw-x64.bin", include_bytes!("fixtures/raw-x64.bin")),
        ),
        (
            "raw-x86-32-inferred",
            raw(&x86_inferred_blob(), 0x401000, Arch::X86_32, Some(0x401000)),
        ),
        (
            "raw-aarch64-adrp",
            raw(&aarch64_blob(), 0x4000, Arch::Aarch64, Some(0x4000)),
        ),
        (
            "raw-arm32-ldr",
            raw(&arm32_blob(), 0x5000, Arch::Arm32, Some(0x5000)),
        ),
        (
            "raw-mips32-jal",
            raw(&mips_blob(), 0x10000, Arch::Mips32, Some(0x10000)),
        ),
        (
            "raw-ppc32-bl",
            raw(&ppc_blob(), 0x10000, Arch::Ppc32, Some(0x10000)),
        ),
        (
            "raw-ppc64-bl",
            raw(&ppc_blob(), 0x10000, Arch::Ppc64, Some(0x10000)),
        ),
        (
            "raw-riscv32-auipc",
            raw(&riscv_blob(), 0x10000, Arch::Riscv32, Some(0x10000)),
        ),
        (
            "raw-riscv64-auipc",
            raw(&riscv_blob(), 0x10000, Arch::Riscv64, Some(0x10000)),
        ),
        (
            "raw-thumb-bl",
            raw(&thumb_blob(), 0x5000, Arch::Thumb, Some(0x5000)),
        ),
        ("text-garbage", open_fixture(common::builders::GARBAGE_NAME)),
    ]
}

/// Frozen digests over [`corpus`]: `(case name, [`fingerprint`])`.
const GOLDEN_ANALYSIS: &[(&str, u64)] = &[
    ("coff-minimal", 0x3361f0450fed7373),
    ("minimal-elf", 0xff346b95c2c9bad2),
    ("pdb-mini", 0x71df7c004d5bc504),
    ("pe32-basic", 0xa7711ea0dd141c60),
    ("pe32-ordinals", 0x4db2228ab2f7a279),
    ("raw-x64", 0x343e213ecfaf8c5d),
    ("raw-x86-32-inferred", 0x24a9de4a04a82591),
    ("raw-aarch64-adrp", 0x694b11e64e332ef4),
    ("raw-arm32-ldr", 0x9c789f97ca43a5e7),
    ("raw-mips32-jal", 0x00ab148f06ad3119),
    ("raw-ppc32-bl", 0x7da98d84ba6c6114),
    ("raw-ppc64-bl", 0x8eff8f89b8725f3a),
    ("raw-riscv32-auipc", 0xdba91d04008a6f91),
    ("raw-riscv64-auipc", 0x0da4a0f687b547c6),
    ("raw-thumb-bl", 0x4774c1bbe2e5dad8),
    ("text-garbage", 0x6fc8a934efd4644c),
];

#[test]
fn frozen_output_matches_golden() {
    let cases = corpus();
    let got: Vec<(&str, u64)> = cases.iter().map(|(n, a)| (*n, fingerprint(a))).collect();

    let want_names: BTreeSet<&str> = GOLDEN_ANALYSIS.iter().map(|(n, _)| *n).collect();
    let got_names: BTreeSet<&str> = got.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        got_names, want_names,
        "golden table must cover exactly the corpus (no missing/extra rows)"
    );

    let archs: BTreeSet<&str> = cases.iter().map(|(_, a)| arch_name(a.arch)).collect();
    for arch in [
        Arch::X86_64,
        Arch::X86_32,
        Arch::Aarch64,
        Arch::Arm32,
        Arch::Thumb,
        Arch::Riscv32,
        Arch::Riscv64,
        Arch::Mips32,
        Arch::Ppc32,
        Arch::Ppc64,
    ] {
        assert!(
            archs.contains(arch_name(arch)),
            "corpus must exercise {arch:?}"
        );
    }

    let mut bad = Vec::new();
    for (name, digest) in &got {
        let want = GOLDEN_ANALYSIS
            .iter()
            .find(|(n, _)| n == name)
            .expect("covered");
        if want.1 != *digest {
            bad.push(format!("(\"{name}\", 0x{digest:016x}),"));
        }
    }
    assert!(
        bad.is_empty(),
        "analysis output changed; update `GOLDEN_ANALYSIS` in `tests/analysis_revision.rs` \
(the derived `ANALYSIS_REVISION` already invalidates caches).\nReady-to-paste rows:\n{}",
        bad.join("\n")
    );
}
