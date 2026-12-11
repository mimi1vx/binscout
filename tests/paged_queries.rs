//! Paged-query allocation bounds: differential equivalence plus page-sized
//! intermediates.
//!
//! The `Analysis` page helpers must return the identical bounded page as the
//! old collect-all-then-slice path while cloning only the selected page.
//! `strings_page_filtered` additionally preserves lazy pattern error
//! semantics (bad/overlong patterns error only when a row survives earlier
//! filters, even for zero-limit/beyond-end pages).
//!
//! The transport matrix below covers every paged CLI command and every paged
//! MCP tool against one shared fixture: each surface must emit the same
//! protocol-1 envelope with a `total` walked exactly once via `next_offset`.
//! Zero-hit tools still validate the envelope shape; the big-block blob
//! carries the non-vacuous cap/clip proof.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::process::{Command, Stdio};

use binscout::decode::disasm::{Arch, Insn};
use binscout::engine::analysis::{Analysis, StringsFilter, Xref, XrefKind};
use binscout::protocol::MAX_ROWS;
use binscout::scan::strings::{Encoding, MAX_PATTERN_LEN, StringHit};
use serde_json::{Value, json};

use common::{binscout_bin, cleanup, mcp_bin, temp_db, tmpdir, write_bin, write_fixture};

thread_local! {
    static THREAD_ALLOC_BYTES: Cell<usize> = const { Cell::new(0) };
    static THREAD_ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
}

struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        THREAD_ALLOC_BYTES.with(|b| b.set(b.get().saturating_add(layout.size())));
        THREAD_ALLOC_COUNT.with(|c| c.set(c.get().saturating_add(1)));
        // SAFETY: delegates to the system allocator with the same layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: delegates to the system allocator with the same layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

fn reset_thread_allocs() {
    THREAD_ALLOC_BYTES.with(|b| b.set(0));
    THREAD_ALLOC_COUNT.with(|c| c.set(0));
}

fn thread_allocs() -> (usize, usize) {
    (
        THREAD_ALLOC_COUNT.with(|c| c.get()),
        THREAD_ALLOC_BYTES.with(|b| b.get()),
    )
}

fn oracle_slice<T: Clone>(items: &[T], offset: usize, limit: usize) -> Vec<T> {
    items
        .iter()
        .skip(offset)
        .take(limit.min(MAX_ROWS))
        .cloned()
        .collect()
}

fn test_insn(addr: u64) -> Insn {
    Insn {
        addr,
        size: 1,
        bytes: vec![0x90],
        mnem: "nop".to_string(),
        ops: Vec::new(),
        branch_target: None,
        mem_target: None,
        table_base: None,
        import: None,
        target_name: None,
        comment: None,
        string: None,
        operands: Vec::new(),
        thumb: false,
    }
}

fn build_functions(n: usize) -> BTreeMap<u64, binscout::engine::analysis::Function> {
    let mut map = BTreeMap::new();
    for i in 0..n {
        let entry = 0x1000 + (i as u64) * 0x10;
        let mut blocks = BTreeMap::new();
        blocks.insert(
            entry,
            binscout::engine::analysis::BasicBlock {
                start: entry,
                insns: vec![test_insn(entry)],
            },
        );
        let name = if i % 2 == 0 {
            Some(format!("fn-{i:05}"))
        } else {
            None
        };
        map.insert(
            entry,
            binscout::engine::analysis::Function::from_parts(
                entry,
                name,
                blocks,
                &[],
                Vec::new(),
                &[],
                None,
            ),
        );
    }
    map
}

fn build_blocks_analysis(n_blocks: usize) -> Analysis {
    let entry = 0x2000;
    let mut blocks = BTreeMap::new();
    for i in 0..n_blocks {
        let start = entry + (i as u64) * 0x10;
        blocks.insert(
            start,
            binscout::engine::analysis::BasicBlock {
                start,
                insns: vec![test_insn(start)],
            },
        );
    }
    let mut functions = BTreeMap::new();
    functions.insert(
        entry,
        binscout::engine::analysis::Function::from_parts(
            entry,
            Some("many-blocks".to_string()),
            blocks,
            &[],
            Vec::new(),
            &[],
            None,
        ),
    );
    Analysis::from_parts(
        Arch::X86_64,
        functions,
        &[],
        Vec::new(),
        Vec::new(),
        binscout::engine::analysis::Diagnostics::empty(),
    )
}

fn build_xrefs(n: usize) -> Vec<Xref> {
    (0..n)
        .map(|i| Xref {
            from: 0x1000 + (i as u64) * 4,
            to: 0x5000 + ((i % 7) as u64),
            kind: match i % 3 {
                0 => XrefKind::Code,
                1 => XrefKind::Data,
                _ => XrefKind::String,
            },
        })
        .collect()
}

fn build_strings(n: usize) -> Vec<StringHit> {
    (0..n)
        .map(|i| StringHit {
            offset: i * 32,
            vaddr: Some(0x4000 + (i as u64) * 32),
            encoding: Encoding::Ascii,
            value: format!("qmatch-{i:05}-abcdef"),
            section: Some(if i % 5 == 0 {
                ".text".to_string()
            } else {
                ".rdata".to_string()
            }),
            executable: i % 5 == 0,
        })
        .collect()
}

fn build_analysis(funcs: usize, xrefs: usize, strings: usize) -> Analysis {
    Analysis::from_parts(
        Arch::X86_64,
        build_functions(funcs),
        &[],
        build_xrefs(xrefs),
        build_strings(strings),
        binscout::engine::analysis::Diagnostics::empty(),
    )
}

fn offsets(n: usize) -> Vec<usize> {
    vec![
        0,
        1,
        2,
        5,
        n.saturating_sub(1),
        n,
        n.saturating_add(5),
        usize::MAX - 1,
        usize::MAX,
    ]
}

fn limits() -> Vec<usize> {
    vec![0, 1, 2, 5, MAX_ROWS - 1, MAX_ROWS, MAX_ROWS + 1, usize::MAX]
}

#[test]
fn functions_page_matches_collect_all_oracle() {
    let n = 60;
    let a = build_analysis(n, 0, 0);
    // Oracle rows in storage (entry) order, as the old path built them.
    for &off in &offsets(n) {
        for &lim in &limits() {
            let full: Vec<_> = a
                .functions
                .values()
                .map(|f| binscout::engine::analysis::FunctionSummary {
                    id: f.id(),
                    entry: f.entry,
                    name: f.name.clone(),
                    blocks: f.blocks.len(),
                    insns: f.insn_count(),
                    calls: a.calls_of(f.entry),
                    noreturn: f.noreturn,
                })
                .collect();
            let want = oracle_slice(&full, off, lim);
            let got = a.functions_page(off, lim);
            assert_eq!(got, want, "functions_page off={off} lim={lim}");
        }
    }
}

#[test]
fn blocks_page_matches_oracle_and_none_semantics() {
    let n = 60;
    let a = build_blocks_analysis(n);
    assert!(a.blocks_page(0x9999, 0, 10).is_none());
    for &off in &offsets(n) {
        for &lim in &limits() {
            let f = a.functions.get(&0x2000).expect("fixture func");
            let full: Vec<_> = f
                .blocks
                .values()
                .map(|b| binscout::engine::analysis::BlockSummary {
                    id: b.id(0x2000),
                    start: b.start,
                    end: b.end(),
                    insns: b.insns.len(),
                    succs: f.successors(b.start),
                })
                .collect();
            let want = oracle_slice(&full, off, lim);
            let got = a.blocks_page(0x2000, off, lim).expect("known func is Some");
            assert_eq!(got, want, "blocks_page off={off} lim={lim}");
        }
    }
    // Known function, beyond-end page is Some(empty), not None.
    assert_eq!(
        a.blocks_page(0x2000, n + 100, 10)
            .expect("beyond end is Some"),
        Vec::new()
    );
}

#[test]
fn xrefs_page_matches_oracle_for_all_kinds() {
    let n = 90;
    let a = build_analysis(0, n, 0);
    let kinds = [
        None,
        Some(XrefKind::Code),
        Some(XrefKind::Data),
        Some(XrefKind::String),
    ];
    for kind in kinds {
        let full: Vec<Xref> = match kind {
            Some(k) => a.xrefs.iter().copied().filter(|x| x.kind == k).collect(),
            None => a.xrefs.clone(),
        };
        for &off in &offsets(full.len()) {
            for &lim in &limits() {
                let want = oracle_slice(&full, off, lim);
                let got = a.xrefs_page(kind, off, lim);
                assert_eq!(got, want, "xrefs_page {kind:?} off={off} lim={lim}");
            }
        }
    }
}

#[test]
fn empty_sets_page_empty() {
    let a = Analysis::from_parts(
        Arch::X86_64,
        BTreeMap::new(),
        &[],
        Vec::new(),
        Vec::new(),
        binscout::engine::analysis::Diagnostics::empty(),
    );
    for &off in &[0, 1, usize::MAX] {
        for &lim in &[0, 1, MAX_ROWS + 1, usize::MAX] {
            assert!(a.functions_page(off, lim).is_empty());
            assert!(a.xrefs_page(None, off, lim).is_empty());
            assert!(a.xrefs_page(Some(XrefKind::Code), off, lim).is_empty());
            assert!(a.strings_page(off, lim).is_empty());
            let f = StringsFilter {
                start: off,
                limit: lim,
                ..StringsFilter::default()
            };
            assert!(
                a.strings_page_filtered(&f)
                    .expect("empty filters work")
                    .is_empty()
            );
        }
    }
    assert!(a.blocks_page(0x1000, 0, 10).is_none());
}

fn filtered_oracle(a: &Analysis, filter: &StringsFilter) -> Result<Vec<StringHit>, String> {
    let show_code = filter.include_code || filter.section.is_some() || filter.pattern.is_some();
    let mut matcher: Option<binscout::scan::strings::PatternMatcher<'_>> = None;
    let mut rows: Vec<StringHit> = Vec::new();
    for h in &a.strings {
        if h.executable && !show_code {
            continue;
        }
        if let Some(sec) = &filter.section
            && h.section.as_deref() != Some(sec.as_str())
        {
            continue;
        }
        if let Some(min) = filter.min_len
            && h.value.chars().count() < min
        {
            continue;
        }
        if let Some(pat) = &filter.pattern {
            if matcher.is_none() {
                matcher = Some(
                    binscout::scan::strings::PatternMatcher::compile(pat)
                        .map_err(|e| format!("{e:?}"))?,
                );
            }
            if !matcher.as_ref().expect("compiled").is_match(&h.value) {
                continue;
            }
        }
        rows.push(h.clone());
    }
    Ok(oracle_slice(&rows, filter.start, filter.limit))
}

#[test]
fn filtered_strings_match_oracle_across_paging_and_filters() {
    let a = build_analysis(0, 0, 200);
    let patterns: Vec<Option<String>> = vec![
        None,
        Some(String::new()),
        Some("qmatch-".to_string()),
        Some("00001".to_string()),
        Some("QMATCH-".to_string()),
        Some("regex:qmatch-[0-9]+-abcdef".to_string()),
        Some("regex:^qmatch-00001-abcdef$".to_string()),
    ];
    let mut filters: Vec<StringsFilter> = Vec::new();
    for pattern in &patterns {
        for section in [
            None,
            Some(".rdata".to_string()),
            Some(".text".to_string()),
            Some(".nope".to_string()),
        ] {
            for min_len in [None, Some(1), Some(18), Some(10_000)] {
                for include_code in [false, true] {
                    filters.push(StringsFilter {
                        pattern: pattern.clone(),
                        section: section.clone(),
                        min_len,
                        include_code,
                        start: 0,
                        limit: 50,
                    });
                }
            }
        }
    }
    for base in filters {
        // all_matching-style paging sweep plus edge offsets/limits
        let total = a.strings.len();
        for &start in &offsets(total) {
            for &limit in &limits() {
                let f = StringsFilter {
                    start,
                    limit,
                    ..base.clone()
                };
                let want = filtered_oracle(&a, &f).expect("valid patterns must succeed");
                let got = a
                    .strings_page_filtered(&f)
                    .expect("valid patterns must succeed");
                assert_eq!(
                    got, want,
                    "filtered mismatch pattern={:?} section={:?} min_len={:?} code={} start={start} limit={limit}",
                    base.pattern, base.section, base.min_len, base.include_code,
                );
            }
        }
    }
}

#[test]
fn invalid_pattern_error_behavior_unchanged() {
    let a = build_analysis(0, 0, 200);
    let bad = "regex:([".to_string();
    let overlong = "y".repeat(MAX_PATTERN_LEN + 1);

    // Eligible hits: errors even for empty pages.
    for pat in [bad.clone(), overlong.clone()] {
        for f in [
            StringsFilter {
                pattern: Some(pat.clone()),
                ..StringsFilter::default()
            },
            StringsFilter {
                pattern: Some(pat.clone()),
                limit: 0,
                ..StringsFilter::default()
            },
            StringsFilter {
                pattern: Some(pat.clone()),
                start: 10_000,
                ..StringsFilter::default()
            },
            StringsFilter {
                pattern: Some(pat.clone()),
                start: usize::MAX,
                limit: usize::MAX,
                ..StringsFilter::default()
            },
        ] {
            assert!(
                a.strings_page_filtered(&f).is_err(),
                "eligible bad pattern must error: {f:?}"
            );
            assert!(
                filtered_oracle(&a, &f).is_err(),
                "oracle must agree on error: {f:?}"
            );
        }
    }

    // Fully prefiltered: no eligible rows, success empty even for bad patterns.
    for pat in [bad, overlong] {
        for f in [
            StringsFilter {
                pattern: Some(pat.clone()),
                section: Some(".nope".to_string()),
                ..StringsFilter::default()
            },
            StringsFilter {
                pattern: Some(pat.clone()),
                min_len: Some(10_000),
                ..StringsFilter::default()
            },
        ] {
            let got = a
                .strings_page_filtered(&f)
                .expect("prefiltered bad pattern must succeed");
            assert!(got.is_empty());
            assert!(filtered_oracle(&a, &f).expect("oracle agrees").is_empty());
        }
    }
}

#[test]
fn allocation_scales_with_page_not_matches_strings() {
    let n = 20_000;
    let a = build_analysis(0, 0, n);
    let base = StringsFilter {
        pattern: Some("qmatch-".to_string()),
        ..StringsFilter::default()
    };
    // Sanity: the population really is large.
    let full = a
        .strings_page_filtered(&StringsFilter {
            start: 0,
            limit: usize::MAX,
            ..base.clone()
        })
        .expect("full query works");
    assert_eq!(full.len(), MAX_ROWS.min(n));

    // Measure on freshly spawned threads: libtest reuses pool threads, so
    // same-thread thread-local counters could otherwise carry harness noise.
    let measure = |start: usize, limit: usize| -> (Vec<StringHit>, usize, usize) {
        std::thread::scope(|s| {
            s.spawn(|| {
                reset_thread_allocs();
                let page = a
                    .strings_page_filtered(&StringsFilter {
                        start,
                        limit,
                        ..base.clone()
                    })
                    .expect("paged query works");
                let (count, bytes) = thread_allocs();
                (page, count, bytes)
            })
            .join()
            .expect("worker joins")
        })
    };
    let (small, small_count, small_bytes) = measure(0, 10);
    assert_eq!(small.len(), 10);
    let (large, large_count, large_bytes) = measure(0, 500);
    assert_eq!(large.len(), 500);

    assert!(
        small_count <= 10 * 2 + 30,
        "small page must clone ~page rows, got {small_count} allocs for 20k matches"
    );
    assert!(
        small_bytes <= 32 * 1024,
        "small page must stay small, got {small_bytes} bytes for 20k matches"
    );
    assert!(
        large_count > small_count && large_bytes > small_bytes,
        "allocation must grow with page ({small_count}/{small_bytes}) vs ({large_count}/{large_bytes})"
    );
    assert!(
        large_count <= 500 * 2 + 60,
        "large page must still scale with page, got {large_count} allocs"
    );
    // Page contents are the dense prefix of the full match sequence.
    assert_eq!(&large[..10], &small[..]);
}

#[test]
fn allocation_scales_with_page_not_matches_functions() {
    let n = 5_000;
    let a = build_analysis(n, 0, 0);

    let measure = |offset: usize, limit: usize| {
        std::thread::scope(|s| {
            s.spawn(|| {
                reset_thread_allocs();
                let page = a.functions_page(offset, limit);
                let (count, bytes) = thread_allocs();
                (page, count, bytes)
            })
            .join()
            .expect("worker joins")
        })
    };
    let (small, small_count, small_bytes) = measure(0, 5);
    assert_eq!(small.len(), 5);
    let (large, large_count, large_bytes) = measure(0, 200);
    assert_eq!(large.len(), 200);

    assert!(
        small_count <= 5 * 4 + 10,
        "small function page must scale with page, got {small_count} allocs for {n} functions"
    );
    assert!(
        small_bytes <= 32 * 1024,
        "small function page must stay small, got {small_bytes} bytes"
    );
    assert!(
        large_count > small_count && large_bytes > small_bytes,
        "function allocation must grow with page ({small_count}/{small_bytes}) vs ({large_count}/{large_bytes})"
    );
    assert_eq!(&large[..5], &small[..]);
}

#[test]
fn allocation_scales_with_page_not_matches_xrefs() {
    let n = 100_000;
    let a = build_analysis(0, n, 0);

    let measure = |offset: usize, limit: usize| {
        std::thread::scope(|s| {
            s.spawn(|| {
                reset_thread_allocs();
                let page = a.xrefs_page(Some(XrefKind::Code), offset, limit);
                let (count, bytes) = thread_allocs();
                (page, count, bytes)
            })
            .join()
            .expect("worker joins")
        })
    };
    let (small, small_count, small_bytes) = measure(0, 5);
    assert_eq!(small.len(), 5);
    let (large, large_count, large_bytes) = measure(0, 500);
    assert_eq!(large.len(), 500);

    assert!(
        small_bytes <= 4 * 1024,
        "small xref page must not materialize all matches, got {small_bytes} bytes"
    );
    assert!(
        small_count <= 4,
        "small xref page must allocate ~page vec only, got {small_count} allocs"
    );
    assert!(
        large_bytes > small_bytes,
        "xref allocation must grow with page ({small_bytes}) vs ({large_bytes})"
    );
    assert!(
        large_count <= 10,
        "large xref page must allocate ~page vec only, got {large_count} allocs"
    );
    assert_eq!(&large[..5], &small[..]);
}

// --- Transport matrix: every paged CLI command and MCP tool emits the
// --- same protocol-1 envelope. Zero-hit tools validate the shape; the
// --- big-block blob below carries the non-vacuous cap proof.

/// Assert the protocol-1 page envelope invariants for one paged payload.
fn assert_page(v: &Value, offset: usize, requested_limit: usize, what: &str) {
    assert_eq!(v["protocol"], 1, "{what}: protocol revision: {v}");
    let total = v["total"].as_u64().expect("{what}: total") as usize;
    let limit = v["limit"].as_u64().expect("{what}: limit") as usize;
    let items = v["items"].as_array().expect("{what}: items");
    assert_eq!(v["offset"], offset, "{what}: offset echoed: {v}");
    assert!(
        limit <= MAX_ROWS,
        "{what}: limit clipped to the row cap: {v}"
    );
    assert!(
        limit <= requested_limit,
        "{what}: limit never exceeds the request: {v}"
    );
    assert!(
        items.len() <= limit,
        "{what}: page holds at most the limit: {v}"
    );
    if !items.is_empty() {
        assert!(
            total >= offset + items.len(),
            "{what}: total covers the page: {v}"
        );
    }
    let next = v["next_offset"].as_u64();
    if limit == 0 {
        assert!(next.is_none(), "{what}: zero limit ends paging: {v}");
    } else if offset + items.len() < total {
        assert_eq!(
            next,
            Some((offset + items.len()) as u64),
            "{what}: next page continues: {v}"
        );
    } else {
        assert!(next.is_none(), "{what}: exhausted page ends: {v}");
    }
}

/// Assert the three `diff` list envelopes share one offset/limit.
fn assert_diff(v: &Value, offset: usize, requested_limit: usize, what: &str) {
    for list in ["added", "removed", "changed"] {
        assert_page(&v[list], offset, requested_limit, &format!("{what}/{list}"));
    }
}

/// Run the CLI; stdout must be one JSON value and the exit must succeed.
fn run_cli(args: &[&str]) -> Value {
    let out = Command::new(binscout_bin())
        .args(args)
        .output()
        .expect("spawn binscout");
    let text = String::from_utf8(out.stdout).expect("stdout is utf-8");
    let v: Value = serde_json::from_str(text.trim_end())
        .unwrap_or_else(|_| panic!("stdout must be one JSON value, got: {text:?}"));
    assert!(out.status.success(), "CLI failed: {v}");
    v
}

#[test]
fn cli_page_envelope_matrix_covers_every_paged_command() {
    let dir = tmpdir("paged-matrix-cli");
    let bin = write_fixture(&dir, "pe32-basic.exe").display().to_string();
    let db = temp_db(&dir, "matrix").display().to_string();
    // Two copies for `diff`: identical builds diff to three empty pages.
    let pe = common::fixture_bytes("pe32-basic.exe");
    let bin_a = write_bin(&dir, "a.exe", &pe).display().to_string();
    let bin_b = write_bin(&dir, "b.exe", &pe).display().to_string();
    let db_a = temp_db(&dir, "a").display().to_string();
    let db_b = temp_db(&dir, "b").display().to_string();
    #[cfg(feature = "yara")]
    let yara_rules = {
        let p = dir.join("save.yar");
        std::fs::write(&p, r#"rule save { strings: $a = "SAVE" condition: $a }"#)
            .expect("write rules");
        p.display().to_string()
    };

    let over = (MAX_ROWS + 1).to_string();
    let entry = "0x401000";
    let rows: Vec<(&str, Vec<String>)> = [
        ("functions", vec![bin.clone()]),
        ("blocks", vec![bin.clone(), entry.to_string()]),
        (
            "block-insns",
            vec![bin.clone(), entry.to_string(), entry.to_string()],
        ),
        ("diagnostics", vec![bin.clone()]),
        ("callees", vec![bin.clone(), entry.to_string()]),
        ("callers", vec![bin.clone(), entry.to_string()]),
        ("slice", vec![bin.clone(), entry.to_string()]),
        ("xrefs", vec![bin.clone()]),
        ("strings", vec![bin.clone()]),
        ("stack-strings", vec![bin.clone()]),
        ("flirt-hints", vec![bin.clone()]),
        ("go-funcs", vec![bin.clone()]),
        ("search-bytes", vec![bin.clone(), "55 89 E5".to_string()]),
        ("crypto-scan", vec![bin.clone()]),
        #[cfg(feature = "yara")]
        ("scan-yara", vec![bin.clone(), yara_rules.clone()]),
    ]
    .into_iter()
    .collect();
    for (name, tail) in &rows {
        let mut args: Vec<String> = vec!["--db".to_string(), db.clone(), (*name).to_string()];
        args.extend(tail.iter().cloned());
        args.push("--limit".to_string());
        args.push(over.clone());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let v = run_cli(&refs);
        assert_page(&v, 0, MAX_ROWS + 1, name);
    }
    // `diff` takes two binaries plus per-side DBs instead of `--db`.
    let v = run_cli(&[
        "diff", &bin_a, &bin_b, "--db-a", &db_a, "--db-b", &db_b, "--limit", &over,
    ]);
    assert_diff(&v, 0, MAX_ROWS + 1, "diff");

    // Limit-1 walks rebuild the exact total for the row-bearing commands.
    walk_cli(&["--db", &db, "xrefs", &bin], "--offset", "xrefs");
    walk_cli(&["--db", &db, "strings", &bin], "--start", "strings");
    walk_cli(
        &["--db", &db, "search-bytes", &bin, "55 89 E5"],
        "--offset",
        "search-bytes",
    );
    walk_cli(
        &["--db", &db, "block-insns", &bin, entry, entry],
        "--offset",
        "block-insns",
    );

    // Limit 0 and past-end offsets are normal empty pages, not errors.
    let v = run_cli(&["--db", &db, "functions", &bin, "--limit", "0"]);
    assert_page(&v, 0, 0, "functions/limit-0");
    let v = run_cli(&["--db", &db, "functions", &bin, "--offset", "99999"]);
    assert_page(&v, 99999, 50, "functions/past-end");
    cleanup(&dir);
}

/// Walk one CLI command with `--limit 1` from offset 0 to exhaustion,
/// following `next_offset`; the recovered rows must equal `total`.
fn walk_cli(base: &[&str], offset_flag: &str, name: &str) {
    let mut offset = 0usize;
    let mut recovered = 0usize;
    let total = loop {
        let mut args: Vec<String> = base.iter().map(|s| s.to_string()).collect();
        args.push(offset_flag.to_string());
        args.push(offset.to_string());
        args.push("--limit".to_string());
        args.push("1".to_string());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let v = run_cli(&refs);
        assert_page(&v, offset, 1, name);
        let t = v["total"].as_u64().expect("total") as usize;
        recovered += v["items"].as_array().expect("items").len();
        match v["next_offset"].as_u64() {
            Some(next) => offset = next as usize,
            None => break t,
        }
    };
    assert_eq!(recovered, total, "{name}: walked rows must equal total");
}

#[test]
fn cli_big_blob_pages_clip_at_max_rows() {
    // Non-vacuous cap proof: 1201 blocks / 2701 instructions.
    let dir = tmpdir("paged-big-blob");
    let bin = write_bin(&dir, "big.bin", &common::big_blob())
        .display()
        .to_string();
    let db = temp_db(&dir, "big").display().to_string();
    let d = db.as_str();

    let v = run_cli(&["--db", d, "blocks", &bin, "0x0", "--limit", "5000"]);
    assert_eq!(v["total"], 1201);
    assert_page(&v, 0, 5000, "blocks/big-blob");
    assert_eq!(v["limit"], MAX_ROWS);
    assert_eq!(v["items"].as_array().expect("items").len(), MAX_ROWS);
    assert_eq!(v["next_offset"], MAX_ROWS);
    // Second page holds the remaining 177 rows and ends paging.
    let v = run_cli(&[
        "--db", d, "blocks", &bin, "0x0", "--offset", "1024", "--limit", "5000",
    ]);
    assert_page(&v, 1024, 5000, "blocks/big-blob-tail");
    assert_eq!(v["items"].as_array().expect("items").len(), 177);
    assert!(v["next_offset"].is_null());

    // The 1501-instruction opening block clips the same way.
    let head = run_cli(&["--db", d, "blocks", &bin, "0x0", "--limit", "1"]);
    let first = head["items"][0]["start"]
        .as_u64()
        .expect("start")
        .to_string();
    let v = run_cli(&[
        "--db",
        d,
        "block-insns",
        &bin,
        "0x0",
        &first,
        "--limit",
        "5000",
    ]);
    assert_eq!(v["total"], 1501);
    assert_page(&v, 0, 5000, "block-insns/big-blob");
    assert_eq!(v["limit"], MAX_ROWS);
    assert_eq!(v["items"].as_array().expect("items").len(), MAX_ROWS);
    assert_eq!(v["next_offset"], MAX_ROWS);

    // Zero limit and past-end offsets stay normal empty pages.
    let v = run_cli(&["--db", d, "blocks", &bin, "0x0", "--limit", "0"]);
    assert_page(&v, 0, 0, "blocks/limit-0");
    let v = run_cli(&["--db", d, "blocks", &bin, "0x0", "--offset", "99999"]);
    assert_eq!(v["total"], 1201);
    assert_page(&v, 99999, 50, "blocks/past-end");
    cleanup(&dir);
}

// --- MCP transport matrix: the same 16 surfaces over one server session. ---

fn mcp_req(id: u64, method: &str, params: Value) -> String {
    serde_json::to_string(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
        .expect("request serializes")
}

fn mcp_call(id: u64, name: &str, args: Value) -> String {
    mcp_req(id, "tools/call", json!({"name": name, "arguments": args}))
}

/// One JSON-RPC request line plus notification; returns response lines.
fn mcp_session(lines: &[String]) -> Vec<Value> {
    let mut child = Command::new(mcp_bin())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn binscout-mcp");
    {
        let stdin = child.stdin.as_mut().expect("piped stdin");
        for line in lines {
            writeln!(stdin, "{line}").expect("write request");
        }
    }
    let out = child.wait_with_output().expect("server exits on stdin EOF");
    assert!(out.status.success(), "server exit: {}", out.status);
    let text = String::from_utf8(out.stdout).expect("stdout utf-8");
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str(l).unwrap_or_else(|_| panic!("response line must be JSON: {l:?}"))
        })
        .collect()
}

/// Tool result text payload (asserts `isError` is absent/false).
fn mcp_tool_text(resp: &Value) -> &str {
    let result = resp
        .get("result")
        .unwrap_or_else(|| panic!("tool must return result: {resp}"));
    assert_ne!(
        result.get("isError"),
        Some(&Value::Bool(true)),
        "tool error: {resp}"
    );
    result["content"][0]["text"].as_str().expect("text content")
}

#[test]
fn mcp_page_envelope_matrix_covers_every_paged_tool() {
    let dir = tmpdir("paged-matrix-mcp");
    let bin = write_fixture(&dir, "pe32-basic.exe").display().to_string();
    let db = temp_db(&dir, "matrix").display().to_string();
    let b = || Value::String(bin.clone());
    let d = || Value::String(db.clone());
    // Two copies for `diff`, mirroring the CLI matrix.
    let pe = common::fixture_bytes("pe32-basic.exe");
    let bin_a = write_bin(&dir, "a.exe", &pe).display().to_string();
    let bin_b = write_bin(&dir, "b.exe", &pe).display().to_string();
    let db_a = temp_db(&dir, "a").display().to_string();
    let db_b = temp_db(&dir, "b").display().to_string();
    #[cfg(feature = "yara")]
    let yara_rules = {
        let p = dir.join("save.yar");
        std::fs::write(&p, r#"rule save { strings: $a = "SAVE" condition: $a }"#)
            .expect("write rules");
        p.display().to_string()
    };
    let entry = "0x401000";
    let over = MAX_ROWS + 1;

    let lines = vec![
        mcp_req(
            1,
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}),
        ),
        serde_json::to_string(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .expect("n"),
        mcp_call(
            10,
            "functions",
            json!({"binary": b(), "db": d(), "limit": over}),
        ),
        mcp_call(
            11,
            "blocks",
            json!({"binary": b(), "db": d(), "addr": entry, "limit": over}),
        ),
        mcp_call(
            12,
            "block_insns",
            json!({"binary": b(), "db": d(), "addr": entry, "block": entry, "limit": over}),
        ),
        mcp_call(
            13,
            "diagnostics",
            json!({"binary": b(), "db": d(), "limit": over}),
        ),
        mcp_call(
            14,
            "callees",
            json!({"binary": b(), "db": d(), "addr": entry, "limit": over}),
        ),
        mcp_call(
            15,
            "callers",
            json!({"binary": b(), "db": d(), "addr": entry, "limit": over}),
        ),
        mcp_call(
            16,
            "slice",
            json!({"binary": b(), "db": d(), "addr": entry, "limit": over}),
        ),
        mcp_call(
            17,
            "xrefs",
            json!({"binary": b(), "db": d(), "limit": over}),
        ),
        mcp_call(
            18,
            "strings",
            json!({"binary": b(), "db": d(), "limit": over}),
        ),
        mcp_call(
            19,
            "stack_strings",
            json!({"binary": b(), "db": d(), "limit": over}),
        ),
        mcp_call(
            20,
            "flirt_hints",
            json!({"binary": b(), "db": d(), "limit": over}),
        ),
        mcp_call(
            21,
            "go_funcs",
            json!({"binary": b(), "db": d(), "limit": over}),
        ),
        mcp_call(
            22,
            "search_bytes",
            json!({"binary": b(), "db": d(), "pattern": "55 89 E5", "limit": over}),
        ),
        mcp_call(
            23,
            "crypto_scan",
            json!({"binary": b(), "db": d(), "limit": over}),
        ),
        #[cfg(feature = "yara")]
        mcp_call(
            24,
            "scan_yara",
            json!({"binary": b(), "db": d(), "rules": yara_rules, "limit": over}),
        ),
        mcp_call(
            25,
            "diff",
            json!({"binary_a": bin_a, "binary_b": bin_b, "db_a": db_a, "db_b": db_b, "limit": over}),
        ),
        // Limit 0 and past-end offsets are normal empty pages, not errors.
        mcp_call(
            26,
            "blocks",
            json!({"binary": b(), "db": d(), "addr": entry, "limit": 0}),
        ),
        mcp_call(
            27,
            "blocks",
            json!({"binary": b(), "db": d(), "addr": entry, "offset": 99999}),
        ),
    ];
    let resps = mcp_session(&lines);
    // Every request but the notification gets exactly one response.
    assert_eq!(resps.len() + 1, lines.len(), "{resps:?}");
    let by_id: HashMap<u64, &Value> = resps
        .iter()
        .map(|r| (r["id"].as_u64().expect("numeric id"), r))
        .collect();
    let tool_page =
        |id: u64| -> Value { serde_json::from_str(mcp_tool_text(by_id[&id])).expect("tool json") };
    for (id, name) in [
        (10u64, "functions"),
        (11, "blocks"),
        (12, "block_insns"),
        (13, "diagnostics"),
        (14, "callees"),
        (15, "callers"),
        (16, "slice"),
        (17, "xrefs"),
        (18, "strings"),
        (19, "stack_strings"),
        (20, "flirt_hints"),
        (21, "go_funcs"),
        (22, "search_bytes"),
        (23, "crypto_scan"),
    ] {
        assert_page(&tool_page(id), 0, over, name);
    }
    #[cfg(feature = "yara")]
    assert_page(&tool_page(24), 0, over, "scan_yara");
    assert_diff(&tool_page(25), 0, over, "diff");
    assert_page(&tool_page(26), 0, 0, "blocks/limit-0");
    assert_page(&tool_page(27), 99999, 50, "blocks/past-end");
    cleanup(&dir);
}

#[test]
fn xref_rows_page_token_round_trip_stale_and_malformed() {
    use binscout::error::Error;

    let dir = tmpdir("xref-page-token");
    let proj = common::open_test_project(&dir, "pe32-basic.exe");
    let to = Some(common::builders::BASIC_STRING_VA);
    let kind = Some(XrefKind::String);

    // Untokened page 1 mints the token binding page 2 on this snapshot.
    let page1 = proj
        .query()
        .xref_rows_envelope_pinned(to, None, kind, None, 1, None)
        .expect("xrefs page 1");
    assert!(page1.total > 1, "fixture needs >1 matching xref: {page1:?}");
    let token = page1
        .page_token
        .clone()
        .expect("xrefs page 1 mints a page_token");
    assert!(token.starts_with("v1:"), "{token}");
    assert!(token.ends_with(":1"), "token binds offset 1: {token}");

    // The pre-existing untokened envelope entry point stamps the same
    // deterministic token, matching `functions_envelope`/`strings_envelope`.
    let plain1 = proj.query().xref_rows_envelope(to, None, kind, 0, 1);
    assert_eq!(plain1.page_token.as_deref(), Some(token.as_str()));
    assert_eq!(
        serde_json::to_value(&plain1.items).expect("items serialize"),
        serde_json::to_value(&page1.items).expect("items serialize")
    );

    // Token-only page 2 equals untokened offset-1 page 2.
    let plain2 = proj.query().xref_rows_envelope(to, None, kind, 1, 1);
    let pinned2 = proj
        .query()
        .xref_rows_envelope_pinned(to, None, kind, None, 1, Some(&token))
        .expect("xrefs token page 2");
    assert_eq!(pinned2.offset, 1);
    assert_eq!(
        serde_json::to_value(&pinned2.items).expect("items serialize"),
        serde_json::to_value(&plain2.items).expect("items serialize")
    );
    assert_eq!(pinned2.total, plain2.total);
    assert_eq!(pinned2.limit, plain2.limit);
    assert_eq!(pinned2.next_offset, plain2.next_offset);

    // Token plus a mismatched requested offset: typed Invalid, no fallback.
    let err = proj
        .query()
        .xref_rows_envelope_pinned(to, None, kind, Some(0), 1, Some(&token))
        .expect_err("offset mismatch must fail");
    assert!(matches!(err, Error::Invalid(_)), "{err:?}");
    assert!(err.to_string().contains("does not match"), "{err}");

    // Tampered content hash: stale, typed Invalid.
    let mut tampered: Vec<char> = token.chars().collect();
    tampered[3] = if tampered[3] == '0' { '1' } else { '0' };
    let tampered: String = tampered.into_iter().collect();
    let err = proj
        .query()
        .xref_rows_envelope_pinned(to, None, kind, None, 1, Some(&tampered))
        .expect_err("tampered token must fail");
    assert!(matches!(err, Error::Invalid(_)), "{err:?}");
    assert!(err.to_string().contains("stale page token"), "{err}");

    // Malformed token: typed Invalid, never a panic or silent fallback.
    let err = proj
        .query()
        .xref_rows_envelope_pinned(to, None, kind, None, 1, Some("garbage"))
        .expect_err("malformed token must fail");
    assert!(matches!(err, Error::Invalid(_)), "{err:?}");
    assert!(err.to_string().contains("malformed page token"), "{err}");

    // A token minted on one binary is stale on another.
    let other_bin = write_bin(&dir, "other.bin", &[0x90, 0x90, 0xC3]);
    let other_db = temp_db(&dir, "other");
    let other =
        binscout::Project::open_with_db(&other_bin, &other_db).expect("other fixture must open");
    let err = other
        .query()
        .xref_rows_envelope_pinned(None, None, None, None, 1, Some(&token))
        .expect_err("cross-binary token must fail");
    assert!(matches!(err, Error::Invalid(_)), "{err:?}");
    assert!(err.to_string().contains("stale page token"), "{err}");

    cleanup(&dir);
}
