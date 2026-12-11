//! M5 persist tests: save/load round-trip, content-hash re-analysis with
//! surviving annotations, `project_info`, and the binary-is-never-written
//! guarantee. All file work stays under a unique temp dir; the analyzed
//! binaries are synthetic minimal ELFs built in memory.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

mod common;

use binscout::Project;
use binscout::error::Error;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binscout-{}-{}-{}",
        tag,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn cleanup(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}

/// Minimal 64-bit LE ELF: one `PT_LOAD` (`nop; nop; ret`) at `0x400000`.
fn minimal_elf() -> Vec<u8> {
    fn put16(v: &mut [u8], off: usize, x: u16) {
        v[off..off + 2].copy_from_slice(&x.to_le_bytes());
    }
    fn put32(v: &mut [u8], off: usize, x: u32) {
        v[off..off + 4].copy_from_slice(&x.to_le_bytes());
    }
    fn put64(v: &mut [u8], off: usize, x: u64) {
        v[off..off + 8].copy_from_slice(&x.to_le_bytes());
    }
    let mut f = vec![0u8; 0x78];
    f[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    f[4] = 2;
    f[5] = 1;
    f[6] = 1;
    put16(&mut f, 16, 2);
    put16(&mut f, 18, 62);
    put32(&mut f, 20, 1);
    put64(&mut f, 24, 0x400000);
    put64(&mut f, 32, 64);
    put16(&mut f, 52, 64);
    put16(&mut f, 54, 56);
    put16(&mut f, 56, 1);
    let p = 64;
    put32(&mut f, p, 1);
    put32(&mut f, p + 4, 5);
    put64(&mut f, p + 8, 0x78);
    put64(&mut f, p + 16, 0x400000);
    put64(&mut f, p + 32, 3);
    put64(&mut f, p + 40, 3);
    put64(&mut f, p + 48, 0x1000);
    f.extend_from_slice(&[0x90, 0x90, 0xC3]);
    f
}

fn write_fixture(dir: &Path, name: &str, bytes: &[u8]) -> (PathBuf, PathBuf) {
    let bin = dir.join(name);
    let db = dir.join(format!("{name}.redb"));
    std::fs::write(&bin, bytes).expect("write fixture binary");
    (bin, db)
}

#[test]
fn save_load_round_trip_preserves_analysis_and_annotations() {
    let dir = tmpdir("roundtrip");
    let bytes = minimal_elf();
    let (bin, db) = write_fixture(&dir, "t.bin", &bytes);

    let mut p = Project::open_with_db(&bin, &db).expect("open analyzes");
    assert_eq!(p.snapshot().analysis().summary().functions, 1);
    assert!(p.snapshot().analysis().functions.contains_key(&0x400000));
    p.annotate()
        .rename_function(0x400000, "main")
        .expect("rename");
    p.annotate()
        .set_comment(0x400000, "entry point")
        .expect("comment");
    assert!(db.exists(), "annotation setters persist to the db file");
    let before = p.snapshot().analysis().summary();
    let before_edges = p.snapshot().analysis().call_edges();
    let before_xrefs = p.snapshot().analysis().xrefs.len();

    drop(p);
    let q = Project::open_with_db(&bin, &db).expect("reopen loads snapshot");
    assert_eq!(q.snapshot().analysis().summary(), before);
    assert_eq!(q.snapshot().analysis().call_edges(), before_edges);
    assert_eq!(q.snapshot().analysis().xrefs.len(), before_xrefs);
    assert_eq!(
        q.snapshot().function_name(0x400000).as_deref(),
        Some("main")
    );
    assert_eq!(
        q.snapshot()
            .annotation(0x400000)
            .map(|a| a.comment.as_deref()),
        Some(Some("entry point"))
    );
    assert_eq!(q.query().project_info().annotations, 1);

    assert_eq!(
        std::fs::read(&bin).expect("binary still readable"),
        bytes,
        "binary must be byte-identical after save/load"
    );
    cleanup(&dir);
}

#[test]
fn content_hash_change_reanalyzes_but_annotations_survive() {
    let dir = tmpdir("rehash");
    let bytes = minimal_elf();
    let (bin, db) = write_fixture(&dir, "r.bin", &bytes);

    let mut p = Project::open_with_db(&bin, &db).expect("open");
    let old_hash = p.snapshot().content_hash();
    p.annotate()
        .rename_function(0x400000, "main")
        .expect("rename");
    p.annotate()
        .set_comment(0x400001, "second nop")
        .expect("comment");
    drop(p);

    // Ret -> nop at the trailing code byte: still valid, analysis differs.
    let mut patched = bytes.clone();
    let code_off = 0x78 + 2;
    assert_eq!(patched[code_off], 0xC3);
    patched[code_off] = 0x90;
    std::fs::write(&bin, &patched).expect("patch fixture");

    let q = Project::open_with_db(&bin, &db).expect("reopen re-analyzes");
    assert_ne!(q.snapshot().content_hash(), old_hash);
    assert_eq!(
        q.snapshot().function_name(0x400000).as_deref(),
        Some("main")
    );
    assert_eq!(
        q.snapshot()
            .annotation(0x400001)
            .map(|a| a.comment.as_deref()),
        Some(Some("second nop")),
        "annotations survive re-analysis by address"
    );
    let entry_block = &q.snapshot().analysis().functions[&0x400000]
        .blocks
        .values()
        .next()
        .expect("one block")
        .insns;
    assert_eq!(entry_block.len(), 3);
    assert_eq!(entry_block[2].mnem, "nop", "re-analysis sees patched bytes");
    cleanup(&dir);
}

#[test]
fn project_info_is_json_with_matching_counts() {
    let dir = tmpdir("info");
    let bytes = minimal_elf();
    let (bin, db) = write_fixture(&dir, "i.bin", &bytes);

    let p = Project::open_with_db(&bin, &db).expect("open");
    let info = p.query().project_info();
    let v = serde_json::to_value(&info).expect("project_info serializes");
    assert_eq!(v["arch"], "x86_64");
    assert_eq!(v["format"], "elf");
    assert_eq!(v["entry"], 0x400000);
    assert!(info.supported, "supported formats report supported:true");
    assert!(info.reason.is_none());
    assert_eq!(v["supported"], true);
    assert!(v["reason"].is_null());
    let s = p.snapshot().analysis().summary();
    assert_eq!(info.functions, s.functions);
    assert_eq!(info.blocks, s.blocks);
    assert_eq!(info.insns, s.insns);
    assert_eq!(info.xrefs, s.xrefs);
    assert_eq!(info.strings, s.strings);
    assert_eq!(info.content_hash, p.snapshot().content_hash());
    cleanup(&dir);
}

#[test]
fn content_hash_hex_twin_is_exact() {
    let dir = tmpdir("hash-hex");
    let bytes = minimal_elf();
    let (bin, db) = write_fixture(&dir, "h.bin", &bytes);

    let p = Project::open_with_db(&bin, &db).expect("open");
    let info = p.query().project_info();
    let v = serde_json::to_value(&info).expect("project_info serializes");
    let hash = v["content_hash"].as_u64().expect("u64 hash");
    assert_eq!(
        v["content_hash_hex"].as_str(),
        Some(format!("{hash:#x}").as_str())
    );
    let stats = p.query().stats_json().expect("stats");
    assert_eq!(
        stats["content_hash_hex"].as_str(),
        Some(format!("{hash:#x}").as_str())
    );

    let mut high = info.clone();
    high.content_hash = 0x8010_0000_0000_0001;
    let hv = serde_json::to_value(&high).expect("serializes");
    assert_eq!(hv["content_hash_hex"], "0x8010000000000001");
    let s = serde_json::to_string(&high).expect("string");
    assert!(
        s.contains("\"content_hash_hex\":\"0x8010000000000001\""),
        "{s}"
    );
    cleanup(&dir);
}

#[test]
fn rename_unknown_function_errors_and_clears() {
    let dir = tmpdir("rename");
    let bytes = minimal_elf();
    let (bin, db) = write_fixture(&dir, "n.bin", &bytes);

    let mut p = Project::open_with_db(&bin, &db).expect("open");
    let err = p.annotate().rename_function(0xdead, "nope").unwrap_err();
    assert!(matches!(err, Error::NotFound(_)), "got {err:?}");

    p.annotate()
        .rename_function(0x400000, "main")
        .expect("rename");
    assert_eq!(
        p.snapshot().function_name(0x400000).as_deref(),
        Some("main")
    );
    p.annotate().rename_function(0x400000, "").expect("clear");
    assert!(p.snapshot().annotation(0x400000).is_none());
    assert_eq!(p.query().project_info().annotations, 0);
    // Empty comment clears the same way.
    p.annotate().set_comment(0x400000, "hi").expect("comment");
    p.annotate()
        .set_comment(0x400000, "")
        .expect("clear comment");
    assert!(p.snapshot().annotation(0x400000).is_none());
    cleanup(&dir);
}

#[test]
fn save_only_writes_db_path() {
    let dir = tmpdir("dbonly");
    let bytes = minimal_elf();
    let (bin, db) = write_fixture(&dir, "d.bin", &bytes);
    let before_meta = std::fs::metadata(&bin).expect("meta");

    let mut p = Project::open_with_db(&bin, &db).expect("open");
    p.annotate()
        .rename_function(0x400000, "main")
        .expect("rename");
    p.annotate().set_comment(0x400001, "note").expect("comment");
    p.snapshot().save().expect("explicit save");

    assert_ne!(
        p.snapshot().db_path(),
        p.snapshot().path(),
        "db and binary paths differ"
    );
    assert_eq!(std::fs::read(&bin).expect("read"), bytes);
    let after_meta = std::fs::metadata(&bin).expect("meta");
    assert_eq!(
        before_meta.len(),
        after_meta.len(),
        "binary length untouched by db writes"
    );
    cleanup(&dir);
}

#[test]
fn meta_without_support_fields_loads_as_supported() {
    // Snapshots written before the L1 `supported`/`reason` fields stay
    // loadable: missing fields default to supported with no reason.
    let old = serde_json::json!({
        "version": 1,
        "binary_path": "old.bin",
        "content_hash": 42,
        "size": 7,
        "arch": "x86_64",
        "format": "elf",
        "entry": 0x400000u64,
    });
    let meta: binscout::project::store::BinaryMeta =
        serde_json::from_value(old).expect("old meta shape must decode");
    assert!(meta.supported);
    assert!(meta.reason.is_none());
}

// O3/A11: stats reports db size plus the project_info counts, and the
// synthetic fixture snapshots stay far under the 5 MiB CI cap.
#[test]
fn stats_reports_db_size_and_matching_counts() {
    let dir = common::tmpdir("stats");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "stats");

    // No sidecar yet: db_size is 0 but counts still report.
    let p = Project::open_with_db(&bin, &db).expect("open");
    let before = p.query().stats_json().expect("stats");
    assert_eq!(before["db_size"], 0);
    assert_eq!(
        before["db_path"].as_str(),
        Some(db.display().to_string().as_str())
    );

    // After a save the sidecar exists and db_size matches the file.
    p.snapshot().save().expect("save");
    let file_size = std::fs::metadata(&db).expect("sidecar").len();
    assert!(file_size > 0);
    let v = p.query().stats_json().expect("stats");
    assert_eq!(v["db_size"], file_size);
    assert_eq!(v["content_hash"], p.snapshot().content_hash());
    assert_eq!(v["size"], std::fs::metadata(&bin).expect("binary").len());
    let info = serde_json::to_value(p.query().project_info()).expect("info serializes");
    for k in [
        "functions",
        "blocks",
        "insns",
        "xrefs",
        "strings",
        "annotations",
    ] {
        assert_eq!(v[k], info[k], "stats {k} matches project_info");
    }
    common::cleanup(&dir);
}

#[test]
fn snapshot_round_trip_preserves_every_instruction() {
    // Snapshots persist block layouts; instructions re-decode from the
    // binary on open. Every function's full detail must be identical
    // across a save/reopen cycle.
    for name in [
        common::builders::BASIC_NAME,
        common::builders::ORDINALS_NAME,
        common::builders::LE_NAME,
        common::builders::GARBAGE_NAME,
    ] {
        let dir = common::tmpdir("fidelity");
        let bin = common::write_fixture(&dir, name);
        let db = common::temp_db(&dir, "fidelity");
        let p = Project::open_with_db(&bin, &db).expect("fixture must open");
        let entries: Vec<u64> = p.snapshot().analysis().functions.keys().copied().collect();
        let before: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| p.query().func_detail(*e).expect("detail"))
            .collect();
        let summary = p.snapshot().analysis().summary();
        p.snapshot().save().expect("save");
        drop(p);
        let q = Project::open_with_db(&bin, &db).expect("reopen loads snapshot");
        assert_eq!(
            q.snapshot().analysis().summary(),
            summary,
            "{name} summary differs"
        );
        for (entry, want) in entries.iter().zip(before.iter()) {
            let got = q.query().func_detail(*entry).expect("detail after reopen");
            assert_eq!(&got, want, "{name} func {entry:#x} differs");
        }
        common::cleanup(&dir);
    }
}

#[test]
fn fixture_snapshots_stay_under_size_cap() {
    // Mirrors the CI size gate: every loadable synthetic fixture must
    // snapshot far below 5 MiB (the 136 MB real-world snapshot is the
    // cautionary datum, not the gate value).
    const CAP: u64 = 5 * 1024 * 1024;
    for name in [
        common::builders::BASIC_NAME,
        common::builders::ORDINALS_NAME,
        common::builders::LE_NAME,
        common::builders::GARBAGE_NAME,
    ] {
        let dir = common::tmpdir("size-cap");
        let bin = common::write_fixture(&dir, name);
        let db = common::temp_db(&dir, "cap");
        let p = Project::open_with_db(&bin, &db).expect("fixture must open");
        p.snapshot().save().expect("save");
        let size = std::fs::metadata(&db).expect("sidecar").len();
        assert!(
            size < CAP,
            "{name} snapshot is {size} bytes, over the {CAP}-byte cap"
        );
        common::cleanup(&dir);
    }
}

#[test]
fn compact_db_reclaims_and_keeps_snapshot_loadable() {
    let dir = common::tmpdir("compact");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "compact");
    let p = Project::open_with_db(&bin, &db).expect("open");
    p.snapshot().save().expect("save");
    let before = std::fs::metadata(&db).expect("sidecar").len();
    // Compact on a fresh snapshot is a no-op or a shrink, never a failure,
    // and the snapshot stays loadable afterwards.
    let _ = binscout::project::store::compact_db(&db).expect("compact");
    let after = std::fs::metadata(&db).expect("sidecar").len();
    assert!(after <= before, "compact must not grow the file");
    let q = Project::open_with_db(&bin, &db).expect("reopen after compact");
    assert_eq!(
        q.snapshot().analysis().summary(),
        p.snapshot().analysis().summary(),
        "snapshot survives compaction"
    );
    common::cleanup(&dir);
}

// O2/A10: annotation round-trip lock-in. Rename flows entry->name and comment
// flows addr->comment through point-query, DB reopen, and clear->nulls.
#[test]
fn annotate_round_trip_rename_comment_reopen_clear() {
    let dir = common::tmpdir("annotate-roundtrip");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "annotate");
    let entry = common::builders::BASIC_ENTRY_VA;
    let string_va = common::builders::BASIC_STRING_VA;

    let mut p = Project::open_with_db(&bin, &db).expect("open");
    assert!(p.snapshot().analysis().functions.contains_key(&entry));
    assert_eq!(
        p.snapshot().function_name(entry).as_deref(),
        Some(common::builders::BASIC_EXPORT)
    );

    // Rename: addr->name, point-query reflects immediately.
    p.annotate()
        .rename_function(entry, "renamed_entry")
        .expect("rename");
    assert_eq!(
        p.snapshot().function_name(entry).as_deref(),
        Some("renamed_entry")
    );
    assert_eq!(
        p.snapshot()
            .annotation(entry)
            .and_then(|a| a.name.as_deref()),
        Some("renamed_entry")
    );
    assert_eq!(p.query().annotation_json(entry)["name"], "renamed_entry");
    assert!(p.query().annotation_json(entry)["comment"].is_null());
    let rows = p.query().functions_resolved(0, 50);
    let row = rows
        .iter()
        .find(|r| r["entry"].as_u64() == Some(entry))
        .expect("renamed row in listing");
    assert_eq!(row["name"], "renamed_entry");

    // Comment: any address, point-query reflects immediately.
    p.annotate()
        .set_comment(string_va, "string note")
        .expect("comment");
    assert_eq!(
        p.query().annotation_json(string_va)["comment"],
        "string note"
    );
    assert!(p.query().annotation_json(string_va)["name"].is_null());
    assert_eq!(
        p.snapshot()
            .annotation(string_va)
            .and_then(|a| a.comment.as_deref()),
        Some("string note")
    );

    // Both survive a DB reopen.
    drop(p);
    let mut q = Project::open_with_db(&bin, &db).expect("reopen");
    assert_eq!(
        q.snapshot().function_name(entry).as_deref(),
        Some("renamed_entry")
    );
    assert_eq!(q.query().annotation_json(entry)["name"], "renamed_entry");
    assert_eq!(
        q.query().annotation_json(string_va)["comment"],
        "string note"
    );
    let rows = q.query().functions_resolved(0, 50);
    let row = rows
        .iter()
        .find(|r| r["entry"].as_u64() == Some(entry))
        .expect("renamed row after reopen");
    assert_eq!(row["name"], "renamed_entry");

    // Clear restores nulls; rename falls back to the export name.
    q.annotate()
        .rename_function(entry, "")
        .expect("clear rename");
    assert!(q.snapshot().annotation(entry).is_none());
    assert!(q.query().annotation_json(entry)["name"].is_null());
    assert_eq!(
        q.snapshot().function_name(entry).as_deref(),
        Some(common::builders::BASIC_EXPORT)
    );
    q.annotate()
        .set_comment(string_va, "")
        .expect("clear comment");
    assert!(q.snapshot().annotation(string_va).is_none());
    let cleared = q.query().annotation_json(string_va);
    assert!(cleared["name"].is_null() && cleared["comment"].is_null());

    // Cleared state survives a reopen too.
    drop(q);
    let r = Project::open_with_db(&bin, &db).expect("reopen after clear");
    assert!(r.snapshot().annotation(entry).is_none());
    assert!(r.query().annotation_json(entry)["name"].is_null());
    assert_eq!(
        r.snapshot().function_name(entry).as_deref(),
        Some(common::builders::BASIC_EXPORT)
    );
    assert!(r.snapshot().annotation(string_va).is_none());
    assert!(r.query().annotation_json(string_va)["comment"].is_null());
    assert_eq!(r.query().project_info().annotations, 0);

    assert_eq!(
        std::fs::read(&bin).expect("reread"),
        common::fixture_bytes(common::builders::BASIC_NAME),
        "binary untouched"
    );
    common::cleanup(&dir);
}

#[test]
fn bytes_at_rejects_wrapping_ranges() {
    let dir = common::tmpdir("bytes-wrap");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "wrap");
    let p = Project::open_with_db(&bin, &db).expect("open");
    let err = p.query().bytes_at(u64::MAX, 16).unwrap_err();
    assert!(matches!(err, Error::NotFound(_)), "got {err:?}");
    let err = p.query().bytes_at(u64::MAX - 5, 16).unwrap_err();
    assert!(matches!(err, Error::NotFound(_)), "got {err:?}");
    common::cleanup(&dir);
}

#[test]
fn enum_wire_codes_are_pinned_and_round_trip() {
    use binscout::engine::analysis::{DiagnosticKind, DiscoveryReason, XrefKind};
    use binscout::scan::strings::Encoding;

    fn xref_code(v: XrefKind) -> u8 {
        match v {
            XrefKind::Code => 0,
            XrefKind::Data => 1,
            XrefKind::String => 2,
            XrefKind::Import => 3,
            XrefKind::InferredCode => 4,
        }
    }
    fn reason_code(v: DiscoveryReason) -> u8 {
        match v {
            DiscoveryReason::Entry => 0,
            DiscoveryReason::Export => 1,
            DiscoveryReason::Symbol => 2,
            DiscoveryReason::DirectCall => 3,
            DiscoveryReason::Prologue => 4,
            DiscoveryReason::User => 5,
            DiscoveryReason::Pdata => 6,
            DiscoveryReason::TlsCallback => 7,
            DiscoveryReason::InitArray => 8,
            DiscoveryReason::FunctionStarts => 9,
            DiscoveryReason::Pointer => 10,
            DiscoveryReason::Debug => 11,
        }
    }
    fn diagnostic_code(v: DiagnosticKind) -> u8 {
        match v {
            DiagnosticKind::UnresolvedIndirectJump => 0,
            DiagnosticKind::UnresolvedIndirectCall => 1,
            DiagnosticKind::DecodeFailure => 2,
            DiagnosticKind::NoreturnCut => 3,
        }
    }
    fn encoding_code(v: Encoding) -> u8 {
        match v {
            Encoding::Ascii => 0,
            Encoding::Utf16Le => 1,
            Encoding::Utf16Be => 2,
            Encoding::Utf8 => 3,
            Encoding::Utf16LeBmp => 4,
            Encoding::Base64 => 5,
        }
    }

    for v in [
        XrefKind::Code,
        XrefKind::Data,
        XrefKind::String,
        XrefKind::Import,
        XrefKind::InferredCode,
    ] {
        let expected = xref_code(v);
        assert_eq!(v as u8, expected);
        assert_eq!(
            XrefKind::try_from(expected).expect("known xref kind decodes"),
            v
        );
    }
    for v in [
        DiscoveryReason::Entry,
        DiscoveryReason::Export,
        DiscoveryReason::Symbol,
        DiscoveryReason::DirectCall,
        DiscoveryReason::Prologue,
        DiscoveryReason::User,
        DiscoveryReason::Pdata,
        DiscoveryReason::TlsCallback,
        DiscoveryReason::InitArray,
        DiscoveryReason::FunctionStarts,
        DiscoveryReason::Pointer,
        DiscoveryReason::Debug,
    ] {
        let expected = reason_code(v);
        assert_eq!(v as u8, expected);
        assert_eq!(
            DiscoveryReason::try_from(expected).expect("known reason decodes"),
            v
        );
    }
    for v in [
        DiagnosticKind::UnresolvedIndirectJump,
        DiagnosticKind::UnresolvedIndirectCall,
        DiagnosticKind::DecodeFailure,
        DiagnosticKind::NoreturnCut,
    ] {
        let expected = diagnostic_code(v);
        assert_eq!(v as u8, expected);
        assert_eq!(
            DiagnosticKind::try_from(expected).expect("known diagnostic decodes"),
            v
        );
    }
    assert!(DiagnosticKind::DecodeFailure < DiagnosticKind::NoreturnCut);
    for v in [
        Encoding::Ascii,
        Encoding::Utf16Le,
        Encoding::Utf16Be,
        Encoding::Utf8,
        Encoding::Utf16LeBmp,
        Encoding::Base64,
    ] {
        let expected = encoding_code(v);
        assert_eq!(v as u8, expected);
        assert_eq!(
            Encoding::try_from(expected).expect("known encoding decodes"),
            v
        );
    }

    for bad in [5u8, 255] {
        assert!(XrefKind::try_from(bad).is_err());
    }
    for bad in [12u8, 255] {
        assert!(DiscoveryReason::try_from(bad).is_err());
    }
    for bad in [4u8, 255] {
        assert!(DiagnosticKind::try_from(bad).is_err());
    }
    for bad in [6u8, 255] {
        assert!(Encoding::try_from(bad).is_err());
    }
}
