//! Annotation fast-path tests: single-row writes match full-save logic.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use binscout::Project;
use binscout::error::Error;
use binscout::project::store::{self, Annotation, AnnotationSave};

fn bootstrap(bin: &Path, db: &Path) -> Project {
    let p = Project::open_with_db(bin, db).expect("open");
    p.snapshot().save().expect("bootstrap full save");
    Project::open_with_db(bin, db).expect("reopen bootstrapped")
}

fn dumped_annotations(bin: &Path, db: &Path) -> BTreeMap<u64, Annotation> {
    Project::open_with_db(bin, db)
        .expect("reopen")
        .snapshot()
        .annotations()
        .clone()
}

fn full_save_reference(
    ref_db: &Path,
    analysis: &binscout::engine::analysis::Analysis,
    annotations: &BTreeMap<u64, Annotation>,
    meta_template: &store::BinaryMeta,
) -> store::Loaded {
    let db_handle = store::open_db(ref_db).expect("open ref db");
    store::save(
        &db_handle,
        meta_template,
        analysis,
        annotations,
        &BTreeMap::new(),
    )
    .expect("ref full save");
    drop(db_handle);
    let db_handle = store::open_db(ref_db).expect("reopen ref db");
    store::load(&db_handle)
        .expect("load ref")
        .expect("ref has snapshot")
}

fn persisted_meta(bin: &Path, db: &Path) -> store::BinaryMeta {
    let handle = store::open_db(db).expect("open db");
    let loaded = store::load(&handle)
        .expect("load")
        .expect("snapshot exists");
    assert_eq!(
        std::fs::read(bin)
            .map(|b| store::content_hash(&b))
            .expect("hash"),
        loaded.meta.content_hash
    );
    loaded.meta
}

/// Load a snapshot and re-decode it against the binary bytes: the full
/// cached analysis plus stored annotations and metadata.
fn load_rebuilt(
    db_path: &Path,
    bin: &Path,
) -> (
    binscout::engine::analysis::Analysis,
    BTreeMap<u64, Annotation>,
    store::BinaryMeta,
) {
    let raw = std::fs::read(bin).expect("read bin");
    let loaded_bin = binscout::format::loader::load(&raw).expect("reload bin");
    let handle = store::open_db(db_path).expect("open db");
    let loaded = store::load(&handle).expect("load").expect("snapshot");
    let annotations = loaded.annotations.clone();
    let meta = loaded.meta.clone();
    let analysis = loaded.rebuild(&loaded_bin).expect("rebuild");
    (analysis, annotations, meta)
}

#[test]
fn fast_rename_matches_full_reference() {
    let dir = common::tmpdir("fast-rename");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "fast");
    let ref_db = common::temp_db(&dir, "ref");
    let entry = common::builders::BASIC_ENTRY_VA;
    let bytes_before = std::fs::read(&bin).expect("read bin");

    let mut p = bootstrap(&bin, &db);
    let before_summary = p.snapshot().analysis().summary();
    let before_edges = p.snapshot().analysis().call_edges();
    let meta = persisted_meta(&bin, &db);

    p.annotate()
        .rename_function(entry, "fast_entry")
        .expect("rename");
    assert_eq!(
        p.snapshot().function_name(entry).as_deref(),
        Some("fast_entry")
    );

    drop(p);
    let q = Project::open_with_db(&bin, &db).expect("reopen");
    assert_eq!(q.snapshot().analysis().summary(), before_summary);
    assert_eq!(q.snapshot().analysis().call_edges(), before_edges);
    assert_eq!(
        q.snapshot().function_name(entry).as_deref(),
        Some("fast_entry")
    );
    assert_eq!(
        q.snapshot()
            .annotation(entry)
            .and_then(|a| a.name.as_deref()),
        Some("fast_entry")
    );

    let mut expected_ann = BTreeMap::new();
    expected_ann.insert(
        entry,
        Annotation {
            name: Some("fast_entry".to_string()),
            comment: None,
        },
    );
    let loaded_fast = load_rebuilt(&db, &bin);
    let loaded_ref = {
        full_save_reference(&ref_db, q.snapshot().analysis(), &expected_ann, &meta);
        load_rebuilt(&ref_db, &bin)
    };
    assert_eq!(loaded_fast.0.summary(), loaded_ref.0.summary());
    assert_eq!(loaded_fast.0.call_edges(), loaded_ref.0.call_edges());
    assert_eq!(loaded_fast.0.xrefs, loaded_ref.0.xrefs);
    assert_eq!(loaded_fast.0.strings, loaded_ref.0.strings);
    assert_eq!(loaded_fast.1, loaded_ref.1);
    assert_eq!(loaded_fast.2, loaded_ref.2);

    assert_eq!(std::fs::read(&bin).expect("reread"), bytes_before);
    common::cleanup(&dir);
}

#[test]
fn fast_comment_matches_full_reference() {
    let dir = common::tmpdir("fast-comment");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "fast");
    let ref_db = common::temp_db(&dir, "ref");
    let string_va = common::builders::BASIC_STRING_VA;
    let bytes_before = std::fs::read(&bin).expect("read bin");

    let mut p = bootstrap(&bin, &db);
    let before_summary = p.snapshot().analysis().summary();
    let meta = persisted_meta(&bin, &db);

    p.annotate()
        .set_comment(string_va, "string note")
        .expect("comment");
    drop(p);
    let q = Project::open_with_db(&bin, &db).expect("reopen");
    assert_eq!(q.snapshot().analysis().summary(), before_summary);
    assert_eq!(
        q.snapshot()
            .annotation(string_va)
            .and_then(|a| a.comment.as_deref()),
        Some("string note")
    );

    let mut expected_ann = BTreeMap::new();
    expected_ann.insert(
        string_va,
        Annotation {
            name: None,
            comment: Some("string note".to_string()),
        },
    );
    let loaded_fast = load_rebuilt(&db, &bin);
    let loaded_ref = {
        full_save_reference(&ref_db, q.snapshot().analysis(), &expected_ann, &meta);
        load_rebuilt(&ref_db, &bin)
    };
    assert_eq!(loaded_fast.1, loaded_ref.1);
    assert_eq!(loaded_fast.0.summary(), loaded_ref.0.summary());
    assert_eq!(loaded_fast.2, loaded_ref.2);
    assert_eq!(std::fs::read(&bin).expect("reread"), bytes_before);
    common::cleanup(&dir);
}

#[test]
fn fast_clear_keeps_sibling_field_and_matches_full() {
    let dir = common::tmpdir("fast-clear");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "fast");
    let entry = common::builders::BASIC_ENTRY_VA;

    let mut p = bootstrap(&bin, &db);
    let before_summary = p.snapshot().analysis().summary();
    p.annotate().rename_function(entry, "both").expect("rename");
    p.annotate().set_comment(entry, "keep me").expect("comment");
    assert_eq!(
        p.snapshot()
            .annotation(entry)
            .and_then(|a| a.name.as_deref()),
        Some("both")
    );
    assert_eq!(
        p.snapshot()
            .annotation(entry)
            .and_then(|a| a.comment.as_deref()),
        Some("keep me")
    );

    p.annotate()
        .rename_function(entry, "")
        .expect("clear rename");
    assert!(
        p.snapshot().annotation(entry).is_some(),
        "comment keeps row alive"
    );
    assert_eq!(
        p.snapshot()
            .annotation(entry)
            .and_then(|a| a.comment.as_deref()),
        Some("keep me")
    );
    assert!(
        p.snapshot()
            .annotation(entry)
            .and_then(|a| a.name.as_deref())
            .is_none()
    );
    assert_eq!(
        p.snapshot().function_name(entry).as_deref(),
        Some(common::builders::BASIC_EXPORT)
    );

    drop(p);
    let mut q = Project::open_with_db(&bin, &db).expect("reopen");
    assert_eq!(q.snapshot().analysis().summary(), before_summary);
    assert_eq!(
        q.snapshot()
            .annotation(entry)
            .and_then(|a| a.comment.as_deref()),
        Some("keep me")
    );
    assert!(
        q.snapshot()
            .annotation(entry)
            .and_then(|a| a.name.as_deref())
            .is_none()
    );

    q.annotate().set_comment(entry, "").expect("clear comment");
    assert!(q.snapshot().annotation(entry).is_none());
    drop(q);
    let r = Project::open_with_db(&bin, &db).expect("reopen after clear");
    assert!(r.snapshot().annotation(entry).is_none());
    assert_eq!(r.snapshot().analysis().summary(), before_summary);
    assert_eq!(r.query().project_info().annotations, 0);
    common::cleanup(&dir);
}

#[test]
fn fresh_db_bootstraps_full_snapshot() {
    let dir = common::tmpdir("fast-fresh");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "fresh");
    let entry = common::builders::BASIC_ENTRY_VA;
    assert!(!db.exists());

    {
        let probe = Project::open_with_db(&bin, &db).expect("open fresh");
        let info = probe.query().project_info();
        let meta = store::BinaryMeta {
            version: store::SCHEMA_VERSION,
            binary_path: probe.snapshot().path().display().to_string(),
            content_hash: probe.snapshot().content_hash(),
            content_sha256: probe.snapshot().content_sha256().to_string(),
            size: info.size,
            arch: info.arch.clone(),
            format: info.format.clone(),
            entry: info.entry,
            supported: true,
            reason: None,
            mapping: Some(probe.snapshot().mapping().clone()),
            analysis_rev: Some(store::ANALYSIS_REVISION),
            diagnostics_truncated: false,
            diagnostics_omitted: 0,
            inferred_truncated: false,
            inferred_omitted: 0,
            debug: store::DebugId::default(),
            seeds_hash: 0,
        };
        let ann = Annotation {
            name: Some("probe".to_string()),
            comment: None,
        };
        // Probe holds no DB handle, so opening one here is exclusive-safe.
        let handle = store::open_db(&db).expect("create fresh db");
        let outcome =
            store::save_annotation(&handle, &meta, entry, Some(&ann)).expect("probe fresh");
        assert_eq!(outcome, AnnotationSave::NeedsFull);
    }
    let _ = std::fs::remove_file(&db);

    let mut p = Project::open_with_db(&bin, &db).expect("open fresh");
    let fresh_summary = p.snapshot().analysis().summary();
    p.annotate()
        .rename_function(entry, "first")
        .expect("first rename bootstraps");
    assert!(db.exists());
    drop(p);
    let q = Project::open_with_db(&bin, &db).expect("reopen");
    assert_eq!(q.snapshot().analysis().summary(), fresh_summary);
    assert_eq!(q.snapshot().function_name(entry).as_deref(), Some("first"));
    common::cleanup(&dir);
}

#[test]
fn changed_binary_forces_full_save_and_keeps_annotations() {
    let dir = common::tmpdir("fast-changed");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "changed");
    let entry = common::builders::BASIC_ENTRY_VA;
    let string_va = common::builders::BASIC_STRING_VA;

    let mut p = bootstrap(&bin, &db);
    p.annotate()
        .rename_function(entry, "survivor")
        .expect("rename");
    p.annotate()
        .set_comment(string_va, "survives patch")
        .expect("comment");
    let old_hash = p.snapshot().content_hash();
    drop(p);

    let mut bytes = std::fs::read(&bin).expect("read");
    let patched_off = bytes
        .windows(2)
        .position(|w| w == [0x68, (string_va & 0xff) as u8])
        .expect("push of string va");
    bytes[patched_off] = 0x90;
    std::fs::write(&bin, &bytes).expect("patch");
    let new_hash = store::content_hash(&bytes);
    assert_ne!(old_hash, new_hash);

    let mut q = Project::open_with_db(&bin, &db).expect("reopen re-analyzes");
    assert_eq!(q.snapshot().content_hash(), new_hash);
    assert_eq!(
        q.snapshot().function_name(entry).as_deref(),
        Some("survivor")
    );
    let reanalyzed_summary = q.snapshot().analysis().summary();

    q.annotate()
        .set_comment(entry, "after patch")
        .expect("comment after patch");
    drop(q);
    let r = Project::open_with_db(&bin, &db).expect("reopen after full");
    assert_eq!(r.snapshot().content_hash(), new_hash);
    assert_eq!(r.snapshot().analysis().summary(), reanalyzed_summary);
    assert_eq!(
        r.snapshot().function_name(entry).as_deref(),
        Some("survivor")
    );
    assert_eq!(
        r.snapshot()
            .annotation(string_va)
            .and_then(|a| a.comment.as_deref()),
        Some("survives patch")
    );
    assert_eq!(
        r.snapshot()
            .annotation(entry)
            .and_then(|a| a.comment.as_deref()),
        Some("after patch")
    );
    let handle = store::open_db(&db).expect("open");
    let loaded = store::load(&handle).expect("load").expect("snapshot");
    assert_eq!(loaded.meta.content_hash, new_hash);
    common::cleanup(&dir);
}

#[test]
fn unrelated_annotations_survive_fast_writes() {
    let dir = common::tmpdir("fast-unrelated");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "unrelated");
    let entry = common::builders::BASIC_ENTRY_VA;
    let string_va = common::builders::BASIC_STRING_VA;

    let mut p = bootstrap(&bin, &db);
    let before_summary = p.snapshot().analysis().summary();
    p.annotate().rename_function(entry, "keep-a").expect("a");
    p.annotate().set_comment(string_va, "keep-b").expect("b");
    let data_va = common::builders::DATA_VA;
    p.annotate().set_comment(data_va, "third").expect("third");
    drop(p);

    let q = Project::open_with_db(&bin, &db).expect("reopen");
    assert_eq!(q.snapshot().analysis().summary(), before_summary);
    assert_eq!(q.snapshot().function_name(entry).as_deref(), Some("keep-a"));
    assert_eq!(
        q.snapshot()
            .annotation(string_va)
            .and_then(|a| a.comment.as_deref()),
        Some("keep-b")
    );
    assert_eq!(
        q.snapshot()
            .annotation(data_va)
            .and_then(|a| a.comment.as_deref()),
        Some("third")
    );
    assert_eq!(q.query().project_info().annotations, 3);

    let mut r = Project::open_with_db(&bin, &db).expect("reopen");
    r.annotate()
        .set_comment(string_va, "keep-b2")
        .expect("mutate b");
    drop(r);
    let s = Project::open_with_db(&bin, &db).expect("reopen");
    assert_eq!(s.snapshot().function_name(entry).as_deref(), Some("keep-a"));
    assert_eq!(
        s.snapshot()
            .annotation(data_va)
            .and_then(|a| a.comment.as_deref()),
        Some("third")
    );
    assert_eq!(
        s.snapshot()
            .annotation(string_va)
            .and_then(|a| a.comment.as_deref()),
        Some("keep-b2")
    );
    assert_eq!(dumped_annotations(&bin, &db).len(), 3);
    common::cleanup(&dir);
}

#[test]
fn failed_rename_leaves_db_untouched() {
    let dir = common::tmpdir("fast-fail");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "fail");

    {
        let mut p = Project::open_with_db(&bin, &db).expect("open");
        let err = p.annotate().rename_function(0xdead, "nope").unwrap_err();
        assert!(matches!(err, Error::NotFound(_)), "got {err:?}");
        drop(p);
        assert!(!db.exists(), "failed rename must not create a sidecar");
    }

    let mut p = bootstrap(&bin, &db);
    let entry = common::builders::BASIC_ENTRY_VA;
    p.annotate().rename_function(entry, "real").expect("rename");
    let before = {
        let (analysis, annotations, meta) = load_rebuilt(&db, &bin);
        (analysis.summary(), annotations, meta)
    };
    let err = p
        .annotate()
        .rename_function(0xdead_beef, "nope")
        .unwrap_err();
    assert!(matches!(err, Error::NotFound(_)), "got {err:?}");
    drop(p);
    let after = {
        let (analysis, annotations, meta) = load_rebuilt(&db, &bin);
        (analysis.summary(), annotations, meta)
    };
    assert_eq!(before, after);
    common::cleanup(&dir);
}

#[test]
fn analysis_tables_untouched_by_fast_path() {
    use redb::{ReadableDatabase, ReadableTable, TableDefinition};

    const META: TableDefinition<&str, String> = TableDefinition::new("meta");
    const BINARIES: TableDefinition<u64, String> = TableDefinition::new("binaries");
    const FUNCTIONS: TableDefinition<u64, Vec<u8>> = TableDefinition::new("functions");
    const XREFS: TableDefinition<u64, Vec<u8>> = TableDefinition::new("xrefs");
    const STRINGS: TableDefinition<u64, Vec<u8>> = TableDefinition::new("strings");
    const ANNOTATIONS: TableDefinition<u64, String> = TableDefinition::new("annotations");

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push(char::from_digit(u32::from(*b >> 4), 16).expect("hex"));
            s.push(char::from_digit(u32::from(*b & 0x0f), 16).expect("hex"));
        }
        s
    }

    fn dump(path: &Path) -> BTreeMap<String, BTreeMap<String, String>> {
        let db = redb::Database::open(path).expect("open for dump");
        let rtxn = db.begin_read().expect("read txn");
        let mut out: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut meta_map = BTreeMap::new();
        for row in rtxn.open_table(META).expect("meta").iter().expect("iter") {
            let (k, v) = row.expect("row");
            meta_map.insert(k.value().to_string(), v.value());
        }
        out.insert("meta".to_string(), meta_map);
        let mut m = BTreeMap::new();
        for row in rtxn
            .open_table(BINARIES)
            .expect("bin")
            .iter()
            .expect("iter")
        {
            let (k, v) = row.expect("row");
            m.insert(k.value().to_string(), v.value());
        }
        out.insert("binaries".to_string(), m);
        let mut m = BTreeMap::new();
        for row in rtxn
            .open_table(FUNCTIONS)
            .expect("fn")
            .iter()
            .expect("iter")
        {
            let (k, v) = row.expect("row");
            m.insert(k.value().to_string(), hex(&v.value()));
        }
        out.insert("functions".to_string(), m);
        let mut m = BTreeMap::new();
        for row in rtxn.open_table(XREFS).expect("xr").iter().expect("iter") {
            let (k, v) = row.expect("row");
            m.insert(k.value().to_string(), hex(&v.value()));
        }
        out.insert("xrefs".to_string(), m);
        let mut m = BTreeMap::new();
        for row in rtxn.open_table(STRINGS).expect("st").iter().expect("iter") {
            let (k, v) = row.expect("row");
            m.insert(k.value().to_string(), hex(&v.value()));
        }
        out.insert("strings".to_string(), m);
        let mut m = BTreeMap::new();
        for row in rtxn
            .open_table(ANNOTATIONS)
            .expect("an")
            .iter()
            .expect("iter")
        {
            let (k, v) = row.expect("row");
            m.insert(k.value().to_string(), v.value());
        }
        out.insert("annotations".to_string(), m);
        out
    }

    let dir = common::tmpdir("fast-untouched");
    let bin = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let db = common::temp_db(&dir, "untouched");
    let entry = common::builders::BASIC_ENTRY_VA;
    let string_va = common::builders::BASIC_STRING_VA;

    let mut p = bootstrap(&bin, &db);
    let before = dump(&db);

    p.annotate()
        .rename_function(entry, "untouched")
        .expect("rename");
    let after_rename = dump(&db);
    for t in ["meta", "binaries", "functions", "xrefs", "strings"] {
        assert_eq!(before[t], after_rename[t], "table {t} rewritten by rename");
    }
    assert_ne!(before["annotations"], after_rename["annotations"]);

    p.annotate()
        .set_comment(string_va, "note")
        .expect("comment");
    let after_comment = dump(&db);
    for t in ["meta", "binaries", "functions", "xrefs", "strings"] {
        assert_eq!(
            after_rename[t], after_comment[t],
            "table {t} rewritten by comment"
        );
    }

    p.annotate().set_comment(string_va, "").expect("clear");
    let after_clear = dump(&db);
    for t in ["meta", "binaries", "functions", "xrefs", "strings"] {
        assert_eq!(
            after_comment[t], after_clear[t],
            "table {t} rewritten by clear"
        );
    }
    assert_eq!(
        after_clear["annotations"],
        before["annotations"]
            .clone()
            .into_iter()
            .chain([(
                entry.to_string(),
                serde_json::to_string(&Annotation {
                    name: Some("untouched".to_string()),
                    comment: None,
                })
                .expect("encode"),
            )])
            .collect::<BTreeMap<_, _>>()
    );

    {
        let handle = store::open_db(&db).expect("open");
        let loaded = store::load(&handle).expect("load").expect("snapshot");
        let outcome =
            store::save_annotation(&handle, &loaded.meta, entry, loaded.annotations.get(&entry))
                .expect("probe fast");
        assert_eq!(outcome, AnnotationSave::Fast);
    }
    common::cleanup(&dir);
}

#[test]
fn concurrent_sidecar_change_falls_back_to_full() {
    let dir = common::tmpdir("fast-concurrent");
    let bin_a = common::write_fixture(&dir, common::builders::BASIC_NAME);
    let tmp_b = common::write_fixture(&dir, common::builders::ORDINALS_NAME);
    let bin_b = dir.join("b.exe");
    std::fs::copy(&tmp_b, &bin_b).expect("copy");
    let _ = std::fs::remove_file(&tmp_b);
    let db = common::temp_db(&dir, "shared");

    let proj = Project::open_with_db(&bin_a, &db).expect("open a");
    proj.snapshot().save().expect("bootstrap a");
    drop(proj);
    let mut proj_a = Project::open_with_db(&bin_a, &db).expect("reopen a");
    let entry_a = common::builders::BASIC_ENTRY_VA;

    {
        let proj_b = Project::open_with_db(&bin_b, &db).expect("open b");
        proj_b.snapshot().save().expect("overwrite with b");
    }
    {
        let hash_b = store::content_hash(&std::fs::read(&bin_b).expect("read b"));
        let h = store::open_db(&db).expect("open");
        let loaded = store::load(&h).expect("load").expect("snapshot");
        assert_eq!(loaded.meta.content_hash, hash_b);
    }

    proj_a
        .annotate()
        .rename_function(entry_a, "after-race")
        .expect("race rename");
    drop(proj_a);
    let reopened_a = Project::open_with_db(&bin_a, &db).expect("reopen a");
    assert_eq!(
        reopened_a.snapshot().function_name(entry_a).as_deref(),
        Some("after-race")
    );
    let hash_a = store::content_hash(&std::fs::read(&bin_a).expect("read a"));
    assert_eq!(reopened_a.snapshot().content_hash(), hash_a);
    {
        let h = store::open_db(&db).expect("open");
        let loaded = store::load(&h).expect("load").expect("snapshot");
        assert_eq!(loaded.meta.content_hash, hash_a);
    }
    assert_eq!(
        std::fs::read(&bin_a).expect("read a"),
        common::fixture_bytes(common::builders::BASIC_NAME)
    );
    common::cleanup(&dir);
}
