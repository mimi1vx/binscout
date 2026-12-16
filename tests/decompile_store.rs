//! Store-level tests for the `decompiled` table (schema v10).

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use binscout::engine::decompile::DecompileStatus;
use binscout::engine::decompile::abi::CallConv;
use binscout::engine::decompile::emit::{DecompLine, Decompiled};
use binscout::project::store::{
    DecompiledRow, MAX_SNAPSHOT_DECOMPILED, load_decompiled, save_decompiled,
};
use redb::ReadableTable;

fn row(entry: u64, key: u64) -> DecompiledRow {
    let sig = format!("void \u{1}F{entry:x}\u{1}(void)");
    DecompiledRow {
        key,
        body: Decompiled {
            entry,
            arch: "x86_64".to_string(),
            conv: Some(CallConv::SysV64),
            status: DecompileStatus::Complete,
            signature: sig.clone(),
            lines: vec![
                DecompLine {
                    addr: Some(entry),
                    indent: 0,
                    text: sig.clone(),
                },
                DecompLine {
                    addr: Some(entry),
                    indent: 1,
                    text: "return;".to_string(),
                },
            ],
            warnings: vec!["note".to_string()],
        },
    }
}

fn rows(entries: &[u64]) -> BTreeMap<u64, DecompiledRow> {
    entries
        .iter()
        .map(|&e| (e, row(e, e.wrapping_add(7))))
        .collect()
}

#[test]
fn roundtrip() {
    let dir = common::tmpdir("decompile-roundtrip");
    let db = common::temp_db(&dir, "roundtrip");
    let given = rows(&[0x1000, 0x2000]);
    assert_eq!(
        save_decompiled(&db, &given).expect("save rows"),
        given.len()
    );
    for (&entry, expected) in &given {
        let loaded = load_decompiled(&db, entry).expect("load row");
        assert_eq!(loaded.as_ref(), Some(expected));
        let loaded = loaded.expect("row present");
        assert_eq!(loaded.key, expected.key);
        assert_eq!(loaded.body.entry, expected.body.entry);
        assert_eq!(loaded.body.arch, expected.body.arch);
        assert_eq!(loaded.body.conv, expected.body.conv);
        assert_eq!(loaded.body.status, expected.body.status);
        assert_eq!(loaded.body.signature, expected.body.signature);
        assert_eq!(loaded.body.lines, expected.body.lines);
        assert_eq!(loaded.body.warnings, expected.body.warnings);
    }
    common::cleanup(&dir);
}

#[test]
fn missing_db_is_none() {
    let dir = common::tmpdir("decompile-missing-db");
    let db = dir.join("absent.redb");
    assert!(!db.exists());
    assert_eq!(load_decompiled(&db, 0x1000).expect("load"), None);
    assert!(!db.exists(), "read must never create the file");
    common::cleanup(&dir);
}

#[test]
fn missing_row_is_none() {
    let dir = common::tmpdir("decompile-missing-row");
    let db = common::temp_db(&dir, "missing-row");
    save_decompiled(&db, &rows(&[0x1000])).expect("save rows");
    assert_eq!(load_decompiled(&db, 0x2000).expect("load"), None);
    common::cleanup(&dir);
}

#[test]
fn save_replaces_table() {
    let dir = common::tmpdir("decompile-replaces");
    let db = common::temp_db(&dir, "replaces");
    save_decompiled(&db, &rows(&[0x1000, 0x2000])).expect("save two");
    let second = rows(&[0x2000]);
    assert_eq!(save_decompiled(&db, &second).expect("save one"), 1);
    assert_eq!(load_decompiled(&db, 0x1000).expect("load a"), None);
    assert_eq!(
        load_decompiled(&db, 0x2000).expect("load b").as_ref(),
        second.get(&0x2000)
    );
    common::cleanup(&dir);
}

#[test]
fn cap() {
    let dir = common::tmpdir("decompile-cap");
    let db = common::temp_db(&dir, "cap");
    let mut many = BTreeMap::new();
    for e in 0..=MAX_SNAPSHOT_DECOMPILED as u64 {
        many.insert(e, row(e, e));
    }
    assert_eq!(
        save_decompiled(&db, &many).expect("save capped rows"),
        MAX_SNAPSHOT_DECOMPILED
    );
    assert!(load_decompiled(&db, 0).expect("first row").is_some());
    let last_written = (MAX_SNAPSHOT_DECOMPILED - 1) as u64;
    assert!(
        load_decompiled(&db, last_written)
            .expect("last written row")
            .is_some()
    );
    assert_eq!(
        load_decompiled(&db, MAX_SNAPSHOT_DECOMPILED as u64).expect("overflow row"),
        None
    );
    common::cleanup(&dir);
}

#[test]
fn snapshot_save_keeps_decompiled() {
    let dir = common::tmpdir("decompile-keeps");
    let bin = common::write_bin(&dir, "blob.bin", &[0x90, 0xC3]);
    let db = common::temp_db(&dir, "keeps");
    let expected = rows(&[0x1000]);
    {
        let p = binscout::Project::open_with_db(&bin, &db).expect("open");
        p.snapshot().save().expect("save snapshot");
        save_decompiled(&db, &expected).expect("save decompiled");
        p.snapshot().save().expect("save snapshot again");
    }
    assert_eq!(
        load_decompiled(&db, 0x1000).expect("load row").as_ref(),
        expected.get(&0x1000)
    );
    common::cleanup(&dir);
}

/// Rewrite the stored `binaries` row 0 with `version` (mirrors the
/// stale-cache test helper).
fn set_stored_version(db_path: &Path, version: u32) {
    const BINARIES: redb::TableDefinition<u64, String> = redb::TableDefinition::new("binaries");
    let db = binscout::project::store::open_db(db_path).expect("open db");
    let wtxn = db.begin_write().expect("begin write");
    {
        let mut t = wtxn.open_table(BINARIES).expect("open binaries");
        let raw: String = t.get(0u64).expect("read").expect("row 0 exists").value();
        let mut v: serde_json::Value = serde_json::from_str(&raw).expect("meta is json");
        v["version"] = version.into();
        t.insert(0u64, v.to_string()).expect("rewrite meta");
    }
    wtxn.commit().expect("commit");
}

#[test]
fn v9_sidecar_still_opens() {
    let dir = common::tmpdir("decompile-v9");
    let bin = common::write_bin(&dir, "blob.bin", &[0x90, 0xC3]);
    let db = common::temp_db(&dir, "v9");
    let expected = rows(&[0x0]);
    {
        let p = binscout::Project::open_with_db(&bin, &db).expect("open");
        p.snapshot().save().expect("save snapshot");
    }
    save_decompiled(&db, &expected).expect("save decompiled");
    set_stored_version(&db, 9);
    // A v9 sidecar takes the stale path: re-analysis, no error.
    let p = binscout::Project::open_with_db(&bin, &db).expect("v9 sidecar opens");
    assert!(p.snapshot().analysis().functions.contains_key(&0));
    assert_eq!(
        load_decompiled(&db, 0).expect("load row").as_ref(),
        expected.get(&0)
    );
    common::cleanup(&dir);
}
