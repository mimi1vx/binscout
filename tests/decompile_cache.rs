//! Decompile cache e2e: only `load --decompile` writes; reads serve or miss.

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use common::{binscout_bin, cleanup, mcp_bin, temp_db, tmpdir, write_bin};

/// Call blob at 0x1000: mov edi,1; mov esi,2; call 0x1014; ret, padding,
/// then at 0x1014: xor eax,eax; ret (two functions).
fn call_blob() -> Vec<u8> {
    vec![
        0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
        0xBE, 0x02, 0x00, 0x00, 0x00, // mov esi, 2
        0xE8, 0x05, 0x00, 0x00, 0x00, // call 0x1014
        0xC3, // ret
        0xCC, 0xCC, 0xCC, 0xCC, // padding to 0x1014
        0x31, 0xC0, // xor eax, eax
        0xC3, // ret
    ]
}

fn fixture(tag: &str) -> (PathBuf, String, PathBuf) {
    let dir = tmpdir(tag);
    let bin = write_bin(&dir, "call.bin", &call_blob());
    let db = temp_db(&dir, "call");
    (dir, bin.display().to_string(), db)
}

fn run(args: &[&str]) -> (bool, Value) {
    let out = Command::new(binscout_bin())
        .args(args)
        .output()
        .expect("spawn binscout");
    let text = String::from_utf8(out.stdout).expect("stdout utf-8");
    let value: Value = serde_json::from_str(text.trim_end())
        .unwrap_or_else(|_| panic!("stdout must be one JSON value, got: {text:?}"));
    (out.status.success(), value)
}

fn cli(db: &str, tail: &[&str]) -> (bool, Value) {
    let mut args = vec![
        "--db", db, "--raw", "--arch", "x86_64", "--base", "0x1000", "--entry", "0x1000",
    ];
    args.extend(tail);
    run(&args)
}

fn load(db: &str, bin: &str, decompile: bool) -> Value {
    let tail: Vec<&str> = if decompile {
        vec!["load", "--decompile", bin]
    } else {
        vec!["load", bin]
    };
    let (ok, v) = cli(db, &tail);
    assert!(ok, "{v}");
    v
}

fn decompile(db: &str, bin: &str) -> Value {
    let (ok, v) = cli(db, &["decompile", bin, "0x1000"]);
    assert!(ok, "{v}");
    v
}

fn annotate(db: &str, bin: &str, addr: &str, flag: &str, value: &str) {
    let (ok, v) = cli(db, &["annotate", bin, addr, flag, value]);
    assert!(ok, "{v}");
}

#[test]
fn miss_without_load_decompile() {
    let (dir, bin, db_path) = fixture("cache-miss");
    let db = db_path.display().to_string();
    let v = load(&db, &bin, false);
    assert!(v.get("decompile").is_none(), "{v}");
    assert_eq!(decompile(&db, &bin)["cached"], false);
    cleanup(&dir);
}

#[test]
fn hit_after_load_decompile() {
    let (dir, bin, db_path) = fixture("cache-hit");
    let db = db_path.display().to_string();
    let v = load(&db, &bin, true);
    assert_eq!(v["decompile"]["functions"], 2);
    assert_eq!(v["decompile"]["written"], 2);

    let hit = decompile(&db, &bin);
    assert_eq!(hit["cached"], true);

    let fresh_db = temp_db(&dir, "fresh").display().to_string();
    let (ok, fresh) = cli(&fresh_db, &["decompile", &bin, "0x1000"]);
    assert!(ok, "{fresh}");
    assert_eq!(fresh["cached"], false);
    let mut hit_cmp = hit.clone();
    let mut fresh_cmp = fresh.clone();
    hit_cmp["cached"] = json!(false);
    fresh_cmp["cached"] = json!(false);
    assert_eq!(hit_cmp, fresh_cmp);
    cleanup(&dir);
}

#[test]
fn rename_self_changes_builtin_prototype() {
    let (dir, bin, db_path) = fixture("cache-rename-builtin");
    let db = db_path.display().to_string();
    load(&db, &bin, true);
    for name in ["strlen", "my_main"] {
        annotate(&db, &bin, "0x1000", "--rename", name);
        let fresh = decompile(&db, &bin);
        assert_eq!(fresh["cached"], false, "{fresh}");
        load(&db, &bin, true);
        let hit = decompile(&db, &bin);
        assert_eq!(hit["cached"], true);
        assert_eq!(fresh["decompile"], hit["decompile"]);
    }
    cleanup(&dir);
}

#[test]
fn rename_self_still_hits() {
    let (dir, bin, db_path) = fixture("cache-rename-self");
    let db = db_path.display().to_string();
    load(&db, &bin, true);
    annotate(&db, &bin, "0x1000", "--rename", "my_main");
    let v = decompile(&db, &bin);
    assert_eq!(v["cached"], true);
    let signature = v["decompile"]["signature"].as_str().expect("signature");
    assert!(signature.contains("my_main("), "{signature}");
    cleanup(&dir);
}

#[test]
fn rename_callee_misses() {
    // Hand-checked: renaming the callee to strlen applies its builtin
    // prototype, trimming the two constant args to one (`strlen(1)`).
    let (dir, bin, db_path) = fixture("cache-rename-callee");
    let db = db_path.display().to_string();
    load(&db, &bin, true);
    annotate(&db, &bin, "0x1014", "--rename", "strlen");
    let v = decompile(&db, &bin);
    assert_eq!(v["cached"], false);
    let text = v["decompile"]["text"].as_str().expect("text");
    assert!(text.contains("strlen(1)"), "{text}");
    cleanup(&dir);
}

#[test]
fn proto_comment_misses() {
    let (dir, bin, db_path) = fixture("cache-proto");
    let db = db_path.display().to_string();
    load(&db, &bin, true);
    let before = decompile(&db, &bin)["decompile"]["signature"]
        .as_str()
        .expect("signature")
        .to_owned();
    annotate(
        &db,
        &bin,
        "0x1000",
        "--comment",
        "proto: int64_t f(int64_t x)",
    );
    let v = decompile(&db, &bin);
    assert_eq!(v["cached"], false);
    let signature = v["decompile"]["signature"].as_str().expect("signature");
    assert!(signature.contains("int64_t"), "{signature}");
    assert_ne!(signature, before, "proto must change the signature");
    cleanup(&dir);
}

#[test]
fn reads_never_write() {
    let (dir, bin, db_path) = fixture("cache-reads");
    let db = db_path.display().to_string();
    load(&db, &bin, true);
    let before = std::fs::metadata(&db_path).expect("db metadata");
    let (mtime, size) = (before.modified().expect("db mtime"), before.len());
    for _ in 0..3 {
        decompile(&db, &bin);
    }
    let after = std::fs::metadata(&db_path).expect("db metadata");
    assert_eq!(after.modified().expect("db mtime"), mtime);
    assert_eq!(after.len(), size);
    cleanup(&dir);
}

#[test]
fn binary_never_written() {
    let (dir, bin, db_path) = fixture("cache-binary");
    let bin_path = Path::new(&bin);
    let before = binscout::protocol::sha256_hex(&std::fs::read(bin_path).expect("read blob"));
    let db = db_path.display().to_string();
    load(&db, &bin, true);
    decompile(&db, &bin);
    let bytes = std::fs::read(bin_path).expect("read blob");
    assert_eq!(binscout::protocol::sha256_hex(&bytes), before);
    assert_eq!(bytes, call_blob());
    cleanup(&dir);
}

fn req(id: u64, method: &str, params: Value) -> String {
    serde_json::to_string(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
        .expect("request serializes")
}

fn session(lines: &[String]) -> Vec<Value> {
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
    String::from_utf8(out.stdout)
        .expect("stdout utf-8")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("response line JSON"))
        .collect()
}

fn tool_once(tool_id: u64, tool: &str, args: Value) -> Value {
    let lines = vec![
        req(
            1,
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}),
        ),
        serde_json::to_string(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .expect("n"),
        req(
            tool_id,
            "tools/call",
            json!({"name": tool, "arguments": args}),
        ),
    ];
    let resps = session(&lines);
    assert_eq!(resps.len(), 2, "{resps:?}");
    let result = resps[1].get("result").expect("tool result");
    assert_ne!(result.get("isError"), Some(&Value::Bool(true)), "{resps:?}");
    let text = result["content"][0]["text"].as_str().expect("text content");
    serde_json::from_str(text).expect("tool json")
}

#[test]
fn mcp_load_decompile() {
    let (dir, bin, db_path) = fixture("cache-mcp");
    let db = db_path.display().to_string();
    let raw = json!({"arch": "x86_64", "base": "0x1000", "entry": "0x1000"});
    let v = tool_once(10, "load", json!({"binary": bin, "db": db, "raw": raw}));
    assert!(v.get("decompile").is_none(), "{v}");
    let v = tool_once(
        11,
        "load",
        json!({"binary": bin, "db": db, "raw": raw, "decompile": true}),
    );
    assert_eq!(v["decompile"]["functions"], 2);
    assert_eq!(v["decompile"]["written"], 2);
    let v = tool_once(
        12,
        "decompile",
        json!({"binary": bin, "db": db, "raw": raw, "addr": "0x1000"}),
    );
    assert_eq!(v["cached"], true);
    cleanup(&dir);
}

#[test]
fn corrupt_row_is_miss() {
    let (dir, bin, db_path) = fixture("cache-corrupt");
    let db = db_path.display().to_string();
    load(&db, &bin, true);
    {
        const DECOMPILED: redb::TableDefinition<u64, Vec<u8>> =
            redb::TableDefinition::new("decompiled");
        let redb = redb::Database::open(&db_path).expect("open db");
        let wtxn = redb.begin_write().expect("write txn");
        {
            let mut table = wtxn.open_table(DECOMPILED).expect("decompiled table");
            table
                .insert(0x1000u64, b"garbage".to_vec())
                .expect("insert garbage");
        }
        wtxn.commit().expect("commit");
    }
    let (ok, v) = cli(&db, &["decompile", &bin, "0x1000"]);
    assert!(ok, "{v}");
    assert_eq!(v["cached"], false);
    let warnings = v["decompile"]["warnings"].as_array().expect("warnings");
    assert!(
        warnings
            .iter()
            .filter_map(|w| w.as_str())
            .any(|w| w.contains("cache unreadable")),
        "{warnings:?}"
    );
    cleanup(&dir);
}
