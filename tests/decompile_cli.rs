//! Decompile e2e: CLI, MCP tool, and MCP batch agree; reads stay read-only.

mod common;

#[path = "common/decompile.rs"]
mod support;
use support::{run, tool_once};

use serde_json::{Value, json};

use common::{cleanup, temp_db, tmpdir, write_bin};

const BASE: u64 = 0x1000;

/// Loop blob: xor eax,eax | inc eax | cmp eax,3 | jl +0x1002 | ret.
fn loop_blob() -> Vec<u8> {
    vec![
        0x31, 0xC0, // 0x1000: xor eax, eax
        0xFF, 0xC0, // 0x1002: inc eax
        0x83, 0xF8, 0x03, // 0x1004: cmp eax, 3
        0x7C, 0xF9, // 0x1007: jl 0x1002
        0xC3, // 0x1009: ret
    ]
}

fn raw_cli(db: &str, bin: &str, arch: &str, entry_hex: &str, addr: &str) -> Vec<String> {
    vec![
        "--db".to_string(),
        db.to_string(),
        "--raw".to_string(),
        "--arch".to_string(),
        arch.to_string(),
        "--base".to_string(),
        entry_hex.to_string(),
        "--entry".to_string(),
        entry_hex.to_string(),
        "decompile".to_string(),
        bin.to_string(),
        addr.to_string(),
    ]
}

fn run_decompile(db: &str, bin: &str, arch: &str, entry_hex: &str, addr: &str) -> (bool, Value) {
    let args = raw_cli(db, bin, arch, entry_hex, addr);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run(&refs)
}

#[test]
fn cli_decompile_ok() {
    let dir = tmpdir("cli-decompile-ok");
    let bin = write_bin(&dir, "loop.bin", &loop_blob())
        .display()
        .to_string();
    let db = temp_db(&dir, "loop").display().to_string();
    let base = format!("{BASE:#x}");

    let (ok, v) = run_decompile(&db, &bin, "x86_64", &base, &base);
    assert!(ok, "{v}");
    assert_eq!(v["entry"], BASE);
    assert_eq!(v["entry_hex"], "0x1000");
    assert_eq!(v["decompile"]["status"], "complete");
    assert_eq!(v["cached"], false);
    let text = v["decompile"]["text"].as_str().expect("text string");
    assert!(text.starts_with("int32_t"), "{text}");
    // Hand-checked: eax=0, do { eax++ (32-bit) } while eax < 3 signed,
    // then return eax; the loop web is a signed 32-bit counter.
    assert_eq!(
        text,
        "int32_t sub_1000(void)\n{\n    int32_t rax_1;\n    rax_1 = 0;\n    do {\n        rax_1 = rax_1 + 1;\n    } while (rax_1 < 3);\n    return rax_1;\n}"
    );

    let (ok, n) = run_decompile(&db, &bin, "x86_64", &base, &BASE.to_string());
    assert!(ok, "{n}");
    assert_eq!(v, n, "hex and decimal must agree");

    let (ok, mid) = run_decompile(&db, &bin, "x86_64", &base, "0x1004");
    assert!(ok, "{mid}");
    assert_eq!(mid["entry"], BASE);
    assert_eq!(mid["entry_hex"], "0x1000");
    cleanup(&dir);
}

#[test]
fn cli_decompile_errors() {
    let dir = tmpdir("cli-decompile-errors");
    let bin = write_bin(&dir, "loop.bin", &loop_blob())
        .display()
        .to_string();
    let db = temp_db(&dir, "loop").display().to_string();
    let base = format!("{BASE:#x}");

    let (ok, v) = run_decompile(&db, &bin, "x86_64", &base, "0xdead");
    assert!(!ok, "{v}");
    assert!(v["error"].as_str().is_some_and(|e| !e.is_empty()), "{v}");
    assert_eq!(v["kind"], "not_found");

    let (ok, v) = run_decompile(&db, &bin, "x86_64", &base, "zz");
    assert!(!ok, "{v}");
    assert!(v["error"].as_str().is_some_and(|e| !e.is_empty()), "{v}");
    assert_eq!(v["kind"], "invalid");
    cleanup(&dir);
}

#[test]
fn cli_decompile_no_sidecar() {
    let dir = tmpdir("cli-decompile-nosidecar");
    let bin = write_bin(&dir, "loop.bin", &loop_blob())
        .display()
        .to_string();
    let db_path = temp_db(&dir, "loop");
    let db = db_path.display().to_string();
    let base = format!("{BASE:#x}");

    let (ok, v) = run_decompile(&db, &bin, "x86_64", &base, &base);
    assert!(ok, "{v}");
    let (ok, v) = run_decompile(&db, &bin, "x86_64", &base, "0xdead");
    assert!(!ok, "{v}");
    assert!(
        !db_path.exists(),
        "decompile reads never create the sidecar"
    );
    cleanup(&dir);
}

#[test]
fn cli_decompile_unsupported() {
    let dir = tmpdir("cli-decompile-unsupported");
    // jalr zero, 0(ra): a bare riscv64 return.
    let bin = write_bin(&dir, "ret.bin", &[0x67, 0x80, 0x00, 0x00])
        .display()
        .to_string();
    let db = temp_db(&dir, "ret").display().to_string();
    let base = format!("{BASE:#x}");

    let (ok, v) = run_decompile(&db, &bin, "riscv64", &base, &base);
    assert!(ok, "{v}");
    assert_eq!(v["decompile"]["status"], "unsupported");
    assert_eq!(v["decompile"]["text"], "");
    cleanup(&dir);
}

#[test]
fn mcp_decompile_matches_cli() {
    let dir = tmpdir("mcp-decompile");
    let bin = write_bin(&dir, "loop.bin", &loop_blob())
        .display()
        .to_string();
    let db = temp_db(&dir, "loop").display().to_string();
    let base = format!("{BASE:#x}");
    let raw = json!({"arch": "x86_64", "base": base, "entry": base});

    let v = tool_once(
        10,
        "decompile",
        json!({"binary": bin, "db": db, "raw": raw, "addr": base}),
    );
    assert_eq!(v["entry"], BASE);
    assert_eq!(v["decompile"]["status"], "complete");

    let (ok, from_cli) = run_decompile(&db, &bin, "x86_64", &base, &base);
    assert!(ok, "{from_cli}");
    assert_eq!(v, from_cli, "CLI and MCP must agree");
    cleanup(&dir);
}

#[test]
fn mcp_batch_decompile() {
    let dir = tmpdir("mcp-batch-decompile");
    let bin = write_bin(&dir, "loop.bin", &loop_blob())
        .display()
        .to_string();
    let db = temp_db(&dir, "loop").display().to_string();
    let base = format!("{BASE:#x}");
    let raw = json!({"arch": "x86_64", "base": base, "entry": base});

    let single = tool_once(
        10,
        "decompile",
        json!({"binary": bin, "db": db, "raw": raw, "addr": base}),
    );
    let batch = tool_once(
        11,
        "batch",
        json!({
            "binary": bin, "db": db, "raw": raw,
            "ops": [{"tool": "decompile", "params": {"addr": base}}],
        }),
    );
    let results = batch["results"].as_array().expect("results array");
    assert_eq!(results.len(), 1, "{batch}");
    assert_eq!(
        results[0]["ok"], single,
        "batch op must match the single call"
    );
    cleanup(&dir);
}

#[test]
fn pdb_mini_win64_param() {
    let dir = tmpdir("decompile-pdb-mini");
    // Checked-in fixture bytes, not a builder output.
    let bin = write_bin(
        &dir,
        "pdb-mini.exe",
        include_bytes!("fixtures/pdb-mini.exe"),
    );
    let db = temp_db(&dir, "pdb-mini");
    let p = binscout::Project::open_with_db(&bin, &db).expect("fixture must open");
    let v = p
        .query()
        .decompile_of(0x140001000)
        .expect("helper decompiles");
    assert_eq!(v["decompile"]["conv"], "Win64");
    assert_eq!(v["decompile"]["status"], "complete");
    let signature = v["decompile"]["signature"].as_str().expect("signature");
    assert!(signature.contains("helper("), "{signature}");
    let params = signature
        .split('(')
        .nth(1)
        .and_then(|s| s.split(')').next())
        .expect("parameter list");
    assert_eq!(params.matches(',').count(), 0, "{signature}");
    // Hand-checked: push rax; mov [rsp+4],ecx (Win64 arg 1, rcx);
    // mov eax,[rsp+4]; shl eax,1; add eax,1; pop rcx; ret.
    assert_eq!(signature, "uint32_t helper(uint32_t a1)");
    assert_eq!(
        v["decompile"]["text"],
        "uint32_t helper(uint32_t a1)\n{\n    return (a1 << 1) + 1;\n}"
    );
    assert!(!db.exists(), "decompile reads never create the sidecar");
    cleanup(&dir);
}
