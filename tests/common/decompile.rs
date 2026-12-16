use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::common::{binscout_bin, mcp_bin};

pub fn run(args: &[&str]) -> (bool, Value) {
    let out = Command::new(binscout_bin())
        .args(args)
        .output()
        .expect("spawn binscout");
    let value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("expected one JSON value: {out:?}"));
    (out.status.success(), value)
}

pub fn tool_once(tool_id: u64, tool: &str, args: Value) -> Value {
    let mut child = Command::new(mcp_bin())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn binscout-mcp");
    let stdin = child.stdin.as_mut().expect("piped stdin");
    for message in [
        json!({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{
            "protocolVersion":"2025-11-25", "capabilities":{}, "clientInfo":{"name":"t", "version":"0"}
        }}),
        json!({"jsonrpc":"2.0", "method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0", "id":tool_id, "method":"tools/call", "params":{"name":tool,"arguments":args}}),
    ] {
        writeln!(stdin, "{message}").expect("write request");
    }
    let out = child.wait_with_output().expect("server exits on stdin EOF");
    assert!(out.status.success(), "server exit: {}", out.status);
    let responses: Vec<Value> = std::str::from_utf8(&out.stdout)
        .expect("stdout utf-8")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("response line JSON"))
        .collect();
    assert_eq!(responses.len(), 2, "{responses:?}");
    assert_eq!(responses[1]["id"], tool_id);
    let result = &responses[1]["result"];
    assert_ne!(result["isError"], true, "{responses:?}");
    serde_json::from_str(result["content"][0]["text"].as_str().expect("text content"))
        .expect("tool json")
}
