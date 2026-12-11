//! `binscout-mcp setup` e2e: spawn the real binary with a tmp HOME and
//! assert detection, JSON merge, backup-before-overwrite, `--force`
//! gating, `--print` writing nothing, and idempotency. No file outside
//! the tmp HOME is written: HOME/APPDATA/XDG_CONFIG_HOME all point there.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

use common::{cleanup, mcp_bin, tmpdir};

/// Run `binscout-mcp setup <args>` with `home` as HOME (and tmp APPDATA /
/// XDG roots, so no platform config root can escape the tmp HOME).
fn run_setup(home: &Path, args: &[&str]) -> Output {
    Command::new(mcp_bin())
        .arg("setup")
        .args(args)
        .env("HOME", home)
        .env("APPDATA", home.join("appdata"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env_remove("USERPROFILE")
        .stdin(Stdio::null())
        .output()
        .expect("spawn binscout-mcp setup")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn read_json(path: &Path) -> Value {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("{} must be valid JSON: {e}", path.display()))
}

/// Canonical absolute path of the binary under test: the `command` value
/// setup must write (canonicalized `current_exe`).
fn expected_command() -> String {
    let canonical = std::fs::canonicalize(mcp_bin()).expect("mcp bin canonicalizes");
    canonical
        .to_str()
        .expect("mcp bin path is UTF-8")
        .to_owned()
}

fn entry() -> Value {
    json!({"command": expected_command()})
}

fn seed_file(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().expect("config parent")).expect("config dir");
    std::fs::write(path, bytes).expect("seed config");
}

/// Claude Desktop config file under a tmp HOME for the host platform.
fn desktop_file(home: &Path) -> PathBuf {
    if cfg!(target_os = "windows") {
        home.join("appdata/Claude/claude_desktop_config.json")
    } else if cfg!(target_os = "macos") {
        home.join("Library/Application Support/Claude/claude_desktop_config.json")
    } else {
        home.join(".config/Claude/claude_desktop_config.json")
    }
}

fn desktop_dir(home: &Path) -> PathBuf {
    desktop_file(home)
        .parent()
        .expect("desktop dir")
        .to_path_buf()
}

#[test]
fn fresh_write_creates_valid_json_for_detected_clients() {
    let home = tmpdir("setup-fresh");
    // Detection signals: ~/.claude dir (Claude Code) and ~/.cursor dir.
    std::fs::create_dir_all(home.join(".claude")).expect("claude dir");
    std::fs::create_dir_all(home.join(".cursor")).expect("cursor dir");

    let out = run_setup(&home, &[]);
    assert!(
        out.status.success(),
        "exit {}: {}",
        out.status,
        stdout(&out)
    );
    let report = stdout(&out);
    assert!(report.contains("Claude Code"), "{report}");
    assert!(report.contains("Cursor"), "{report}");

    let code = read_json(&home.join(".claude.json"));
    assert_eq!(code["mcpServers"]["binscout"], entry());
    let cursor = read_json(&home.join(".cursor/mcp.json"));
    assert_eq!(cursor["mcpServers"]["binscout"], entry());
    // Fresh files: no backup is created.
    assert!(!home.join(".claude.json.binscout-backup").exists());
    assert!(!home.join(".cursor/mcp.json.binscout-backup").exists());
    // Undetected clients are not created.
    assert!(!desktop_dir(&home).exists());
    cleanup(&home);
}

#[test]
fn explicit_client_creates_config_dir() {
    let home = tmpdir("setup-explicit");
    let out = run_setup(&home, &["--client", "cursor"]);
    assert!(
        out.status.success(),
        "exit {}: {}",
        out.status,
        stdout(&out)
    );
    assert_eq!(
        read_json(&home.join(".cursor/mcp.json"))["mcpServers"]["binscout"],
        entry()
    );
    cleanup(&home);
}

#[test]
fn merge_preserves_foreign_keys_and_backs_up_original_bytes() {
    let home = tmpdir("setup-merge");
    let file = desktop_file(&home);
    let original = br#"{"mcpServers": {"other": {"command": "/bin/other", "args": ["x"]}}, "window": {"width": 800}}"#;
    seed_file(&file, original);

    let out = run_setup(&home, &["--client", "claude-desktop"]);
    assert!(
        out.status.success(),
        "exit {}: {}",
        out.status,
        stdout(&out)
    );

    let written = read_json(&file);
    assert_eq!(
        written["mcpServers"]["other"],
        json!({"command": "/bin/other", "args": ["x"]})
    );
    assert_eq!(written["window"]["width"], 800);
    assert_eq!(written["mcpServers"]["binscout"], entry());
    let backup = file.with_file_name("claude_desktop_config.json.binscout-backup");
    assert_eq!(std::fs::read(&backup).expect("backup exists"), original);
    cleanup(&home);
}

#[test]
fn print_writes_nothing() {
    let home = tmpdir("setup-print");
    let file = home.join(".cursor/mcp.json");
    let original = br#"{"mcpServers": {"other": {"command": "/bin/other"}}}"#;
    seed_file(&file, original);

    let out = run_setup(&home, &["--print", "--client", "cursor"]);
    assert!(
        out.status.success(),
        "exit {}: {}",
        out.status,
        stdout(&out)
    );
    let report = stdout(&out);
    assert!(report.contains("would add entry binscout"), "{report}");
    assert!(report.contains("/bin/other"), "{report}");
    assert!(report.contains(&expected_command()), "{report}");
    assert_eq!(std::fs::read(&file).expect("config"), original);
    assert!(!home.join(".cursor/mcp.json.binscout-backup").exists());
    assert!(!home.join(".cursor/.mcp.json.binscout-setup-tmp").exists());

    // --print with an absent client config creates no directory.
    let home2 = tmpdir("setup-print-absent");
    let out = run_setup(&home2, &["--print", "--client", "cursor"]);
    assert!(
        out.status.success(),
        "exit {}: {}",
        out.status,
        stdout(&out)
    );
    assert!(
        !home2.join(".cursor").exists(),
        "print created a config dir"
    );
    cleanup(&home);
    cleanup(&home2);
}

#[test]
fn differing_entry_needs_force_and_force_leaves_backup() {
    let home = tmpdir("setup-force");
    let file = home.join(".claude.json");
    let original =
        br#"{"numStartups": 3, "mcpServers": {"binscout": {"command": "/old/binscout-mcp"}}}"#;
    seed_file(&file, original);

    let out = run_setup(&home, &["--client", "claude-code"]);
    assert!(
        out.status.success(),
        "exit {}: {}",
        out.status,
        stdout(&out)
    );
    assert!(stdout(&out).contains("kept"), "{}", stdout(&out));
    assert_eq!(std::fs::read(&file).expect("config"), original);
    assert!(!home.join(".claude.json.binscout-backup").exists());

    let out = run_setup(&home, &["--force", "--client", "claude-code"]);
    assert!(
        out.status.success(),
        "exit {}: {}",
        out.status,
        stdout(&out)
    );
    let written = read_json(&file);
    assert_eq!(written["mcpServers"]["binscout"], entry());
    assert_eq!(written["numStartups"], 3);
    assert_eq!(
        std::fs::read(home.join(".claude.json.binscout-backup")).expect("backup exists"),
        original
    );
    cleanup(&home);
}

#[test]
fn second_run_is_noop_and_print_reports_configured() {
    let home = tmpdir("setup-idem");
    let out = run_setup(&home, &["--client", "cursor"]);
    assert!(
        out.status.success(),
        "exit {}: {}",
        out.status,
        stdout(&out)
    );
    let file = home.join(".cursor/mcp.json");
    let after_first = std::fs::read(&file).expect("config");

    for args in [
        &["--client", "cursor"][..],
        &["--print", "--client", "cursor"][..],
    ] {
        let out = run_setup(&home, args);
        assert!(
            out.status.success(),
            "exit {}: {}",
            out.status,
            stdout(&out)
        );
        assert!(
            stdout(&out).contains("already configured"),
            "{}",
            stdout(&out)
        );
        assert_eq!(std::fs::read(&file).expect("config"), after_first);
    }
    assert!(!home.join(".cursor/mcp.json.binscout-backup").exists());
    cleanup(&home);
}

#[test]
fn no_clients_detected_reports_and_writes_nothing() {
    let home = tmpdir("setup-none");
    let out = run_setup(&home, &[]);
    assert!(
        out.status.success(),
        "exit {}: {}",
        out.status,
        stdout(&out)
    );
    let report = stdout(&out);
    assert!(
        report.contains("No supported MCP client configuration"),
        "{report}"
    );
    assert!(report.contains("\"binscout\""), "{report}");
    assert!(report.contains(&expected_command()), "{report}");
    assert_eq!(std::fs::read_dir(&home).expect("home listable").count(), 0);
    cleanup(&home);
}

#[test]
fn invalid_json_is_reported_left_untouched_and_exits_nonzero() {
    let home = tmpdir("setup-invalid");
    let file = home.join(".cursor/mcp.json");
    seed_file(&file, b"{ not json");

    let out = run_setup(&home, &["--force", "--client", "cursor"]);
    assert!(
        !out.status.success(),
        "expected failure exit: {}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("not valid JSON"), "{}", stdout(&out));
    assert_eq!(std::fs::read(&file).expect("config"), b"{ not json");
    assert!(!home.join(".cursor/mcp.json.binscout-backup").exists());
    cleanup(&home);
}

#[test]
fn non_object_mcp_servers_is_left_untouched() {
    let home = tmpdir("setup-nonobject");
    let file = home.join(".cursor/mcp.json");
    let original = br#"{"mcpServers": []}"#;
    seed_file(&file, original);

    let out = run_setup(&home, &["--client", "cursor"]);
    assert!(
        !out.status.success(),
        "expected failure exit: {}",
        stdout(&out)
    );
    assert!(
        stdout(&out).contains("not a JSON object"),
        "{}",
        stdout(&out)
    );
    assert_eq!(std::fs::read(&file).expect("config"), original);
    cleanup(&home);
}

#[test]
fn unknown_client_and_flag_fail_without_writing() {
    let home = tmpdir("setup-badargs");
    for args in [&["--client", "nope"][..], &["--bogus"][..]] {
        let out = run_setup(&home, args);
        assert!(!out.status.success(), "args {args:?} must fail");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!stderr.is_empty(), "args {args:?} must explain on stderr");
    }
    assert_eq!(std::fs::read_dir(&home).expect("home listable").count(), 0);
    cleanup(&home);
}
