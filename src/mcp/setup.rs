use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};

/// Server name written under `mcpServers` (the README example name).
pub const SERVER_NAME: &str = "binscout";

/// Suffix appended to a config file name for the pre-write backup.
const BACKUP_SUFFIX: &str = ".binscout-backup";
/// Suffix appended to a config file name for the atomic-write temp.
const TEMP_SUFFIX: &str = ".binscout-setup-tmp";

/// Binary usage text shared by `--help` and argument errors.
pub const USAGE: &str = "\
Usage: binscout-mcp                serve MCP over stdio (default)
       binscout-mcp setup [--print] [--force] [--client NAME]

setup registers the absolute path of this executable with detected
Claude Code, Claude Desktop, and Cursor configuration under $HOME.
--client NAME (repeatable: claude-code, claude-desktop, cursor) selects
clients explicitly and creates their config directories; without it only
detected clients are configured. --print writes nothing and shows the
would-be content. --force replaces a differing existing binscout entry;
a changed existing file is first backed up to <file>.binscout-backup.
Running setup again when already configured changes nothing.";

/// An MCP client `setup` can configure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetupClient {
    /// Claude Code: user-scope `~/.claude.json`, detected via `~/.claude`
    /// or that file.
    ClaudeCode,
    /// Claude Desktop: OS config directory + `claude_desktop_config.json`.
    ClaudeDesktop,
    /// Cursor: `~/.cursor/mcp.json`, detected via `~/.cursor`.
    Cursor,
}

impl SetupClient {
    /// Every supported client, in report order.
    pub const ALL: [Self; 3] = [Self::ClaudeCode, Self::ClaudeDesktop, Self::Cursor];

    /// Human-readable client name for reports.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Cursor => "Cursor",
        }
    }

    /// `--client` value naming this client.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::ClaudeDesktop => "claude-desktop",
            Self::Cursor => "cursor",
        }
    }

    /// Parse a `--client` value (case-insensitive).
    ///
    /// # Errors
    /// Unknown names fail naming the supported clients.
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "claude-code" => Ok(Self::ClaudeCode),
            "claude-desktop" => Ok(Self::ClaudeDesktop),
            "cursor" => Ok(Self::Cursor),
            other => bail!(
                "unknown client {other:?} (expected one of: claude-code, claude-desktop, cursor)"
            ),
        }
    }
}

/// Parsed `setup` arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetupArgs {
    /// Print the would-be content; write nothing (not even directories).
    pub print: bool,
    /// Replace a differing existing `binscout` entry.
    pub force: bool,
    /// Explicitly selected clients, deduplicated, in first-seen order.
    /// Empty means "every detected client".
    pub clients: Vec<SetupClient>,
}

/// Parse the arguments after `setup`.
///
/// # Errors
/// Unknown flags/clients, positional arguments, and a missing
/// `--client` value fail with the usage text.
pub fn parse_args(args: &[String]) -> Result<SetupArgs> {
    let mut parsed = SetupArgs::default();
    let mut positional_only = false;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if positional_only {
            bail!("unexpected argument {arg:?} for setup\n{USAGE}");
        }
        match arg.as_str() {
            "--print" => parsed.print = true,
            "--force" => parsed.force = true,
            "--client" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    bail!("--client requires a value\n{USAGE}");
                };
                let client = SetupClient::parse(value)?;
                if !parsed.clients.contains(&client) {
                    parsed.clients.push(client);
                }
            }
            "--" => positional_only = true,
            other if other.starts_with("--client=") => {
                let client = SetupClient::parse(&other["--client=".len()..])?;
                if !parsed.clients.contains(&client) {
                    parsed.clients.push(client);
                }
            }
            other => bail!("unknown argument {other:?} for setup\n{USAGE}"),
        }
        index += 1;
    }
    Ok(parsed)
}

/// What `setup` did (or would do) for one client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupOutcome {
    /// The entry was added or replaced and the file written.
    Written,
    /// `--print`: the entry would be added or replaced; nothing written.
    WouldWrite,
    /// The desired entry already exists; the file is untouched.
    Unchanged,
    /// A differing entry exists and `--force` was not given; file untouched.
    Kept,
    /// The client could not be configured; the file is untouched.
    Failed(String),
}

impl SetupOutcome {
    /// Whether this outcome makes the `setup` exit status a failure.
    #[must_use]
    pub fn is_failure(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

/// Resolved locations `setup` reads/writes: home, platform config
/// roots, and the absolute executable path written as `command`.
#[derive(Debug, Clone)]
pub struct SetupEnvironment {
    home: PathBuf,
    appdata: Option<PathBuf>,
    xdg_config: Option<PathBuf>,
    os: &'static str,
    command: PathBuf,
}

impl SetupEnvironment {
    /// Environment for `home` with no platform overrides (Claude
    /// Desktop falls back to `home`-relative defaults per OS).
    #[must_use]
    pub fn new(home: PathBuf, command: PathBuf) -> Self {
        Self {
            home,
            appdata: None,
            xdg_config: None,
            os: std::env::consts::OS,
            command,
        }
    }

    /// Environment from the process: `$HOME` (or `%USERPROFILE%`),
    /// `%APPDATA%`, `$XDG_CONFIG_HOME`, and the canonicalized current
    /// executable as the command to register.
    ///
    /// # Errors
    /// Neither home variable set/empty, or the current executable
    /// cannot be located.
    pub fn from_env() -> Result<Self> {
        let home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()))
            .map(PathBuf::from);
        let Some(home) = home else {
            bail!("neither HOME nor USERPROFILE is set; cannot locate client configuration");
        };
        let exe = std::env::current_exe().context("locating the current executable")?;
        let command = std::fs::canonicalize(&exe).unwrap_or(exe);
        Ok(Self {
            home,
            appdata: non_empty_var("APPDATA"),
            xdg_config: non_empty_var("XDG_CONFIG_HOME"),
            os: std::env::consts::OS,
            command,
        })
    }

    /// Config file `setup` writes for `client`.
    #[must_use]
    pub fn config_file(&self, client: SetupClient) -> PathBuf {
        match client {
            // User scope: Claude Code keeps user MCP servers in
            // ~/.claude.json alongside its own state keys; merging
            // preserves them.
            SetupClient::ClaudeCode => self.home.join(".claude.json"),
            SetupClient::ClaudeDesktop => {
                self.config_dir(client).join("claude_desktop_config.json")
            }
            SetupClient::Cursor => self.config_dir(client).join("mcp.json"),
        }
    }

    /// Whether the client's known config presence exists under home.
    #[must_use]
    pub fn detected(&self, client: SetupClient) -> bool {
        match client {
            SetupClient::ClaudeCode => {
                self.home.join(".claude").is_dir() || self.home.join(".claude.json").is_file()
            }
            SetupClient::ClaudeDesktop | SetupClient::Cursor => self.config_dir(client).is_dir(),
        }
    }

    fn config_dir(&self, client: SetupClient) -> PathBuf {
        match client {
            SetupClient::ClaudeCode => self.home.join(".claude"),
            SetupClient::ClaudeDesktop => match self.os {
                "windows" => self
                    .appdata
                    .clone()
                    .unwrap_or_else(|| self.home.join("AppData").join("Roaming"))
                    .join("Claude"),
                "macos" => self
                    .home
                    .join("Library")
                    .join("Application Support")
                    .join("Claude"),
                _ => self
                    .xdg_config
                    .clone()
                    .unwrap_or_else(|| self.home.join(".config"))
                    .join("Claude"),
            },
            SetupClient::Cursor => self.home.join(".cursor"),
        }
    }

    /// The exact README entry shape: only `command`, absolute.
    fn desired_entry(&self) -> Result<Value> {
        let command = self.command.to_str().with_context(|| {
            format!(
                "executable path {} is not valid UTF-8",
                self.command.display()
            )
        })?;
        Ok(json!({ "command": command }))
    }
}

fn non_empty_var(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Run `setup`, writing the per-client report to `out`.
///
/// Explicitly selected clients have their config directories created;
/// with no `--client`, only detected clients are configured and, when
/// none is detected, nothing is written and the manual entry is
/// printed. Per-client failures (invalid JSON, a non-object document
/// or `mcpServers`, I/O) are reported as [`SetupOutcome::Failed`]
/// without touching other clients' files.
///
/// # Errors
/// Empty home, a non-absolute/non-UTF-8 executable path, or a report
/// write failure. These abort before any client file is changed;
/// per-client failures do not.
pub fn run(
    args: &SetupArgs,
    env: &SetupEnvironment,
    out: &mut dyn Write,
) -> Result<Vec<(SetupClient, SetupOutcome)>> {
    if env.home.as_os_str().is_empty() {
        bail!("home directory is empty; cannot locate client configuration");
    }
    if !env.command.is_absolute() {
        bail!(
            "executable path {} is not absolute; refusing to register a relative command",
            env.command.display()
        );
    }
    let entry = env.desired_entry()?;
    let clients: Vec<SetupClient> = if args.clients.is_empty() {
        SetupClient::ALL
            .into_iter()
            .filter(|client| env.detected(*client))
            .collect()
    } else {
        args.clients.clone()
    };
    if clients.is_empty() {
        writeln!(
            out,
            "No supported MCP client configuration was found under {}; no file was changed. \\
                 Looked for Claude Code, Claude Desktop, and Cursor.",
            env.home.display()
        )?;
        writeln!(
            out,
            "Add this entry under \"mcpServers\" in your client's MCP configuration:"
        )?;
        let document = json!({ "mcpServers": { SERVER_NAME: entry } });
        writeln!(out, "{}", serde_json::to_string_pretty(&document)?)?;
        return Ok(Vec::new());
    }
    let mut outcomes = Vec::new();
    for client in clients {
        let (outcome, message) = configure(args, env, client, &entry);
        writeln!(out, "{}: {message}", client.label())?;
        outcomes.push((client, outcome));
    }
    Ok(outcomes)
}

fn configure(
    args: &SetupArgs,
    env: &SetupEnvironment,
    client: SetupClient,
    entry: &Value,
) -> (SetupOutcome, String) {
    let file = env.config_file(client);
    let (mut document, existed) = match read_document(&file) {
        Ok(pair) => pair,
        Err(reason) => {
            return (SetupOutcome::Failed(reason.clone()), reason);
        }
    };
    let Some(root) = document.as_object_mut() else {
        let reason = format!(
            "{} does not hold a JSON object; it was not changed",
            file.display()
        );
        return (SetupOutcome::Failed(reason.clone()), reason);
    };
    let servers = root
        .entry("mcpServers")
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(servers) = servers else {
        let reason = format!(
            "mcpServers in {} is not a JSON object; it was not changed",
            file.display()
        );
        return (SetupOutcome::Failed(reason.clone()), reason);
    };
    match servers.get(SERVER_NAME) {
        Some(existing) if existing == entry => {
            return (
                SetupOutcome::Unchanged,
                format!(
                    "{}: entry {SERVER_NAME} is already configured",
                    file.display()
                ),
            );
        }
        Some(existing) if !args.force => {
            return (
                SetupOutcome::Kept,
                format!(
                    "{}: entry {SERVER_NAME} exists and differs, so it was kept \
                         (pass --force to replace it): {existing}",
                    file.display()
                ),
            );
        }
        _ => {}
    }
    let replaced = servers
        .insert(SERVER_NAME.to_owned(), entry.clone())
        .is_some();
    let verb = if replaced { "replace" } else { "add" };
    let mut text = match serde_json::to_string_pretty(&document) {
        Ok(text) => text,
        Err(error) => {
            let reason = format!(
                "serializing {} failed ({error}); it was not changed",
                file.display()
            );
            return (SetupOutcome::Failed(reason.clone()), reason);
        }
    };
    text.push('\n');
    if args.print {
        return (
            SetupOutcome::WouldWrite,
            format!(
                "{}: would {verb} entry {SERVER_NAME}\n--- would-be content ---\n{text}",
                file.display()
            ),
        );
    }
    match write_document(env, &file, &text, existed) {
        Ok(note) => (
            SetupOutcome::Written,
            format!(
                "{}: {}ed entry {SERVER_NAME}{note}",
                file.display(),
                verb.trim_end_matches('e')
            ),
        ),
        Err(reason) => (SetupOutcome::Failed(reason.clone()), reason),
    }
}

/// Read the existing config document. `Ok((document, existed))`:
/// whitespace-only and missing files read as an empty object.
fn read_document(file: &Path) -> std::result::Result<(Value, bool), String> {
    match std::fs::read(file) {
        Ok(bytes) if bytes.iter().all(u8::is_ascii_whitespace) => {
            Ok((Value::Object(Map::new()), true))
        }
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(document @ Value::Object(_)) => Ok((document, true)),
            Ok(_) => Err(format!(
                "{} does not hold a JSON object; it was not changed",
                file.display()
            )),
            Err(error) => Err(format!(
                "{} is not valid JSON ({error}); it was not changed",
                file.display()
            )),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok((Value::Object(Map::new()), false))
        }
        Err(error) => Err(format!(
            "{} could not be read ({error}); it was not changed",
            file.display()
        )),
    }
}

/// Create the config directory (confined to home, symlinks resolved)
/// and write `text`, backing up an existing file first and replacing
/// it via a same-directory temp so a failure cannot truncate it.
fn write_document(
    env: &SetupEnvironment,
    file: &Path,
    text: &str,
    existed: bool,
) -> std::result::Result<String, String> {
    let parent = file.parent().unwrap_or_else(|| Path::new("."));
    prepare_parent(&env.home, parent, file)?;
    let mut note = String::new();
    if existed {
        let backup = sibling(file, BACKUP_SUFFIX);
        std::fs::copy(file, &backup).map_err(|error| {
            format!(
                "backing up {} failed ({error}); it was not changed",
                file.display()
            )
        })?;
        note = format!("; previous file backed up to {}", backup.display());
    }
    let temporary = sibling(file, TEMP_SUFFIX);
    let temp_named = temporary
        .file_name()
        .map(|name| format!(".{}", name.to_string_lossy()))
        .unwrap_or_else(|| ".binscout-setup-tmp".to_owned());
    let temporary = temporary.with_file_name(temp_named);
    let write_result =
        std::fs::write(&temporary, text).and_then(|()| std::fs::rename(&temporary, file));
    if write_result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    write_result.map_err(|error| {
        format!(
            "writing {} failed ({error}); it was left unchanged if possible",
            file.display()
        )
    })?;
    Ok(note)
}

fn sibling(file: &Path, suffix: &str) -> PathBuf {
    let name = file
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    file.with_file_name(format!("{name}{suffix}"))
}

/// Confine `parent` to `home`: lexical check on absolutized paths,
/// then canonical checks on the longest existing ancestor (before
/// creating anything through a symlink) and on the created directory.
fn prepare_parent(home: &Path, parent: &Path, file: &Path) -> std::result::Result<(), String> {
    let absolute = |path: &Path| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    if !absolute(file).starts_with(absolute(home)) {
        return Err(format!(
            "{} is outside {}; refusing to write there",
            file.display(),
            home.display()
        ));
    }
    std::fs::create_dir_all(home)
        .map_err(|error| format!("creating {} failed ({error})", home.display()))?;
    let canonical_home = std::fs::canonicalize(home)
        .map_err(|error| format!("resolving {} failed ({error})", home.display()))?;
    let mut ancestor = parent;
    while !ancestor.exists() {
        let Some(next) = ancestor.parent() else {
            break;
        };
        ancestor = next;
    }
    if ancestor.exists() {
        let canonical_ancestor = std::fs::canonicalize(ancestor)
            .map_err(|error| format!("resolving {} failed ({error})", ancestor.display()))?;
        if !canonical_ancestor.starts_with(&canonical_home) {
            return Err(format!(
                "{} resolves outside {}; refusing to write there",
                ancestor.display(),
                home.display()
            ));
        }
    }
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("creating {} failed ({error})", parent.display()))?;
    let canonical_parent = std::fs::canonicalize(parent)
        .map_err(|error| format!("resolving {} failed ({error})", parent.display()))?;
    if !canonical_parent.starts_with(&canonical_home) {
        return Err(format!(
            "{} resolves outside {}; refusing to write there",
            parent.display(),
            home.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "binscout-setup-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn env_for(home: &Path) -> SetupEnvironment {
        SetupEnvironment {
            home: home.to_path_buf(),
            appdata: None,
            xdg_config: None,
            os: "macos",
            command: PathBuf::from("/opt/binscout-mcp"),
        }
    }

    fn run_setup(
        home: &Path,
        print: bool,
        force: bool,
        clients: &[SetupClient],
    ) -> (Vec<(SetupClient, SetupOutcome)>, String) {
        let args = SetupArgs {
            print,
            force,
            clients: clients.to_vec(),
        };
        let mut report = Vec::new();
        let outcomes = run(&args, &env_for(home), &mut report).expect("setup runs");
        (outcomes, String::from_utf8(report).expect("report utf-8"))
    }

    fn read_json(path: &Path) -> Value {
        let bytes = std::fs::read(path).expect("config readable");
        serde_json::from_slice(&bytes).expect("config is valid JSON")
    }

    #[test]
    fn resolver_paths_per_os() {
        let home = PathBuf::from("/home/tester");
        let mut env = SetupEnvironment {
            home: home.clone(),
            appdata: Some(PathBuf::from("/home/tester/AppData/Roaming")),
            xdg_config: Some(PathBuf::from("/home/tester/.config")),
            os: "windows",
            command: PathBuf::from("/opt/binscout-mcp"),
        };
        assert_eq!(
            env.config_file(SetupClient::ClaudeDesktop),
            PathBuf::from("/home/tester/AppData/Roaming/Claude/claude_desktop_config.json")
        );
        env.os = "macos";
        assert_eq!(
            env.config_file(SetupClient::ClaudeDesktop),
            home.join("Library/Application Support/Claude/claude_desktop_config.json")
        );
        env.os = "linux";
        assert_eq!(
            env.config_file(SetupClient::ClaudeDesktop),
            home.join(".config/Claude/claude_desktop_config.json")
        );
        assert_eq!(
            env.config_file(SetupClient::ClaudeCode),
            home.join(".claude.json")
        );
        assert_eq!(
            env.config_file(SetupClient::Cursor),
            home.join(".cursor/mcp.json")
        );
    }

    #[test]
    fn parse_args_forms() {
        let parsed = parse_args(&[
            "--print".to_owned(),
            "--client=cursor".to_owned(),
            "--client".to_owned(),
            "Cursor".to_owned(),
            "--client".to_owned(),
            "cursor".to_owned(),
        ])
        .expect("args parse");
        assert!(parsed.print);
        assert_eq!(parsed.clients, vec![SetupClient::Cursor]);
        assert!(parse_args(&["--nope".to_owned()]).is_err());
        assert!(parse_args(&["--client".to_owned()]).is_err());
        assert!(parse_args(&["--client".to_owned(), "nope".to_owned()]).is_err());
        assert!(parse_args(&["extra".to_owned()]).is_err());
    }

    #[test]
    fn fresh_write_merges_and_is_idempotent() {
        let home = scratch("fresh");
        let file = home.join(".cursor/mcp.json");
        std::fs::create_dir_all(file.parent().expect("parent")).expect("cursor dir");
        let original = br#"{"other": {"command": "/bin/other"}, "top": true}"#;
        std::fs::write(&file, original).expect("seed");

        let (outcomes, report) = run_setup(&home, false, false, &[SetupClient::Cursor]);
        assert_eq!(
            outcomes,
            vec![(SetupClient::Cursor, SetupOutcome::Written)],
            "{report}"
        );
        let written = read_json(&file);
        assert_eq!(written["other"]["command"], "/bin/other");
        assert_eq!(written["top"], true);
        assert_eq!(
            written["mcpServers"]["binscout"],
            json!({"command": "/opt/binscout-mcp"})
        );
        assert_eq!(
            std::fs::read(home.join(".cursor/mcp.json.binscout-backup")).expect("backup"),
            original
        );

        let after_first = std::fs::read(&file).expect("config");
        let (outcomes, report) = run_setup(&home, false, false, &[SetupClient::Cursor]);
        assert_eq!(
            outcomes,
            vec![(SetupClient::Cursor, SetupOutcome::Unchanged)],
            "{report}"
        );
        assert_eq!(std::fs::read(&file).expect("config"), after_first);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn print_writes_nothing_and_force_gates_replace() {
        let home = scratch("print");
        let file = home.join(".cursor/mcp.json");
        std::fs::create_dir_all(file.parent().expect("parent")).expect("cursor dir");
        let original = br#"{"mcpServers": {"binscout": {"command": "/old/binscout-mcp"}, "other": {"command": "/bin/other"}}}"#;
        std::fs::write(&file, original).expect("seed");

        let (outcomes, report) = run_setup(&home, true, true, &[SetupClient::Cursor]);
        assert_eq!(outcomes[0].1, SetupOutcome::WouldWrite, "{report}");
        assert!(
            report.contains("\"command\": \"/opt/binscout-mcp\""),
            "{report}"
        );
        assert_eq!(std::fs::read(&file).expect("config"), original);
        assert!(!home.join(".cursor/mcp.json.binscout-backup").exists());

        let (outcomes, report) = run_setup(&home, false, false, &[SetupClient::Cursor]);
        assert_eq!(outcomes[0].1, SetupOutcome::Kept, "{report}");
        assert_eq!(std::fs::read(&file).expect("config"), original);

        let (outcomes, report) = run_setup(&home, false, true, &[SetupClient::Cursor]);
        assert_eq!(outcomes[0].1, SetupOutcome::Written, "{report}");
        let forced = read_json(&file);
        assert_eq!(
            forced["mcpServers"]["binscout"]["command"],
            "/opt/binscout-mcp"
        );
        assert_eq!(forced["mcpServers"]["other"]["command"], "/bin/other");
        assert_eq!(
            std::fs::read(home.join(".cursor/mcp.json.binscout-backup")).expect("backup"),
            original
        );
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn no_detected_clients_reports_and_writes_nothing() {
        let home = scratch("none");
        let (outcomes, report) = run_setup(&home, false, false, &[]);
        assert!(outcomes.is_empty(), "{report}");
        assert!(
            report.contains("No supported MCP client configuration"),
            "{report}"
        );
        assert!(report.contains("\"binscout\""), "{report}");
        assert_eq!(std::fs::read_dir(&home).expect("home").count(), 0);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn invalid_json_is_left_untouched() {
        let home = scratch("invalid");
        let file = home.join(".cursor/mcp.json");
        std::fs::create_dir_all(file.parent().expect("parent")).expect("cursor dir");
        std::fs::write(&file, b"{ not json").expect("seed");
        let (outcomes, report) = run_setup(&home, false, true, &[SetupClient::Cursor]);
        assert!(outcomes[0].1.is_failure(), "{report}");
        assert_eq!(std::fs::read(&file).expect("config"), b"{ not json");
        assert!(!home.join(".cursor/mcp.json.binscout-backup").exists());
        std::fs::remove_dir_all(&home).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_config_dir_escaping_home_is_refused() {
        let home = scratch("link-home");
        let outside = scratch("link-outside");
        std::fs::create_dir_all(outside.join(".cursor")).expect("outside cursor");
        std::os::unix::fs::symlink(outside.join(".cursor"), home.join(".cursor")).expect("symlink");
        let (outcomes, report) = run_setup(&home, false, false, &[SetupClient::Cursor]);
        assert!(outcomes[0].1.is_failure(), "{report}");
        assert!(!outside.join(".cursor/mcp.json").exists(), "{report}");
        std::fs::remove_dir_all(&home).ok();
        std::fs::remove_dir_all(&outside).ok();
    }
}
