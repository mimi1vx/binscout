//! binscout-mcp: MCP server over stdio (M6), plus `setup` registration.

use anyhow::{Result, bail};
use binscout::mcp::setup::{SetupEnvironment, USAGE, parse_args, run};
use rmcp::ServiceExt;
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::transport::io::stdio;

/// Inbound stdio line cap: rmcp drops longer lines without a response, so
/// this must sit above the largest line the handler still answers with a
/// proper error — a maxed-out `annotations_import` document plus its
/// JSON-RPC envelope.
const MAX_LINE_BYTES: usize = binscout::project::annotations::MAX_TRANSFER_BYTES + 1024 * 1024;

/// Print usage without panicking on a closed stdout pipe: `println!`
/// panics with exit 101 on EPIPE, but a gone consumer asking for help
/// is a quiet exit 0 (mirrors the CLI's `emit` in src/cli.rs,
/// rsdbg-zvm.11). Write errors are ignored rather than reported: the
/// help text has nowhere to go either way.
fn print_usage() {
    use std::io::Write as _;
    let _ = writeln!(std::io::stdout().lock(), "{USAGE}");
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if args.first().map(String::as_str) == Some("--help")
        || args.first().map(String::as_str) == Some("-h")
    {
        print_usage();
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("setup") {
        // Setup is plain text on stdout (not the MCP/JSON protocol):
        // per-client failures print in the report and exit nonzero via
        // anyhow, matching this binary's existing startup-error style.
        if args[1..].iter().any(|arg| arg == "--help" || arg == "-h") {
            print_usage();
            return Ok(());
        }
        let parsed = parse_args(&args[1..])?;
        let env = SetupEnvironment::from_env()?;
        let outcomes = run(&parsed, &env, &mut std::io::stdout())?;
        if outcomes.iter().any(|(_, outcome)| outcome.is_failure()) {
            bail!("setup failed for at least one client (see report above)");
        }
        return Ok(());
    }
    if !args.is_empty() {
        bail!("unknown argument(s): {}\n{USAGE}", args.join(" "));
    }
    let (stdin, stdout) = stdio();
    let transport =
        AsyncRwTransport::new_server(stdin, stdout).with_max_line_length(MAX_LINE_BYTES);
    let service = binscout::mcp::BinscoutMcp::new().serve(transport).await?;
    service.waiting().await?;
    Ok(())
}
