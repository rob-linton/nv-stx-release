//! `nv-stx-pdk-mcp`: thin MCP adapter for Claude Code over the same management API as `nv-stxctl` (WP-D1-15; PDE §4
//! L72, L74; MVP §20 L1534).
//!
//! It serves MCP over stdio (JSON-RPC 2.0, one message per line; logs to stderr only) with 39 tools, 24 read-only and
//! fifteen that write on the PDK console's `/dev/v1`: three create, start and stop a development session, eight add or
//! update a record in one, two arm and disarm a fault on a session's card, and two reset and reseed the session's
//! workspace on its cards, dropping the session's faults there ([`tools`]). Each runs one `nv-stxctl` verb as a child
//! per call ([`child`]). That
//! gives CLI/MCP parity by construction: the same verb, the same profile and token store, and the CLI's own exit code
//! mapped through one table to the SEAM-20 kinds it stands for (per SEAM-20 §3.26, [`exit`]). The adapter holds no
//! password or token, and the child's output reaches the model only inside an untrusted-data wrapper whose start and
//! end lines carry a per-call OS nonce (per SEAM-18 INV-TEL-37, [`protocol`]).
//!
//! Slice 2 serves calls concurrently (at most 8 in flight; `ping`, `initialize` and `tools/list` never wait behind a
//! call) and honours MCP `notifications/cancelled`: the call's whole child process group is killed and the call is
//! never answered. EOF on stdin lets the calls already received finish and answer (for at most `--eof-drain` seconds,
//! default 30; a call still running then is cancelled, unanswered, and counted on stderr) and exits 0.
//!
//! Usage: `nv-stx-pdk-mcp [--nv-stxctl <path>] [--timeout <seconds>] [--eof-drain <seconds>]`. The program is `--nv-stxctl`, else
//! `NV_STX_CTL`, else `nv-stxctl` on `PATH`.
#![forbid(unsafe_code)]

mod child;
mod exit;
mod protocol;
mod tools;

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

/// The default deadline of one tool call, before a `wait_s` is added.
const DEFAULT_TIMEOUT_S: u64 = 60;
/// The longest `--timeout`.
const MAX_TIMEOUT_S: u64 = 600;
/// The longest `--eof-drain`.
const MAX_EOF_DRAIN_S: u64 = 600;

const USAGE: &str = "usage: nv-stx-pdk-mcp [--nv-stxctl <path>] [--timeout <seconds 1..=600>] \
                     [--eof-drain <seconds 0..=600>]\n       \
                     speaks MCP (JSON-RPC 2.0, one message per line) on stdin/stdout; the nv-stxctl program is \
                     --nv-stxctl, else $NV_STX_CTL, else nv-stxctl on PATH";

/// The parsed command line.
#[derive(Debug, PartialEq, Eq)]
struct Args {
    program: Option<OsString>,
    timeout: Duration,
    /// How long EOF on stdin waits for the calls already received.
    eof_drain: Duration,
}

/// Parses the command line (after the program name).
///
/// # Errors
/// A usage message.
fn parse_args(argv: &[OsString]) -> Result<Option<Args>, String> {
    let mut a = Args {
        program: None,
        timeout: Duration::from_secs(DEFAULT_TIMEOUT_S),
        eof_drain: protocol::EOF_DRAIN,
    };
    let (mut seen_prog, mut seen_timeout, mut seen_drain) = (false, false, false);
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        match arg.to_str() {
            Some("--help" | "-h") => return Ok(None),
            Some("--nv-stxctl") => {
                let v = it
                    .next()
                    .filter(|v| !v.is_empty())
                    .ok_or("--nv-stxctl needs a path")?;
                if std::mem::replace(&mut seen_prog, true) {
                    return Err("--nv-stxctl given twice".to_owned());
                }
                a.program = Some(v.clone());
            }
            Some("--timeout") => {
                let n = it
                    .next()
                    .and_then(|v| v.to_str())
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|n| (1..=MAX_TIMEOUT_S).contains(n))
                    .ok_or("--timeout needs whole seconds from 1 to 600")?;
                if std::mem::replace(&mut seen_timeout, true) {
                    return Err("--timeout given twice".to_owned());
                }
                a.timeout = Duration::from_secs(n);
            }
            Some("--eof-drain") => {
                let n = it
                    .next()
                    .and_then(|v| v.to_str())
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|n| *n <= MAX_EOF_DRAIN_S)
                    .ok_or("--eof-drain needs whole seconds from 0 to 600")?;
                if std::mem::replace(&mut seen_drain, true) {
                    return Err("--eof-drain given twice".to_owned());
                }
                a.eof_drain = Duration::from_secs(n);
            }
            _ => return Err("unknown argument".to_owned()),
        }
    }
    Ok(Some(a))
}

fn main() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut stderr = std::io::stderr().lock();
    let args = match parse_args(&argv) {
        Ok(Some(a)) => a,
        Ok(None) => {
            let _ = writeln!(stderr, "{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            let _ = writeln!(stderr, "nv-stx-pdk-mcp: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let program = args
        .program
        .or_else(|| std::env::var_os("NV_STX_CTL").filter(|v| !v.is_empty()))
        .unwrap_or_else(|| "nv-stxctl".into());
    let env = child::KEPT_ENV
        .iter()
        .filter_map(|k| std::env::var_os(k).map(|v| ((*k).to_owned(), v)))
        .collect();
    let cfg = child::ChildConfig {
        program,
        timeout: args.timeout,
        env,
    };
    let mut stdin = std::io::stdin().lock();
    // `Stdout`, not a lock: workers write responses from their own threads, through the server's one writer lock
    match protocol::serve(&mut stdin, std::io::stdout(), &cfg, args.eof_drain) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(n) => {
            let _ = writeln!(
                stderr,
                "nv-stx-pdk-mcp: stdin closed; {n} call(s) still running after the {}s drain were cancelled, unanswered",
                args.eof_drain.as_secs()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = writeln!(stderr, "nv-stx-pdk-mcp: stdio failed: {}", e.kind());
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn arguments_parse_and_refuse() {
        assert_eq!(
            parse_args(&[]).unwrap(),
            Some(Args {
                program: None,
                timeout: Duration::from_secs(60),
                eof_drain: Duration::from_secs(30)
            })
        );
        assert_eq!(
            parse_args(&os(&["--nv-stxctl", "/opt/x", "--timeout", "5"])).unwrap(),
            Some(Args {
                program: Some("/opt/x".into()),
                timeout: Duration::from_secs(5),
                eof_drain: Duration::from_secs(30)
            })
        );
        assert_eq!(
            parse_args(&os(&["--eof-drain", "0"]))
                .unwrap()
                .map(|a| a.eof_drain),
            Some(Duration::ZERO)
        );
        assert_eq!(
            parse_args(&os(&["--eof-drain", "600"]))
                .unwrap()
                .map(|a| a.eof_drain),
            Some(Duration::from_secs(600))
        );
        assert_eq!(parse_args(&os(&["--help"])).unwrap(), None);
        for bad in [
            &["--timeout", "0"][..],
            &["--timeout", "601"],
            &["--timeout", "x"],
            &["--timeout"],
            &["--nv-stxctl"],
            &["--nv-stxctl", ""],
            &["--nv-stxctl", "a", "--nv-stxctl", "b"],
            &["--other"],
            &["--eof-drain", "601"],
            &["--eof-drain", "-1"],
            &["--eof-drain"],
            &["--eof-drain", "1", "--eof-drain", "2"],
        ] {
            assert!(parse_args(&os(bad)).is_err(), "{bad:?}");
        }
    }
}
