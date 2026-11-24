//! `exd015-probe`: the EX-D0-15 generic workload and induced-down probe (WP-D0-03 tasks 2-3; S1.3, lane nv-stx). Test
//! tooling run under `card-guard` by the WP-D0-03 runner (`nv-stx-scenarios run-host`), never a product binary.
//!
//! - `exd015-probe guard [--double accept-all]` runs one paired check on one fixture, the embedded
//!   `node-bootstrap.toml`, through the agent's own node.toml parser (`nv_stx_config::bootstrap::NodeBootstrap::parse`):
//!   - the positive: the fixture as written must be accepted; it prints `exd015-accepted p-fixture-parsed
//!     sha256=<fixture sha256>`, which the plan's `stdout-contains` assertion pins;
//!   - the negative, on the same fixture: the fixture with one unregistered key prepended (a known-invalid input) must
//!     be refused, and the refusal's registered SEAM-20 name is reported in the runner's form, `nvstx-guard
//!     n-unknown-key-refused <CODE>` (expected `DEP_CONFIG_UNKNOWN_KEY`); an acceptance is `nvstx-accepted
//!     n-unknown-key-refused`, and a refusal with no registered code prints no report (the runner then has no guard
//!     to compare: NO DATA, never a pass).
//!
//!   `--double accept-all` is the falsification step (WP-D0-03 task 3, "a seeded broken double"): the parser is
//!   replaced by a double that accepts every input, so the negative reports `nvstx-accepted` and the run must come out
//!   `ProductFailure` (the runner detecting the broken guard), never `Pass`.
//! - `exd015-probe ready --socket <path>` is the induced-down health probe: exit 0 only when a Unix socket accepts a
//!   connection at `path`, else exit 1. The NO DATA plan points it at a path inside the kit's directory that the kit
//!   never creates, so the pre-run probe is deterministically unhealthy and the runner never starts the workload.
//!
//! The exit code of `guard` is 0 whenever it ran: the outcome is the runner's, judged from the lines above.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use nv_stx_config::bootstrap::NodeBootstrap;
use nv_stx_errors::ErrorCode;
use sha2::{Digest, Sha256};
use std::process::ExitCode;

/// The one fixture of the paired check, embedded so the bytes the run parsed are the committed bytes.
const FIXTURE: &str = include_str!("node-bootstrap.toml");
/// The positive assertion's ID (a `stdout-contains` in the plan).
const POSITIVE: &str = "p-fixture-parsed";
/// The negative assertion's ID (a `refused` in the plan).
const NEGATIVE: &str = "n-unknown-key-refused";
/// The one line that makes the fixture known-invalid: a key no node.toml declaration names.
const SEEDED_KEY: &str = "exd015_seeded_unknown_key = true\n";

/// A node.toml check: `Ok` when accepted, `Err(code)` when refused (the registered SEAM-20 code, if the refusal has
/// one).
type Check = fn(&str) -> Result<(), Option<ErrorCode>>;

/// The product parser the agent uses for `node.toml`.
fn honest(text: &str) -> Result<(), Option<ErrorCode>> {
    NodeBootstrap::parse(text).map(|_| ()).map_err(|e| e.code())
}

/// The seeded broken double: accepts every input.
fn accept_all(_text: &str) -> Result<(), Option<ErrorCode>> {
    Ok(())
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// The `guard` subcommand's stdout for `check` (no I/O, so the tests read exactly what a run prints).
fn guard_report(check: Check, mode: &str) -> String {
    let sha = sha256_hex(FIXTURE.as_bytes());
    let mut out = format!(
        "exd015-mode {mode}\nexd015-fixture node-bootstrap.toml sha256={sha} bytes={}\n",
        FIXTURE.len()
    );
    match check(FIXTURE) {
        Ok(()) => out.push_str(&format!("exd015-accepted {POSITIVE} sha256={sha}\n")),
        Err(code) => out.push_str(&format!(
            "exd015-refused {POSITIVE} {}\n",
            code.and_then(ErrorCode::name)
                .unwrap_or("no-registered-code")
        )),
    }
    let invalid = format!("{SEEDED_KEY}{FIXTURE}");
    match check(&invalid) {
        Ok(()) => out.push_str(&format!("nvstx-accepted {NEGATIVE}\n")),
        Err(Some(code)) => match code.name() {
            Some(name) => out.push_str(&format!("nvstx-guard {NEGATIVE} {name}\n")),
            None => out.push_str(&format!("exd015-unnamed-code {NEGATIVE}\n")),
        },
        Err(None) => out.push_str(&format!("exd015-no-registered-code {NEGATIVE}\n")),
    }
    out.push_str("exd015-done\n");
    out
}

/// `ready --socket <path>`: whether a Unix socket accepts a connection there, and why not.
fn ready(path: &str) -> Result<(), String> {
    std::os::unix::net::UnixStream::connect(path)
        .map(|_| ())
        .map_err(|e| format!("no listener at the probed socket: {:?}", e.kind()))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["guard"] => {
            print!("{}", guard_report(honest, "honest"));
            ExitCode::SUCCESS
        }
        ["guard", "--double", "accept-all"] => {
            print!("{}", guard_report(accept_all, "broken-double-accept-all"));
            ExitCode::SUCCESS
        }
        ["ready", "--socket", path] => match ready(path) {
            Ok(()) => {
                println!("exd015-ready connected");
                ExitCode::SUCCESS
            }
            Err(why) => {
                eprintln!("exd015-ready not ready: {why}");
                ExitCode::from(1)
            }
        },
        _ => {
            eprintln!(
                "usage: exd015-probe guard [--double accept-all] | exd015-probe ready --socket <path>"
            );
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // tests (SEAM-01 §3.11)
    use super::*;
    use nv_stx_testkit::evidence::OBSERVED_ACCEPTED;
    use nv_stx_testkit::runner::{expected_guard_error, observed_guard};

    /// The fixture is sound: the product parser accepts it, so a refusal of the negative is the seeded key's.
    #[test]
    fn the_fixture_is_accepted_and_the_seeded_key_alone_is_refused() {
        assert!(honest(FIXTURE).is_ok());
        let e = honest(&format!("{SEEDED_KEY}{FIXTURE}")).unwrap_err();
        assert_eq!(e.and_then(ErrorCode::name), Some("DEP_CONFIG_UNKNOWN_KEY"));
        // the expected guard is a registered, active SEAM-20 code (the runner's own plan check)
        assert_eq!(expected_guard_error("DEP_CONFIG_UNKNOWN_KEY"), None);
    }

    /// PRESERVE: the honest run reports the registered refusal and the positive, read by the runner's own parser.
    #[test]
    fn the_honest_report_proves_the_guard() {
        let out = guard_report(honest, "honest");
        assert_eq!(
            observed_guard(&out, NEGATIVE).as_deref(),
            Some("DEP_CONFIG_UNKNOWN_KEY")
        );
        let sha = sha256_hex(FIXTURE.as_bytes());
        assert!(out.contains(&format!("exd015-accepted {POSITIVE} sha256={sha}\n")));
        assert!(out.ends_with("exd015-done\n"));
    }

    /// DENY (the falsification): the seeded broken double makes the runner observe the forbidden input ACCEPTED.
    #[test]
    fn the_broken_double_reports_the_negative_accepted() {
        let out = guard_report(accept_all, "broken-double-accept-all");
        assert_eq!(
            observed_guard(&out, NEGATIVE).as_deref(),
            Some(OBSERVED_ACCEPTED)
        );
        // the positive still holds, so the failure is the negative's alone
        assert!(out.contains(&format!("exd015-accepted {POSITIVE} ")));
    }

    /// A refusal without a registered code gives the runner no guard line at all (NO DATA, never a pass).
    #[test]
    fn a_refusal_without_a_code_reports_no_guard() {
        fn refuse_uncoded(_: &str) -> Result<(), Option<ErrorCode>> {
            Err(None)
        }
        let out = guard_report(refuse_uncoded, "test");
        assert_eq!(observed_guard(&out, NEGATIVE), None);
    }

    /// The induced-down probe: DENY with no listener, ALLOW with one.
    #[test]
    fn ready_needs_a_listener() {
        let dir = std::env::temp_dir().join(format!("exd015-ready-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("agent.sock");
        let s = sock.to_str().unwrap();
        assert!(ready(s).is_err(), "no socket file");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert!(ready(s).is_ok(), "a listening socket");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
