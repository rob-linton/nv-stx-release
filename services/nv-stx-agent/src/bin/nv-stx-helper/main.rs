//! `nv-stx-helper`: the path-activated privileged oneshot helper (SEAM-19 §3.2), a second bin target of the
//! `nv-stx-agent` package.
//!
//! The linked artifact may use only runtime, config, package, types, errors and, since SEAM-01 0.48, journal (SEAM-01
//! §3.6, INV-WS-09, INV-WS-61). Since SEAM-01 0.60 it also uses `rustix` `fs`, for `prepare`'s read-only walker only
//! (§3.14), and `nv-stx-net`'s `proc_ids` for `prepare`'s effective uid (SEAM-13 INV-ID-58). It takes no free-form
//! argument; the argv is matched before any file is read:
//!
//! | argv | action | exit |
//! |---|---|---|
//! | `--version` | the build report `xtask dist` relies on | 0 |
//! | `prepare` | SEAM-19 §3.6 "`prepare` rules" | 0, 70 (transient) or 78 (refused) |
//! | `drain-queue --queue /run/nv-stx/helper/queue` | SEAM-19 §3.6 queue protocol, verb `unit_control` (`unit_control.rs`) and the development-only debugger verbs (`debugger.rs`) | 0, 70 (transient) or 78 (refused) |
//! | `core-update --queue <p>` | not implemented on this branch | 69 |
//! | anything else, including no argument, `prepare <anything>` or another queue path | usage | 64 |
#![forbid(unsafe_code)]

mod accounts;
mod debugger;
mod fsview;
mod journal_read;
mod prepare;
mod queue;
mod release;
#[cfg(test)]
mod tests;
mod unit_control;

use std::ffi::{OsStr, OsString};
use std::process::ExitCode;

/// sysexits `EX_USAGE`: the argv is wrong, decided before any file is read; never restarted (SEAM-19 INV-DEP-30).
pub(crate) const EX_USAGE: u8 = 64;

/// sysexits `EX_UNAVAILABLE`: a verb whose WP has not landed; never restarted (SEAM-19 INV-DEP-30).
pub(crate) const EX_UNAVAILABLE: u8 = 69;

/// sysexits `EX_SOFTWARE`: a `prepare` failure of the `transient` class, which a restart can clear.
pub(crate) const EX_SOFTWARE: u8 = 70;

/// sysexits `EX_CONFIG`: a `prepare` refusal of the `refused` class, which only an operator fixes; never restarted.
pub(crate) const EX_CONFIG: u8 = 78;

/// What the argv asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    Version,
    Prepare,
    DrainQueue,
    Unavailable,
    Usage,
}

/// Matches the argv (without the program name). Pure: it reads no file and no environment variable.
pub(crate) fn parse_argv(args: &[OsString]) -> Verb {
    let words: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let is = |w: &OsStr, s: &str| w == OsStr::new(s);
    match words[..] {
        [v] if is(v, "--version") => Verb::Version,
        // INV-DEP-66 prepare: prepare takes no argument, so no path or root can be handed to a root process
        [v] if is(v, "prepare") => Verb::Prepare,
        // the queue is fixed: no path can be handed to a root process (§3.6 helper rules)
        [v, q, p]
            if is(v, "drain-queue")
                && is(q, "--queue")
                && is(p, nv_stx_config::helper::HELPER_QUEUE_DIR) =>
        {
            Verb::DrainQueue
        }
        [v, q, _] if is(v, "core-update") && is(q, "--queue") => Verb::Unavailable,
        _ => Verb::Usage,
    }
}

#[allow(
    clippy::print_stdout,
    reason = "the --version contract is a stdout report"
)]
fn print_version() {
    println!("nv-stx-helper {}", env!("CARGO_PKG_VERSION"));
    println!(
        "source_revision={}",
        option_env!("NV_STX_SOURCE_REVISION").unwrap_or("unknown")
    );
}

#[allow(
    clippy::print_stderr,
    reason = "the usage line; nothing else is read or run"
)]
fn print_usage() {
    eprintln!(
        "usage: nv-stx-helper --version | prepare | drain-queue --queue /run/nv-stx/helper/queue"
    );
}

/// Runs the verb; `prepare` and `drain` are the actions for `Verb::Prepare` and `Verb::DrainQueue` (the real ones in
/// production, counters in tests).
pub(crate) fn dispatch(
    args: &[OsString],
    prepare: impl FnOnce() -> u8,
    drain: impl FnOnce() -> u8,
) -> u8 {
    match parse_argv(args) {
        Verb::Version => {
            print_version();
            0
        }
        Verb::Prepare => prepare(),
        Verb::DrainQueue => drain(),
        Verb::Unavailable => EX_UNAVAILABLE,
        Verb::Usage => {
            print_usage();
            EX_USAGE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    ExitCode::from(dispatch(
        &args,
        prepare::run_system,
        unit_control::run_system,
    ))
}
