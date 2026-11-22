//! `nv-stx-helper`: the path-activated privileged oneshot helper (SEAM-19 §3.2), a second bin target of the
//! `nv-stx-agent` package.
//!
//! The linked artifact may use only runtime, config, package, types, errors and, since SEAM-01 0.48, journal (SEAM-01
//! §3.6, INV-WS-09, INV-WS-61). Since SEAM-01 0.60 it also uses `rustix` `fs`, for `prepare`'s read-only walker only
//! (§3.14; since q121 also `pool-readahead`'s mountinfo and sysfs reads and its one `read_ahead_kb` write per pool
//! disk), and `nv-stx-net`'s `proc_ids` for `prepare`'s effective uid (SEAM-13 INV-ID-58). Since S1.18 (#224) it also
//! links `nv-stx-telemetry`, for the agent's `nvstx.log.v1` subscriber ([`log_sink`], SEAM-18 §3.4): every helper
//! `tracing` event becomes one line on stderr, which journald files under the unit (before, no subscriber was
//! installed and every event was dropped). It takes no free-form argument; the argv is matched before any file is
//! read:
//!
//! | argv | action | exit |
//! |---|---|---|
//! | `--version` | the build report `xtask dist` relies on | 0 |
//! | `prepare` | SEAM-19 §3.6 "`prepare` rules" | 0, 70 (transient) or 78 (refused) |
//! | `core-update --queue /run/nv-stx/updater/queue` | the core updater's install step ([`core_update`]); that queue only | 0, 70 (transient) or 78 (refused) |
//! | `drain-queue --queue /run/nv-stx/helper/queue` | SEAM-19 §3.6 queue protocol, verbs `unit_control` (`unit_control.rs`), `install_release` and `activate_generation` (`install.rs`, S1.7), `install_unit` (`preset_dropin.rs`, S1.4 (a)), `withdraw_release` (`withdraw.rs`, SEAM-19 ruling of 20 November 2026), `install_webhook_file` (`webhook_install.rs`, CP-001 / S4.23 T2 (b) P1) | 0, 70 (transient) or 78 (refused) |
//! | `pool-readahead` | the storage unit's `ExecStartPre=-+`: the pool disks' `read_ahead_kb` (`pool_readahead.rs`, q121) | 0, 70 (failed) or 78 (refused) |
//! | `dev-dump <cp_…>` | the dump writer of `nvstx-dev-dump@<capture>.service` (`dev_dump.rs`, S2.11 slice 2): reads only `/run/nv-stx/helper/dev-dump/<capture>.json`; the capture ID in its canonical text, nothing else | 0, 70 (transient) or 78 (refused) |
//! | `dev-profile <cp_…>` | the profile writer of `nvstx-dev-profile@<capture>.service` (`dev_dump.rs`, S2.11 slice 3): reads only the same request file, which must carry a profile spec, then runs `perf record`; the capture ID in its canonical text, nothing else | 0, 70 (transient) or 78 (refused) |
//! | anything else, including no argument, `prepare <anything>`, `pool-readahead <anything>`, either queue verb with another queue path, `dev-dump` or `dev-profile` without one canonical capture ID, or any extra word | usage | 64 |
//!
//! The drain-queue verbs `dev_dump` and `dev_profile` (`dev_dump.rs`) ask for a development dump or profile in
//! development mode only.
#![forbid(unsafe_code)]

mod accounts;
mod core_update;
mod dev_dump;
mod exec_start;
mod fsview;
mod install;
// S1.18 (#224): the agent's nvstx.log.v1 subscriber, the one copy (no fork), with `svc` `helper` (SEAM-18 owner ruling,
// 15 November 2026). The helper never calls `attach`, so its lines stay on stderr (journald files them under the
// helper's unit, or under the agent's for `prepare`); INFO and fixed, as the agent's: the helper reads no environment
// variable for logging
#[allow(dead_code)]
#[path = "../../log_sink.rs"]
mod log_sink;
mod pool_readahead;
mod prepare;
mod preset_dropin;
mod queue;
mod release;
// S4.23 T2 P3: storage's role unit and worker-unit plumbing, compiled, which InstallRelease installs
mod role_files;
#[cfg(test)]
mod tests;
mod unit_control;
// CP-001 / S4.23 T2 (b) P1: install_webhook_file, bound to the host-journal type 0x0045 record
mod webhook_install;
mod withdraw;

use std::ffi::{OsStr, OsString};
use std::process::ExitCode;

use nv_stx_config::core_update::UPDATER_QUEUE_DIR;
use nv_stx_config::helper::HELPER_QUEUE_DIR;
use nv_stx_types::id::CaptureId;

/// sysexits `EX_USAGE`: the argv is wrong, decided before any file is read; never restarted (SEAM-19 INV-DEP-30).
pub(crate) const EX_USAGE: u8 = 64;

/// sysexits `EX_SOFTWARE`: a `prepare` failure of the `transient` class, which a restart can clear.
pub(crate) const EX_SOFTWARE: u8 = 70;

/// sysexits `EX_CONFIG`: a `prepare` refusal of the `refused` class, which only an operator fixes; never restarted.
pub(crate) const EX_CONFIG: u8 = 78;

/// What the argv asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    Version,
    Prepare,
    CoreUpdate,
    DrainQueue,
    PoolReadahead,
    /// The dump writer of one capture (S2.11 slice 2).
    DevDump(CaptureId),
    /// The profile writer of one capture (S2.11 slice 3).
    DevProfile(CaptureId),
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
        // XO ruling (ii): no flag and no other queue, so nothing on the argv can skip or redirect the check
        [v, q, p] if is(v, "core-update") && is(q, "--queue") && is(p, UPDATER_QUEUE_DIR) => {
            Verb::CoreUpdate
        }
        // the queue is fixed: no path can be handed to a root process (§3.6 helper rules)
        [v, q, p] if is(v, "drain-queue") && is(q, "--queue") && is(p, HELPER_QUEUE_DIR) => {
            Verb::DrainQueue
        }
        // q121: no argument, so no path or value reaches a root process; the disks come from storage's config only
        [v] if is(v, "pool-readahead") => Verb::PoolReadahead,
        // S2.11 slice 2: one capture ID in its canonical text (never a path); the writer derives its one file from it
        [v, c] if is(v, "dev-dump") => canonical(c).map_or(Verb::Usage, Verb::DevDump),
        // S2.11 slice 3: the same rule for the profile writer
        [v, c] if is(v, "dev-profile") => canonical(c).map_or(Verb::Usage, Verb::DevProfile),
        _ => Verb::Usage,
    }
}

/// A capture ID in its canonical text, never a path.
fn canonical(c: &OsStr) -> Option<CaptureId> {
    c.to_str()
        .and_then(|t| t.parse::<CaptureId>().ok().filter(|id| id.to_string() == t))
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
        "usage: nv-stx-helper --version | prepare | core-update --queue {UPDATER_QUEUE_DIR} | drain-queue --queue {HELPER_QUEUE_DIR} | pool-readahead | dev-dump <cp_…> | dev-profile <cp_…>"
    );
}

/// The real actions of the verbs that run one.
pub(crate) struct Actions<P, C, D, R, W> {
    pub(crate) prepare: P,
    pub(crate) core_update: C,
    pub(crate) drain: D,
    pub(crate) readahead: R,
    pub(crate) dump: W,
}

/// Runs the verb; the [`Actions`] are the actions for their verbs (the real ones in production, counters in tests).
pub(crate) fn dispatch<P, C, D, R, W>(args: &[OsString], a: Actions<P, C, D, R, W>) -> u8
where
    P: FnOnce() -> u8,
    C: FnOnce() -> u8,
    D: FnOnce() -> u8,
    R: FnOnce() -> u8,
    W: FnOnce(dev_dump::Writer, CaptureId) -> u8,
{
    match parse_argv(args) {
        Verb::Version => {
            print_version();
            0
        }
        Verb::Prepare => (a.prepare)(),
        Verb::CoreUpdate => (a.core_update)(),
        Verb::DrainQueue => (a.drain)(),
        Verb::PoolReadahead => (a.readahead)(),
        Verb::DevDump(capture) => (a.dump)(dev_dump::Writer::Dump, capture),
        Verb::DevProfile(capture) => (a.dump)(dev_dump::Writer::Profile, capture),
        Verb::Usage => {
            print_usage();
            EX_USAGE
        }
    }
}

fn main() -> ExitCode {
    // installed before any verb runs, so no event of any verb is dropped (SEAM-18 §3.4)
    log_sink::install_as("helper");
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    ExitCode::from(dispatch(
        &args,
        Actions {
            prepare: prepare::run_system,
            core_update: core_update::run_system,
            drain: unit_control::run_system,
            readahead: pool_readahead::run_system,
            dump: dev_dump::run_system,
        },
    ))
}
