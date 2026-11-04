//! `nv-stxctl`: nv-stxctl management CLI (core-only package and workstation).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! WP-D0-04 task 4 adds the local, offline `core enable|disable` (SEAM-19 §3.16, SEAM-17 §3.24.2); every other
//! command is a usage error until the global grammar (SEAM-17 §3.24.1) arrives with WP-D0-06.
#![forbid(unsafe_code)]

mod core;
mod sys;

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // A non-UTF-8 argument is a usage error, never a panic (std::env::args would panic).
    let argv: Option<Vec<&str>> = args.iter().map(|a| a.to_str()).collect();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    let Some(verb) = argv.as_deref().and_then(crate::core::parse_argv) else {
        let _ = writeln!(stderr, "usage: nv-stxctl core enable|disable");
        return ExitCode::from(crate::core::usage_exit());
    };
    let root = sys::Root::system();
    let proc_ = sys::HostProc::new(&root);
    let mut systemd = sys::HostSystemd;
    ExitCode::from(crate::core::run(
        verb,
        &root,
        &mut systemd,
        &proc_,
        &mut stdout,
        &mut stderr,
    ))
}
