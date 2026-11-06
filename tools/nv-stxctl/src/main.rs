//! `nv-stxctl`: nv-stxctl management CLI (core-only package and workstation).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! WP-D0-05 PR-1 adds the remote `--endpoint <https-url> --ca-file <path> health show` (SEAM-17 §3.24.1), pinned by
//! the node's `MK` certificate (SEAM-13 `mgmt-tls-v1`); every other command is a usage error until the generated
//! client arrives with WP-D0-06.
#![forbid(unsafe_code)]

mod remote;

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // A non-UTF-8 argument is a usage error, never a panic (std::env::args would panic).
    let argv: Option<Vec<&str>> = args.iter().map(|a| a.to_str()).collect();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    let parsed = argv
        .as_deref()
        .ok_or_else(|| "an argument is not UTF-8".to_owned())
        .and_then(remote::parse_argv);
    match parsed {
        Ok(cmd) => ExitCode::from(remote::run(&cmd, &mut stdout, &mut stderr)),
        Err(e) => {
            let _ = writeln!(stderr, "nv-stxctl: {e}\n{}", remote::USAGE);
            ExitCode::from(remote::EXIT_USAGE)
        }
    }
}
