//! `nv-stx-kms`: nv-stx-kms service binary; first-party edges per SEAM-01 §3.6.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements
//! the seams in `seams-consumed`).
//!
//! Subcommands (WP-D3-14 slice 1 PR-B): `serve`, the colocated development KMS answering `AcquireLease` on
//! `kms.local` ([`serve`]); decision only, over a stand-in state ([`dev_state`]). With no subcommand it exits 0, as
//! the skeleton did.
#![forbid(unsafe_code)]

use std::process::ExitCode;

mod dev_state;
mod serve;
mod session;
#[cfg(test)]
mod tests;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => ExitCode::SUCCESS,
        Some("serve") => serve::serve_main(args.get(1..).unwrap_or_default()),
        Some(other) => {
            tracing::error!(
                subcommand = other,
                "nv-stx-kms: unknown subcommand (expected `serve`)"
            );
            ExitCode::from(nv_stx_runtime::exit::USAGE)
        }
    }
}
