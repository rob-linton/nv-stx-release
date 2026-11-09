//! `nv-stx-kms`: nv-stx-kms service binary; first-party edges per SEAM-01 §3.6.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements
//! the seams in `seams-consumed`).
//!
//! Subcommands:
//! - WP-D3-14 slice 1 PR-B: `serve`, the colocated development KMS answering `AcquireLease` on `kms.local`
//!   ([`serve`]); decision only, over a stand-in state ([`dev_state`]).
//! - S4.14 / WP-D3-14 task 7, slice 1: `backup verify --in BUNDLE --ausk-public PUBKEY` checks a `KmsBackupBundle v1`
//!   off card with the pinned AuSK public key only (SEAM-22 §3.21; module [`backup_cli`]).
//!
//! With no subcommand it exits 0, as the skeleton did.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::process::ExitCode;

mod backup_cli;
mod dev_state;
mod serve;
mod session;
#[cfg(test)]
mod tests;

fn main() -> ExitCode {
    // `backup` reads its paths as OS strings, so it is dispatched before the UTF-8 argument list is built
    let args_os: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Some(code) = backup_cli::dispatch(&args_os) {
        return ExitCode::from(code);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => ExitCode::SUCCESS,
        Some("serve") => serve::serve_main(args.get(1..).unwrap_or_default()),
        Some(other) => {
            tracing::error!(
                subcommand = other,
                "nv-stx-kms: unknown subcommand (expected `serve` or `backup`)"
            );
            ExitCode::from(nv_stx_runtime::exit::USAGE)
        }
    }
}
