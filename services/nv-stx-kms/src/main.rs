//! `nv-stx-kms`: nv-stx-kms service binary; first-party edges per SEAM-01 §3.6.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements
//! the seams in `seams-consumed`).
//!
//! Subcommands:
//! - WP-D3-14: `serve`, the colocated development KMS answering `AcquireLease` on `kms.local` ([`serve`]); decision
//!   only, over the SEAM-22 state store `kms-feasibility genesis` created, every grant recorded in the store
//!   ([`session`]); every `HELLO`'s SEAM-13 service decision is verified ([`client_admission`]). It starts unsealed with k officer shares read from descriptors (`--share-fd`), or sealed
//!   (`--config`, or no `--share-fd`): `READY=1` then means bound and checked, never unsealed, every key operation is
//!   refused, and the member-local officer ceremony over the role's supervisor socket ([`supervisor`], [`ceremony`])
//!   unseals it. Slice 3b (WP-D3-14 task 6): the same socket carries the SEAM-17 supervisor channel, `Hello`/`HelloAck`
//!   and `KmsAdmin` → `KmsAdminResult` ([`admin`]), every request verified by the member itself. S5.7 slice 4b:
//!   `kms.peer` (7461) and U1 peer unseal over `nvkms-peer/1` ([`peer`]): an unsealed member under
//!   `--peer-unseal true` gives ARR and its SEKs to an admitted, committed member started sealed with
//!   `--peer-unseal-from` (engine-harness evidence only, never HA).
//! - S4.14 / WP-D3-14 task 7, slice 1: `backup verify --in BUNDLE --ausk-public PUBKEY` checks a `KmsBackupBundle v1`
//!   off card with the pinned AuSK public key only (SEAM-22 §3.21; module [`backup_cli`]).
//! - Slice 2: `backup export --state DIR --out FILE --share-fd N...` writes a bundle of the kms-core state store, with
//!   k officer shares read only from inherited descriptors (SEAM-22 INV-KMS-13; module [`backup_cli`]).
//!
//! With no subcommand it exits 0, as the skeleton did.
//!
//! Startup refusals: the binary installs no tracing subscriber (as the lb's and storage's product builds, until the
//! SEAM-18 `nv-stx-runtime` sink exists), so every startup refusal of `serve`, and an unknown subcommand, also writes
//! one line `nv-stx-kms <subcommand>: <kind>: <reason>` to stderr ([`refusal_line`]), beside its `tracing::` event,
//! and keeps its exit code. `backup` writes its own diagnostics to stderr and its one result line to stdout.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fmt::Display;
use std::io::Write as _;
use std::process::ExitCode;

mod admin;
mod backup_cli;
mod ceremony;
mod client_admission;
mod config;
mod peer;
mod serve;
mod session;
mod supervisor;
#[cfg(test)]
mod test_fixtures;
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
            // The word itself is not echoed: a mistyped argument may be anything an operator pasted.
            refusal_line(
                "nv-stx-kms",
                "usage",
                &"unknown subcommand (expected `serve` or `backup`)",
            );
            ExitCode::from(nv_stx_runtime::exit::USAGE)
        }
    }
}

/// One stderr line for a startup refusal: `<who>: <kind>: <reason>` (module docs). `kind` names the exit class
/// (`usage` 64, `config` 78, `internal` 70); `reason` is the refusal's own text, which carries paths and causes, never
/// a key or share byte. A failed write is ignored: the exit code still reports the refusal.
pub(crate) fn refusal_line(who: &str, kind: &str, reason: &dyn Display) {
    let _ = writeln!(std::io::stderr().lock(), "{who}: {kind}: {reason}");
}
