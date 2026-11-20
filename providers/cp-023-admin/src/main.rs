//! `nv-stx-cp-023-admin` provider process entry point (link-mode "process"; SEAM-16 §3.19.5, OD-EXT-36 (a)).
//!
//! The order is fixed:
//! 1. adopt the socket unit's `nvpv` listener, first, while this is the only thread (`listenfd` removes `LISTEN_PID`
//!    and `LISTEN_FDS` from the environment); a refusal is exit 69 with `EXT_PROVIDER_UNAVAILABLE` on stderr;
//! 2. read the environment the agent writes through the unit; a refusal is exit 78 naming the variable, never the
//!    value;
//! 3. serve `nvpv/1` sessions on the listener until the unit stops the process.
//!
//! No tracing subscriber is installed: no provider main in this workspace installs one yet, and this crate has no
//! subscriber dependency, so the accept loop's `tracing` events go nowhere until one is added.
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

use nv_stx_cp_023_admin::provider::{self, ProviderConfig};

/// sysexits(3) `EX_UNAVAILABLE` (SEAM-19 §3.5, never restarted): the socket unit's listener was not adopted. Every
/// activation refusal is `EXT_PROVIDER_UNAVAILABLE` for the host.
const EX_UNAVAILABLE: u8 = nv_stx_runtime::exit::UNAVAILABLE;

/// One line on stderr, for the unit's journal. A failed write changes nothing: the exit status still says why.
fn report(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "nv-stx-cp-023-admin: {line}");
}

fn main() -> ExitCode {
    // SEAM-16 INV-EXT-39: a listener that is not adopted serves nothing; the host sees EXT_PROVIDER_UNAVAILABLE
    let listener = match nv_stx_provider_sdk::activation::listener(provider::FD_NAME) {
        Ok(l) => l,
        Err(e) => {
            report(format_args!("{}: {e}", e.code_name()));
            return ExitCode::from(EX_UNAVAILABLE);
        }
    };
    let cfg = match ProviderConfig::from_env(|k| std::env::var(k).ok()) {
        Ok(cfg) => cfg,
        Err(e) => {
            // the error's text is the variable and the reason, never the value
            report(format_args!("{e}"));
            return ExitCode::from(e.exit_code());
        }
    };
    // nothing sets the flag: the unit stops the process with a signal
    let stop = AtomicBool::new(false);
    // S4.14: the cluster key routes' relay client, from the unit's KMS endpoint record and CP-023's own credential
    // directory; either absent leaves the key routes answering 503
    let relay: std::sync::Arc<dyn nv_stx_cp_023_admin::kms_admin::KmsRelay> =
        std::sync::Arc::new(nv_stx_cp_023_admin::kms_admin::MtlsRelay::from_env(|k| {
            std::env::var(k).ok()
        }));
    provider::serve_listener_with(&listener, &cfg, &stop, &relay);
    ExitCode::SUCCESS
}
