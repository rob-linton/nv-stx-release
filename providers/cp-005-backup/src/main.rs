//! `nv-stx-cp-005-backup` provider process entry point (link-mode "process"; SEAM-16 §3.19.5, OD-EXT-36 (a)).
//!
//! The order is fixed, as in CP-020:
//! 1. adopt the socket units' two listeners, `nvpv` and `mgmt`, first, while this is the only thread (`listenfd`
//!    removes `LISTEN_PID` and `LISTEN_FDS` from the environment); a refusal, including a missing `mgmt` listener, is
//!    exit 69 with `EXT_PROVIDER_UNAVAILABLE` on stderr (CP-005 declares `nv-stx.mgmt-handler.v1`, so its
//!    `nv-stx-provider-mgmt@cp-005.socket` is required; SEAM-16 §3.19.5, SEAM-19 §3.5);
//! 2. read the environment the unit writes; a refusal is exit 78 naming the variable, never the value;
//! 3. serve management sessions on `mgmt` (nv-stx-agent only, `nv-stx.mgmt-handler.v1` only) and `nvpv/1` sessions
//!    on `nvpv` (nv-stx-storage only), each on its own thread, until the unit stops the process. A thread that cannot
//!    start, either loop panicking, or the management loop ending is exit 70 (`EX_SOFTWARE`, restarted by systemd).
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::os::unix::net::UnixListener;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use nv_stx_cp_005_backup::provider::{self, LoopsEnded, ProviderConfig};
use nv_stx_provider_sdk::activation::ActivationError;

/// sysexits(3) `EX_UNAVAILABLE` (SEAM-19 §3.5, never restarted): the socket units' listeners were not adopted.
const EX_UNAVAILABLE: u8 = nv_stx_runtime::exit::UNAVAILABLE;

/// sysexits(3) `EX_SOFTWARE`: an accept loop did not start, panicked, or (the management loop) ended.
const EX_INTERNAL: u8 = nv_stx_runtime::exit::INTERNAL;

/// One line on stderr, for the unit's journal. A failed write changes nothing: the exit status still says why.
fn report(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "nv-stx-cp-005-backup: {line}");
}

fn main() -> ExitCode {
    // SEAM-16 INV-EXT-39: listeners that are not adopted serve nothing; the host sees EXT_PROVIDER_UNAVAILABLE
    let adopted =
        nv_stx_provider_sdk::activation::listeners(&[provider::FD_NAME, provider::MGMT_FD_NAME]);
    let [listener, mgmt_listener] = match adopted.map(<[UnixListener; 2]>::try_from) {
        Ok(Ok(pair)) => pair,
        // listeners() returns one listener per requested name or an error; anything else adopts nothing
        Ok(Err(_)) => {
            let e = ActivationError::FdCount;
            report(format_args!("{}: {e}", e.code_name()));
            return ExitCode::from(EX_UNAVAILABLE);
        }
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
    let stop = Arc::new(AtomicBool::new(false));
    let (mgmt_cfg, mgmt_stop) = (cfg.clone(), Arc::clone(&stop));
    let ended = provider::supervise_loops(
        move || {
            provider::serve_listener(&listener, &cfg, &stop);
        },
        move || {
            provider::serve_mgmt_listener(&mgmt_listener, &mgmt_cfg, &mgmt_stop);
        },
    );
    match ended {
        LoopsEnded::NvpvStopped => ExitCode::SUCCESS,
        // a management loop that ends or panics takes the process down, so systemd restarts it with both listeners
        LoopsEnded::Failed(why) => {
            report(format_args!("ERR_INTERNAL: {why}"));
            ExitCode::from(EX_INTERNAL)
        }
    }
}
