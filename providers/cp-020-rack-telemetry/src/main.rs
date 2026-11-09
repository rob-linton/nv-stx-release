//! `nv-stx-cp-020-rack-telemetry` provider process entry point (link-mode "process"; SEAM-16 §3.19.5, OD-EXT-36 (a)).
//!
//! The order is fixed, as in CP-023:
//! 1. adopt the socket unit's `nvpv` listener, first, while this is the only thread (`listenfd` removes `LISTEN_PID`
//!    and `LISTEN_FDS` from the environment); a refusal is exit 69 with `EXT_PROVIDER_UNAVAILABLE` on stderr;
//! 2. read the environment the agent writes through the unit; a refusal is exit 78 naming the variable, never the
//!    value;
//! 3. draw the baseline's key and epoch (kept only in memory); a CSPRNG failure is exit 70;
//! 4. serve `nvpv/1` sessions on the listener until the unit stops the process.
//!
//! No tracing subscriber is installed: no provider main in this workspace installs one yet, so the accept loop's
//! `tracing` events go nowhere until one is added.
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

use nv_stx_cp_020_rack_telemetry::baseline::BaselineConfig;
use nv_stx_cp_020_rack_telemetry::provider::{self, ProviderConfig, ProviderState};

/// sysexits(3) `EX_UNAVAILABLE` (SEAM-19 §3.5, never restarted): the socket unit's listener was not adopted. Every
/// activation refusal is `EXT_PROVIDER_UNAVAILABLE` for the host.
const EX_UNAVAILABLE: u8 = nv_stx_runtime::exit::UNAVAILABLE;

/// sysexits(3) `EX_SOFTWARE`: the baseline key could not be drawn.
const EX_INTERNAL: u8 = nv_stx_runtime::exit::INTERNAL;

/// One line on stderr, for the unit's journal. A failed write changes nothing: the exit status still says why.
fn report(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "nv-stx-cp-020-rack-telemetry: {line}");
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
    let mut state = match ProviderState::start(BaselineConfig::default()) {
        Ok(s) => s,
        Err(e) => {
            report(format_args!("{e}"));
            return ExitCode::from(EX_INTERNAL);
        }
    };
    // nothing sets the flag: the unit stops the process with a signal
    let stop = AtomicBool::new(false);
    provider::serve_listener(&listener, &cfg, &mut state, &stop);
    ExitCode::SUCCESS
}
