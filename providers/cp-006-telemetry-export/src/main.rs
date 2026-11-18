//! `nv-stx-cp-006-telemetry-export` provider process entry point (link-mode "process"; SEAM-16 §3.19.5, OD-EXT-36 (a)).
//!
//! The order is fixed, as in CP-023, after the log (S4.22: [`log_sink`], an `nvstx.log.v1` subscriber to stderr, so the
//! accept loop's and the exporter's `tracing` events reach the unit's journal; it starts no thread):
//! 1. adopt the socket unit's `nvpv` listener, first, while this is the only thread (`listenfd` removes `LISTEN_PID`
//!    and `LISTEN_FDS` from the environment); a refusal is exit 69 with `EXT_PROVIDER_UNAVAILABLE` on stderr;
//! 2. read the environment the agent writes through the unit; a refusal is exit 78 naming the variable, never the
//!    value;
//! 3. read the optional trust anchors of the OTLP collectors (`NVSTX_CP006_TRUST_ANCHORS`, a PEM file); a refusal is
//!    exit 78 naming the variable;
//! 4. start the export thread (S4.22 S2b-2), then serve `nvpv/1` sessions on the listener, nv-stx-agent's only, until
//!    the unit stops the process.
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use nv_stx_cp_006_telemetry_export::export;
use nv_stx_cp_006_telemetry_export::provider::{self, ProviderConfig};

// S4.22: the process's nvstx.log.v1 subscriber (SEAM-18 §3.4)
mod log_sink;

/// sysexits(3) `EX_UNAVAILABLE` (SEAM-19 §3.5, never restarted): the socket unit's listener was not adopted. Every
/// activation refusal is `EXT_PROVIDER_UNAVAILABLE` for the host.
const EX_UNAVAILABLE: u8 = nv_stx_runtime::exit::UNAVAILABLE;

/// One line on stderr, for the unit's journal. A failed write changes nothing: the exit status still says why.
fn report(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "nv-stx-cp-006-telemetry-export: {line}");
}

fn main() -> ExitCode {
    log_sink::install();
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
    let anchors = match export::anchors_from_env(|k| std::env::var(k).ok()) {
        Ok(a) => a,
        Err(e) => {
            report(format_args!("{e}"));
            return ExitCode::from(e.exit_code());
        }
    };
    // S4.22 S2b-2: the export thread shares the exporter state and the host-method handle with the sessions
    let rt = provider::Runtime::default();
    let env = export::ExportEnv::production(&anchors);
    let stop = Arc::new(AtomicBool::new(false));
    let (state, audit, requester, export_stop) = (
        Arc::clone(&rt.exporter),
        Arc::clone(&rt.audit),
        rt.requester.clone(),
        Arc::clone(&stop),
    );
    // SEAM-18 INV-TEL-36: export (and, S4.22 S4, R2 audit delivery) runs on its own thread, off the session's
    // dispatch path
    let spawned = std::thread::Builder::new()
        .name("cp006-export".to_owned())
        .spawn(move || {
            export::run(
                &state,
                &audit,
                &requester,
                &env,
                export::INTERVAL,
                &export_stop,
            );
        });
    if let Err(e) = spawned {
        report(format_args!("the export thread did not start: {e}"));
        return ExitCode::from(EX_UNAVAILABLE);
    }
    // nothing sets the flag: the unit stops the process with a signal
    provider::serve_listener_with(&listener, &cfg, &stop, &rt);
    ExitCode::SUCCESS
}
