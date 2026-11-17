//! `nv-stx-nvi-06-dts` provider process entry point (link-mode "process"; SEAM-16 §3.19.5, OD-EXT-36 (a); SEAM-26
//! §3.14).
//!
//! The order is fixed, as in CP-006:
//! 1. adopt the socket unit's `nvpv` listener, first, while this is the only thread; a refusal is exit 69 with
//!    `EXT_PROVIDER_UNAVAILABLE` on stderr;
//! 2. read the environment the agent writes through the unit; a refusal is exit 78 naming the variable, never the
//!    value;
//! 3. start the read thread (GET `http://127.0.0.1:9100/metrics` every interval), then serve `nvpv/1` sessions on the
//!    listener, nv-stx-agent's only, until the unit stops the process.
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use nv_stx_nvi_06_dts::client::DtsClient;
use nv_stx_nvi_06_dts::provider::{self, ProviderConfig};
use nv_stx_provider_sdk::nvpv::Requester;

/// sysexits(3) `EX_UNAVAILABLE` (SEAM-19 §3.5, never restarted): the socket unit's listener was not adopted.
const EX_UNAVAILABLE: u8 = nv_stx_runtime::exit::UNAVAILABLE;

/// One line on stderr, for the unit's journal. A failed write changes nothing: the exit status still says why.
fn report(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "nv-stx-nvi-06-dts: {line}");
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
            report(format_args!("{e}"));
            return ExitCode::from(e.exit_code());
        }
    };
    let requester = Requester::new();
    let stop = Arc::new(AtomicBool::new(false));
    let spawned = {
        let (cfg, requester, stop) = (cfg.clone(), requester.clone(), Arc::clone(&stop));
        std::thread::Builder::new()
            .name("nvi06-read".to_owned())
            .spawn(move || provider::run_reads(&DtsClient::dts(), &cfg, &requester, &stop))
    };
    if let Err(e) = spawned {
        report(format_args!("the read thread did not start: {e}"));
        return ExitCode::from(EX_UNAVAILABLE);
    }
    // nothing sets the flag: the unit stops the process with a signal
    provider::serve_listener(&listener, &cfg, &stop, &requester);
    ExitCode::SUCCESS
}
