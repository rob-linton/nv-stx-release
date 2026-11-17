//! `nv-stx-nvi-11-redfish` provider process entry point (link-mode "process"; S4.28 R2; SEAM-16 §3.19.5, OD-EXT-36
//! (a); SEAM-26 §3.14), hosted by nv-stx-agent on `providers/nvi-11-redfish/nvpv.sock` (operator q147 option A).
//!
//! The order is fixed, as in the NVI-06 DTS adapter:
//! 1. adopt the socket unit's `nvpv` listener, first, while this is the only thread; a refusal is exit 69 with
//!    `EXT_PROVIDER_UNAVAILABLE` on stderr;
//! 2. read the environment the agent writes through the unit; a refusal is exit 78 naming the variable, never the
//!    value;
//! 3. read the referenced credential file (0600, owned by this account; `credential`); a refusal is exit 78 naming
//!    the rule, never a byte of the file;
//! 4. build the client (its one E-16 egress grant to the configured BMC, the production egress policy) and start the
//!    poll thread (one poll every configured interval), then serve `nvpv/1` sessions on the listener, nv-stx-agent's
//!    only, until the unit stops the process.
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use nv_stx_nvi_11_redfish::client::RedfishClient;
use nv_stx_nvi_11_redfish::config::EX_CONFIG;
use nv_stx_nvi_11_redfish::credential::read_credential_file;
use nv_stx_nvi_11_redfish::provider::{self, FD_NAME, ProviderConfig};
use nv_stx_nvi_11_redfish::status::RedfishAdapter;
use nv_stx_provider_sdk::nvpv::Requester;

/// sysexits(3) `EX_UNAVAILABLE` (SEAM-19 §3.5, never restarted): the socket unit's listener was not adopted.
const EX_UNAVAILABLE: u8 = nv_stx_runtime::exit::UNAVAILABLE;

/// sysexits(3) `EX_SOFTWARE`: the TLS configuration could not be built.
const EX_SOFTWARE: u8 = 70;

/// One line on stderr, for the unit's journal. A failed write changes nothing: the exit status still says why.
fn report(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "nv-stx-nvi-11-redfish: {line}");
}

fn main() -> ExitCode {
    // SEAM-16 INV-EXT-39: a listener that is not adopted serves nothing; the host sees EXT_PROVIDER_UNAVAILABLE
    let listener = match nv_stx_provider_sdk::activation::listener(FD_NAME) {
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
            return ExitCode::from(EX_CONFIG);
        }
    };
    // SEAM-26 INV-NVP-34: the credential is read by reference; only the rule a refusal broke is ever printed
    let credential = match read_credential_file(&cfg.redfish.credential_file) {
        Ok(c) => c,
        Err(e) => {
            report(format_args!("{e}"));
            return ExitCode::from(EX_CONFIG);
        }
    };
    let client = match RedfishClient::new(cfg.redfish.base, cfg.redfish.pin, credential) {
        Ok(c) => c,
        Err(e) => {
            report(format_args!("{e}"));
            return ExitCode::from(EX_SOFTWARE);
        }
    };
    let requester = Requester::new();
    let stop = Arc::new(AtomicBool::new(false));
    let spawned = {
        let (interval, requester, stop) =
            (cfg.redfish.interval, requester.clone(), Arc::clone(&stop));
        std::thread::Builder::new()
            .name("nvi11-poll".to_owned())
            .spawn(move || {
                let mut adapter = RedfishAdapter::new(client, interval);
                provider::run_polls(&mut adapter, interval, &requester, &stop);
            })
    };
    if let Err(e) = spawned {
        report(format_args!("the poll thread did not start: {e}"));
        return ExitCode::from(EX_UNAVAILABLE);
    }
    // nothing sets the flag: the unit stops the process with a signal
    provider::serve_listener(&listener, &cfg, &stop, &requester);
    ExitCode::SUCCESS
}
