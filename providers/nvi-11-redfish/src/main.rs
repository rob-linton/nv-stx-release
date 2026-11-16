//! `nv-stx-nvi-11-redfish` entry point: a skeleton (S4.28 R1). No hosting is wired (no socket unit, no supervisor
//! spec, no `nvpv/1` session; R2 decides between the card agent and a host-profile agent).
//!
//! The order:
//! 1. read the configuration from the environment ([`RedfishConfig::from_env`]); a refusal is exit 78 naming the
//!    variable, never the value;
//! 2. read the referenced credential file ([`read_credential_file`]); a refusal is exit 78 naming the rule;
//! 3. run one poll and write its `integration_status` report body (JSON, no secret) to stdout; exit 0 when the poll
//!    read every document, 1 when it stopped.
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;

use nv_stx_nvi_11_redfish::client::RedfishClient;
use nv_stx_nvi_11_redfish::config::{EX_CONFIG, RedfishConfig};
use nv_stx_nvi_11_redfish::credential::read_credential_file;
use nv_stx_nvi_11_redfish::status::RedfishAdapter;

/// sysexits(3) `EX_SOFTWARE`: the TLS configuration could not be built.
const EX_SOFTWARE: u8 = 70;

/// One line on stderr. A failed write changes nothing: the exit status still says why.
fn report(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "nv-stx-nvi-11-redfish: {line}");
}

fn main() -> ExitCode {
    let cfg = match RedfishConfig::from_env(|k| std::env::var(k).ok()) {
        Ok(cfg) => cfg,
        Err(e) => {
            report(format_args!("{e}"));
            return ExitCode::from(EX_CONFIG);
        }
    };
    let credential = match read_credential_file(&cfg.credential_file) {
        Ok(c) => c,
        Err(e) => {
            report(format_args!("{e}"));
            return ExitCode::from(EX_CONFIG);
        }
    };
    let client = match RedfishClient::new(cfg.base, cfg.pin, credential) {
        Ok(c) => c,
        Err(e) => {
            report(format_args!("{e}"));
            return ExitCode::from(EX_SOFTWARE);
        }
    };
    let mut adapter = RedfishAdapter::new(client, cfg.interval);
    let complete = adapter.inventory().is_ok();
    let body = match adapter.report().encode() {
        Ok(b) => b,
        Err(e) => {
            report(format_args!("the report could not be encoded: {e:?}"));
            return ExitCode::from(EX_SOFTWARE);
        }
    };
    let mut out = std::io::stdout().lock();
    if out
        .write_all(&body)
        .and_then(|()| out.write_all(b"\n"))
        .is_err()
    {
        return ExitCode::from(EX_SOFTWARE);
    }
    if complete {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
