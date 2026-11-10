//! `nv-stx-authn-reference` provider process entry point (link-mode "process"; SEAM-16 §3.19.5, OD-EXT-36 (a)).
//!
//! The order is CP-023's:
//! 1. adopt the socket unit's `nvpv` listener while this is the only thread; a refusal is exit 69 with
//!    `EXT_PROVIDER_UNAVAILABLE` on stderr;
//! 2. read the environment and the key file; a refusal is exit 78 naming the variable, never the value;
//! 3. serve `nvpv/1` sessions until the unit stops the process.
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

use nv_stx_authn_reference::provider::{self, ProviderConfig};

/// sysexits(3) `EX_UNAVAILABLE` (SEAM-19 §3.5, never restarted): the socket unit's listener was not adopted.
const EX_UNAVAILABLE: u8 = nv_stx_runtime::exit::UNAVAILABLE;

fn report(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "nv-stx-authn-reference: {line}");
}

fn main() -> ExitCode {
    // SEAM-16 INV-EXT-39: a listener that is not adopted serves nothing
    let listener = match nv_stx_provider_sdk::activation::listener(provider::FD_NAME) {
        Ok(l) => l,
        Err(e) => {
            report(format_args!("{}: {e}", e.code_name()));
            return ExitCode::from(EX_UNAVAILABLE);
        }
    };
    let cfg = match ProviderConfig::from_env(|k| std::env::var(k).ok(), provider::read_keys_file) {
        Ok(cfg) => cfg,
        Err(e) => {
            report(format_args!("{e}"));
            return ExitCode::from(provider::EX_CONFIG);
        }
    };
    let stop = AtomicBool::new(false);
    provider::serve_listener(&listener, &cfg, &stop);
    ExitCode::SUCCESS
}
