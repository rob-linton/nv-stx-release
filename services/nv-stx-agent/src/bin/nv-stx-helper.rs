//! `nv-stx-helper`: path-activated privileged oneshot helper (SEAM-19 §3.2), a second bin target of the
//! `nv-stx-agent` package. Skeleton created by WP-M0-02.
//!
//! The linked artifact may use only runtime, config, package, types, errors and, since SEAM-01 0.48, journal (the
//! core updater's step-journal writer `nv_stx_journal::updater::append_step`, for the typed `core-update` verb)
//! (SEAM-01 §3.6, INV-WS-09, INV-WS-61); this skeleton uses nothing. It takes no free-form argument: `--version`
//! only; every other invocation exits 69 (unavailable) until the typed `HelperAction` verbs land (SEAM-19, WP-D0
//! agent work).
#![forbid(unsafe_code)]

use std::process::ExitCode;

/// sysexits `EX_UNAVAILABLE`: never restarted by the supervisor (SEAM-19 INV-DEP-30).
const EX_UNAVAILABLE: u8 = 69;

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        #[allow(clippy::print_stdout)] // the --version contract is a stdout report
        {
            println!("nv-stx-helper {}", env!("CARGO_PKG_VERSION"));
            println!(
                "source_revision={}",
                option_env!("NV_STX_SOURCE_REVISION").unwrap_or("unknown")
            );
        }
        return ExitCode::SUCCESS;
    }
    ExitCode::from(EX_UNAVAILABLE)
}
