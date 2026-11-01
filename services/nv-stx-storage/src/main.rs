//! `nv-stx-storage`: nv-stx-storage service binary (skeleton); first-party edges per SEAM-01 §3.6.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate. The first startup step is already fixed: the process-wide
//! rustls provider (SEAM-01 INV-WS-52).
#![forbid(unsafe_code)]

use std::process::ExitCode;

use nv_stx_errors::NvStxError;

/// SEAM-19 §3.5 exit code `70`, internal error: a startup invariant failed and a restart would not fix it.
const EXIT_INTERNAL: u8 = 70;

/// Installs aws-lc-rs as the process-default rustls provider before anything can build a TLS client. CP-019's TiKV
/// client (tonic 0.12) uses the process default, and this binary's rustls also carries the `ring` provider, so without
/// it the first meta-plane connection would panic, or run on a provider nv-stx does not use.
fn install_providers() -> Result<(), NvStxError> {
    // SEAM-01 INV-WS-52: the artifact installs aws-lc-rs as the process default before any third-party TLS client
    #[cfg(feature = "provider-cp-019")]
    nv_stx_cp_019_tikv_metadata::client::install_crypto_provider()?;
    Ok(())
}

fn main() -> ExitCode {
    if install_providers().is_err() {
        return ExitCode::from(EXIT_INTERNAL);
    }
    ExitCode::SUCCESS
}

#[cfg(all(test, feature = "provider-cp-019"))]
mod tests {
    use super::*;

    /// The startup step installs aws-lc-rs as the process default, and is repeatable. Nothing is installed before it,
    /// and CP-019's read-only query (no install of its own) confirms the provider afterwards, without this crate
    /// naming rustls (SEAM-01 §3.14 confines rustls).
    #[test]
    fn startup_installs_aws_lc_as_the_process_default() {
        use nv_stx_cp_019_tikv_metadata::client::aws_lc_is_process_default;
        assert!(
            !aws_lc_is_process_default(),
            "harness: fresh process, nothing installed"
        );
        assert!(install_providers().is_ok());
        assert!(aws_lc_is_process_default());
        assert!(install_providers().is_ok());
        assert!(aws_lc_is_process_default());
    }
}
