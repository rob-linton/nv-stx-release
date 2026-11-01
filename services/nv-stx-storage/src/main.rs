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

/// CT-FFI-11 (SEAM-10 §10, unit half, generic host): with or without CP-015 built in, this process maps no shim or
/// vendor library, locks no memory and holds no device context. CP-015 is never activated here, so its being linked
/// must change nothing (SEAM-10 §2: the shim loads only when an admitted profile activates a native provider). The
/// test binary links this crate's graph with the same features. The startup step is not run here, because
/// `tests::startup_installs_aws_lc_as_the_process_default` needs a process in which nothing was installed yet. The
/// real binary's startup, run to exit, is `tests/ct_ffi_11_artifact.rs`.
#[cfg(all(test, target_os = "linux"))]
mod ct_ffi_11 {
    use nv_stx_testkit::native_absence::observe_self;

    #[test]
    fn ct_ffi_11_idle_storage_loads_no_native_code() {
        let o = observe_self().unwrap();
        assert!(
            o.harness_healthy(),
            "harness: NO DATA, /proc/self unreadable: {o:?}"
        );
        assert!(o.is_clean(), "idle storage holds native state: {o:?}");
    }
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
