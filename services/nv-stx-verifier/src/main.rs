//! `nv-stx-verifier`: nv-stx-verifier service binary (skeleton); first-party edges per SEAM-01 §3.6.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//!
//! Subcommands (S4.17, WP-D3-17 slice 1): `serve` (`verifier.api` for a development trust domain, [`serve`]) and
//! `worker` (the keyless verification child the server starts, [`worker`]; never started by a caller). With no
//! subcommand it links the providers and exits, as before.
//!
//! **Attestation providers (SEAM-13 0.25; SEAM-16 §3.19.6).** At start the verifier links the attestation providers
//! its features select and registers each against SEAM-13's static format table. A refused registration stops it
//! before it serves (SEAM-16 INV-EXT-83). With no provider linked it serves only `DevelopmentNone` and refuses every
//! hardware format.
#![forbid(unsafe_code)]

use std::process::ExitCode;

mod feed;
mod serve;
mod types;
mod worker;

use nv_stx_identity::attest::LinkedProviders;
use nv_stx_identity::evidence::RegistrationError;

/// Link the attestation providers this build selected and register them against SEAM-13's static format table
/// (SEAM-16 §3.19.6 item 5). Any refusal is returned and the verifier must not start.
fn link_providers() -> Result<LinkedProviders<'static>, RegistrationError> {
    // `mut` is unused only in the zero-provider build (no provider feature)
    #[allow(unused_mut)]
    let mut linked = LinkedProviders::new();
    // SEAM-16 INV-EXT-83: each linked provider registers its format code under its profile; a mismatch stops start
    #[cfg(feature = "provider-attest-bf3")]
    linked.link(&nv_stx_attest_bf3::PROVIDER)?;
    #[cfg(feature = "provider-attest-tpm")]
    linked.link(&nv_stx_attest_tpm::PROVIDER)?;
    Ok(linked)
}

fn main() -> ExitCode {
    use nv_stx_runtime::exit;
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The worker links nothing and reads only its stdin (SEAM-13 §3.17 task 1).
    if args.first().map(String::as_str) == Some("worker") {
        return match worker::run_worker() {
            Ok(()) => ExitCode::from(exit::OK),
            Err(_) => ExitCode::from(exit::INTERNAL),
        };
    }
    // SEAM-16 INV-EXT-83: a provider whose registration disagrees with the table stops the verifier before it serves
    if link_providers().is_err() {
        return ExitCode::FAILURE;
    }
    match args.first().map(String::as_str) {
        None => ExitCode::SUCCESS,
        Some("serve") => serve_main(args.get(1..).unwrap_or_default()),
        Some(_) => ExitCode::from(exit::USAGE),
    }
}

fn serve_main(args: &[String]) -> ExitCode {
    use nv_stx_runtime::exit;
    let args = match serve::parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(reason = %e, "nv-stx-verifier serve: usage");
            return ExitCode::from(exit::USAGE);
        }
    };
    let Ok(exe) = std::env::current_exe() else {
        return ExitCode::from(exit::INTERNAL);
    };
    let spec = nv_stx_runtime::service::RuntimeSpec::new("nv-stx-verifier");
    let Ok(rt) = nv_stx_runtime::service::build_runtime(&spec) else {
        return ExitCode::from(exit::INTERNAL);
    };
    match rt.block_on(serve::run(args, exe)) {
        Ok(()) => ExitCode::from(exit::OK),
        Err(e) => {
            tracing::error!(reason = %e, "nv-stx-verifier serve stopped");
            ExitCode::from(exit::CONFIG)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use nv_stx_identity::evidence::{EvidenceFormat, MAX_SELECTOR_LEN};

    fn format(code: u64) -> EvidenceFormat {
        EvidenceFormat::from_code(code).expect("a table code")
    }

    /// CT-EXT-90 (verifier half; SEAM-13 CT-ID-69): start-up registration links exactly the providers the features
    /// select. Zero providers (`--no-default-features`): it starts, serves `DevelopmentNone` and refuses formats 1 and
    /// 4. The default (`bluefield`) build serves format 1 and not format 4; the `generic` build serves format 4.
    #[test]
    fn ct_ext_90_start_links_the_selected_providers() {
        let linked = link_providers().expect("registration against the table succeeds");
        let reg = linked.registry();
        assert!(reg.serves(EvidenceFormat::DevelopmentNone));
        assert_eq!(
            reg.serves(format(1)),
            cfg!(feature = "provider-attest-bf3"),
            "format 1 iff the BF3 provider is linked"
        );
        assert_eq!(
            reg.serves(format(4)),
            cfg!(feature = "provider-attest-tpm"),
            "format 4 iff the TPM provider is linked"
        );
        assert!(!reg.serves(format(2)), "the unowned code is never served");
        assert_eq!(
            linked.get(format(4)).is_some(),
            cfg!(feature = "provider-attest-tpm")
        );
        assert_eq!(
            linked.get(format(1)).is_some(),
            cfg!(feature = "provider-attest-bf3")
        );
        assert_eq!(MAX_SELECTOR_LEN, 256);
    }

    /// A second start-up registration of the same provider is refused (one owner per code), so a build that linked
    /// a provider twice would not start.
    #[cfg(any(feature = "provider-attest-bf3", feature = "provider-attest-tpm"))]
    #[test]
    fn ct_ext_90_a_duplicate_provider_stops_start() {
        let mut linked = link_providers().expect("first registration");
        #[cfg(feature = "provider-attest-bf3")]
        assert_eq!(
            linked.link(&nv_stx_attest_bf3::PROVIDER).err(),
            Some(RegistrationError::Duplicate)
        );
        #[cfg(feature = "provider-attest-tpm")]
        assert_eq!(
            linked.link(&nv_stx_attest_tpm::PROVIDER).err(),
            Some(RegistrationError::Duplicate)
        );
    }
}
