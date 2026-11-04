//! `nv-stx-attest-tpm`: the TPM 2.0 (and AWS NitroTPM) attestation provider (SEAM-16 §3.19.6; SEAM-13 §3.27.1).
//!
//! It implements SEAM-13 evidence format **4** (the seam text's `Tpm20QuoteV1`), which SEAM-13's static format table
//! gives to this package under the `generic-host` deployment profile. Core names no TPM structure (SEAM-16
//! INV-EXT-82): everything TPM-specific is here.
//!
//! - [`FORMATS`]: the codes this provider registers at verifier start, each under its profile; the verifier refuses to
//!   start if one disagrees with the table (SEAM-16 INV-EXT-83, SEAM-13 INV-ID-59).
//! - Feature `verify` (the verifier half, default off; SEAM-16 §3.19.6 item 2): the container v1 parser
//!   ([`tpm2::Tpm20QuoteV1Parser`], moved from `nv-stx-identity::tpm2` in SEAM-13 0.25), the AK public area v1
//!   ([`tpm2::AkPublic`]), the PCR selection the challenge carries as its opaque selector ([`selection::PcrSelection`])
//!   and the [`PROVIDER`] the verifier links through `nv_stx_identity::attest::FormatProvider`.
//!
//! The collector half (`nv-stx-provider@attest-tpm`, `nv-stx.attest.v1` over `nvpv/1`) is not here yet: no TPM command
//! code exists, and it arrives as its own change on the NitroTPM instance GO.
#![forbid(unsafe_code)]

use nv_stx_identity::evidence::DeploymentProfile;

/// The SEAM-13 evidence-format code this provider implements (the format table's row 4).
pub const FORMAT_CODE: u64 = 4;

/// The codes this provider registers, each under its deployment profile (SEAM-13 §3.8 format table; SEAM-16 §3.19.6
/// item 5). A row that disagrees with the table stops the verifier at start.
pub const FORMATS: [(u64, DeploymentProfile); 1] = [(FORMAT_CODE, DeploymentProfile::GenericHost)];

#[cfg(feature = "verify")]
mod provider;
#[cfg(feature = "verify")]
pub mod selection;
#[cfg(feature = "verify")]
pub mod tpm2;

#[cfg(feature = "verify")]
pub use provider::{FORMAT, NotQualifiedChain, PROVIDER, TpmProvider};

#[cfg(test)]
mod tests {
    use super::*;

    /// The registration row matches SEAM-13's static table: code 4, `generic-host`, owned by this package.
    #[test]
    fn formats_match_the_static_table() {
        use nv_stx_identity::evidence::{FormatOwner, RowProfile, format_row};
        let row = format_row(FORMAT_CODE).expect("code 4 is in the table");
        assert_eq!(row.owner, FormatOwner::Provider(env!("CARGO_PKG_NAME")));
        for (code, profile) in FORMATS {
            assert_eq!(
                format_row(code).map(|r| r.profile),
                Some(RowProfile::Only(profile))
            );
        }
    }
}
