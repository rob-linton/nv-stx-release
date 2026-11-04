//! `nv-stx-attest-bf3`: the BlueField-3 attestation provider (SEAM-16 §3.19.6; SEAM-13 §3.8).
//!
//! It implements SEAM-13 evidence format **1** (the seam text's `Bf3SpdmRedfishV1`: BF3 SPDM via BMC Redfish
//! `ComponentIntegrity`), which SEAM-13's static format table gives to this package under the `bluefield` deployment
//! profile. Core names no vendor format (SEAM-16 INV-EXT-82).
//!
//! - [`FORMATS`]: the codes this provider registers at verifier start (SEAM-16 INV-EXT-83, SEAM-13 INV-ID-59).
//! - Feature `verify` (the verifier half, default off): the parser ([`bf3::Bf3SpdmRedfishV1Parser`], moved from
//!   `nv-stx-identity::bf3` in SEAM-13 0.25), which refuses every input until CT-ID-04's captured fixtures exist, and
//!   the [`PROVIDER`] the verifier links through `nv_stx_identity::attest::FormatProvider`.
//!
//! The collector half waits for SEAM-13's BMC probe gate (CT-ID-04, OD-ID-05).
#![forbid(unsafe_code)]

use nv_stx_identity::evidence::DeploymentProfile;

/// The SEAM-13 evidence-format code this provider implements (the format table's row 1).
pub const FORMAT_CODE: u64 = 1;

/// The codes this provider registers, each under its deployment profile (SEAM-13 §3.8 format table; SEAM-16 §3.19.6
/// item 5). A row that disagrees with the table stops the verifier at start.
pub const FORMATS: [(u64, DeploymentProfile); 1] = [(FORMAT_CODE, DeploymentProfile::Bluefield)];

#[cfg(feature = "verify")]
pub mod bf3;
#[cfg(feature = "verify")]
mod provider;

#[cfg(feature = "verify")]
pub use provider::{Bf3Provider, FORMAT, NotQualifiedChain, PROVIDER};

#[cfg(test)]
mod tests {
    use super::*;

    /// The registration row matches SEAM-13's static table: code 1, `bluefield`, owned by this package.
    #[test]
    fn formats_match_the_static_table() {
        use nv_stx_identity::evidence::{FormatOwner, RowProfile, format_row};
        let row = format_row(FORMAT_CODE).expect("code 1 is in the table");
        assert_eq!(row.owner, FormatOwner::Provider(env!("CARGO_PKG_NAME")));
        for (code, profile) in FORMATS {
            assert_eq!(
                format_row(code).map(|r| r.profile),
                Some(RowProfile::Only(profile))
            );
        }
    }
}
