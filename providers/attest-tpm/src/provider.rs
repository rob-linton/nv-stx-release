//! The verifier half's entry point (SEAM-16 §3.19.6 family `nv-stx.attest-verify.v1`): what nv-stx-verifier links
//! through `nv_stx_identity::attest::FormatProvider` and registers at start (SEAM-16 INV-EXT-83).

use nv_stx_identity::attest::{
    ChainVerifier, DeviceKey, EvidenceParser, FormatProvider, UnfitReferenceSet,
};
use nv_stx_identity::evidence::{DeploymentProfile, EvidenceFormat, IdCode};
use nv_stx_identity::policy::ReferenceSet;

use crate::selection::PcrSelection;
use crate::tpm2::Tpm20QuoteV1Parser;
use crate::{FORMAT_CODE, FORMATS};

/// Format 4 as core's vendor-neutral [`EvidenceFormat`] (checked against the static table at compile time).
pub const FORMAT: EvidenceFormat = match EvidenceFormat::from_code(FORMAT_CODE) {
    Some(f) => f,
    None => EvidenceFormat::DevelopmentNone,
};
const _: () = assert!(
    FORMAT.code() == FORMAT_CODE,
    "SEAM-13's format table must list code 4"
);

/// The row-4 chain step until the EK certificate chain and the AK credential activation are qualified (SEAM-13
/// §3.27.1 item 1: qualify in M0, per platform). It refuses every chain with `ID_CERT_CHAIN_INVALID`, so no quote is
/// admitted on an unvalidated AK; nothing about a vendor's EK roots is assumed here.
#[derive(Debug, Default, Clone, Copy)]
pub struct NotQualifiedChain;

impl ChainVerifier for NotQualifiedChain {
    fn verify_chain(&self, _chain: &[Vec<u8>], _now_ms: u64) -> Result<DeviceKey, IdCode> {
        // SEAM-13 INV-ID-06: never validate a chain whose roots and binding procedure are not qualified
        Err(IdCode::CertChainInvalid)
    }
}

/// The TPM provider's verifier half: the container v1 parser, the (not yet qualified) chain step and the PCR
/// selector builder.
#[derive(Debug, Default, Clone, Copy)]
pub struct TpmProvider;

/// The instance nv-stx-verifier links (feature `provider-attest-tpm`).
pub static PROVIDER: TpmProvider = TpmProvider;

impl FormatProvider for TpmProvider {
    fn code(&self) -> u64 {
        FORMATS[0].0
    }

    fn profile(&self) -> DeploymentProfile {
        FORMATS[0].1
    }

    fn parser(&self) -> &dyn EvidenceParser {
        &Tpm20QuoteV1Parser
    }

    fn chain_verifier(&self) -> &dyn ChainVerifier {
        &NotQualifiedChain
    }

    /// The challenge selector for a class with approved `refs`: the `TPMS_PCR_SELECTION` of exactly the set's PCRs
    /// (SEAM-13 §3.27.1 item 1, 0.16). A set with a measurement outside the SHA-256 bank of PCRs 0-23 is not a TPM
    /// reference set, and no challenge is built from it.
    fn selector_for(&self, refs: &ReferenceSet) -> Result<Option<Vec<u8>>, UnfitReferenceSet> {
        let selection = PcrSelection::from_reference_set(refs).map_err(|_| UnfitReferenceSet)?;
        Ok(Some(selection.marshal().to_vec()))
    }
}
