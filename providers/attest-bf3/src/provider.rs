//! The verifier half's entry point (SEAM-16 §3.19.6 family `nv-stx.attest-verify.v1`): what nv-stx-verifier links
//! through `nv_stx_identity::attest::FormatProvider` and registers at start (SEAM-16 INV-EXT-83).

use nv_stx_identity::attest::{
    ChainVerifier, DeviceKey, EvidenceParser, FormatProvider, UnfitReferenceSet,
};
use nv_stx_identity::evidence::{DeploymentProfile, EvidenceFormat, IdCode};
use nv_stx_identity::policy::ReferenceSet;

use crate::bf3::Bf3SpdmRedfishV1Parser;
use crate::{FORMAT_CODE, FORMATS};

/// Format 1 as core's vendor-neutral [`EvidenceFormat`] (checked against the static table at compile time).
pub const FORMAT: EvidenceFormat = match EvidenceFormat::from_code(FORMAT_CODE) {
    Some(f) => f,
    None => EvidenceFormat::DevelopmentNone,
};
const _: () = assert!(
    FORMAT.code() == FORMAT_CODE,
    "SEAM-13's format table must list code 1"
);

/// The row-4 chain step until the device chain to a pinned NVIDIA root and its collateral are qualified (CT-ID-04,
/// qualify in M0). It refuses every chain with `ID_CERT_CHAIN_INVALID`; nothing about NVIDIA's roots is assumed.
#[derive(Debug, Default, Clone, Copy)]
pub struct NotQualifiedChain;

impl ChainVerifier for NotQualifiedChain {
    fn verify_chain(&self, _chain: &[Vec<u8>], _now_ms: u64) -> Result<DeviceKey, IdCode> {
        // SEAM-13 INV-ID-06: never validate a chain whose roots are not qualified
        Err(IdCode::CertChainInvalid)
    }
}

/// The BF3 provider's verifier half: the (not yet qualified) parser and chain step. Format 1 takes no selector.
#[derive(Debug, Default, Clone, Copy)]
pub struct Bf3Provider;

/// The instance nv-stx-verifier links (feature `provider-attest-bf3`).
pub static PROVIDER: Bf3Provider = Bf3Provider;

impl FormatProvider for Bf3Provider {
    fn code(&self) -> u64 {
        FORMATS[0].0
    }

    fn profile(&self) -> DeploymentProfile {
        FORMATS[0].1
    }

    fn parser(&self) -> &dyn EvidenceParser {
        &Bf3SpdmRedfishV1Parser
    }

    fn chain_verifier(&self) -> &dyn ChainVerifier {
        &NotQualifiedChain
    }

    /// Format 1's table row takes no selector (its Redfish task is created at collection).
    fn selector_for(&self, _refs: &ReferenceSet) -> Result<Option<Vec<u8>>, UnfitReferenceSet> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_identity::attest::LinkedProviders;
    use nv_stx_identity::evidence::EvidenceRequest;
    use nv_stx_identity::policy::Measurement;

    /// The provider links against SEAM-13's static table (SEAM-16 INV-EXT-83, CT-EXT-90 registration half) and
    /// builds the selector-less request format 1 takes; its chain step refuses until qualified.
    #[test]
    fn ct_ext_90_bf3_provider_links_and_builds_no_selector() {
        let mut linked = LinkedProviders::new();
        linked.link(&PROVIDER).expect("code 1 under bluefield");
        assert!(linked.registry().serves(FORMAT));
        let refs = ReferenceSet::new(
            vec![Measurement {
                index: 1,
                alg: 1,
                digest: vec![1; 32],
            }],
            0,
        )
        .expect("refs");
        assert_eq!(linked.request_for(FORMAT, &refs), Ok(EvidenceRequest::None));
        assert!(
            PROVIDER
                .chain_verifier()
                .verify_chain(&[vec![1]], 0)
                .is_err()
        );
        // a second BF3 provider is refused (one owner per code)
        assert!(linked.link(&PROVIDER).is_err());
    }
}
