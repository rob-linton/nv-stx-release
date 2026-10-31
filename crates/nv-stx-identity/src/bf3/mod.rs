//! BF3 SPDM evidence via BMC Redfish `ComponentIntegrity` (SEAM-13 §3.2 `src/bf3/`, feature
//! `verify-bf3`; §3.8 format `Bf3SpdmRedfishV1`).
//!
//! **Not qualified.** The response format, resource paths, task model, measurement layout and
//! security-version field are discovered on the dev card's BMC (firmware 32.50.1002, operator
//! decision, 1 November 2026 (D26); WP-M0-17 task 2, CT-ID-04) and fixed from captured, sanitised
//! fixtures (task 3, `schemas/records/id/fixtures/bf3/`). Until then nothing about the byte format is
//! assumed here (SEAM-13 skill: "never invent NVIDIA SPDM, BMC Redfish facts"), and the parser
//! refuses every input with [`ParseError::NotQualified`], which the pipeline reports as
//! `ID_UNSUPPORTED_EVIDENCE_FORMAT` at check 1. The collector half (feature `collect-bf3`, in
//! nv-stx-agent) waits for the BMC probe result (task 1, OD-ID-05 / OD-NET-19).

use crate::attest::{EvidenceParser, ParseError, ParsedEvidence};
use crate::evidence::EvidenceFormat;

/// Parser for `Bf3SpdmRedfishV1` evidence. Not qualified yet: refuses every input.
#[derive(Debug, Clone, Copy, Default)]
pub struct Bf3SpdmRedfishV1Parser;

impl EvidenceParser for Bf3SpdmRedfishV1Parser {
    fn format(&self) -> EvidenceFormat {
        EvidenceFormat::Bf3SpdmRedfishV1
    }

    fn parse(&self, _vendor_evidence: &[u8]) -> Result<ParsedEvidence, ParseError> {
        // SEAM-13 INV-ID-06: never succeed on a format that has not been qualified on real
        // evidence; a guess at the layout could accept unsigned or mis-located fields.
        Err(ParseError::NotQualified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No qualified positive exists yet (captured fixtures are a gated card step); every input,
    /// including empty bytes, is refused as not qualified.
    #[test]
    fn bf3_parser_not_qualified() {
        let p = Bf3SpdmRedfishV1Parser;
        assert_eq!(p.format(), EvidenceFormat::Bf3SpdmRedfishV1);
        for input in [&b""[..], &[0u8; 64][..], &[0xFFu8; 4096][..]] {
            assert!(matches!(p.parse(input), Err(ParseError::NotQualified)));
        }
    }
}
