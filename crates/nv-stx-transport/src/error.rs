//! Transport errors (SEAM-09 §6): the registered `TR_*` names.
//!
//! The conversion into `nv-stx-errors` (domain, kind, retry class) waits for SEAM-20's `schemas/errors/tr.v1.toml`
//! fragment; this module fixes only the names, which §6 owns.

/// One `TR_*` code of SEAM-09 §6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportError {
    Backpressure,
    ClientDescriptorInvalid,
    DescriptorInvalid,
    DeviceError,
    InspectionNotCovered,
    LeaseExpired,
    NativeFailure,
    NotEnabled,
    PathUnavailable,
    PeerLost,
    PeerNotAdmitted,
    PermitMismatch,
    ProtectionUnavailable,
    RequiresHttps,
    StaleGeneration,
    StreamTerminated,
    UnsupportedCapability,
}

impl TransportError {
    /// Every code, for registry checks.
    pub const ALL: [TransportError; 17] = [
        Self::Backpressure,
        Self::ClientDescriptorInvalid,
        Self::DescriptorInvalid,
        Self::DeviceError,
        Self::InspectionNotCovered,
        Self::LeaseExpired,
        Self::NativeFailure,
        Self::NotEnabled,
        Self::PathUnavailable,
        Self::PeerLost,
        Self::PeerNotAdmitted,
        Self::PermitMismatch,
        Self::ProtectionUnavailable,
        Self::RequiresHttps,
        Self::StaleGeneration,
        Self::StreamTerminated,
        Self::UnsupportedCapability,
    ];

    /// The registered name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Backpressure => "TR_BACKPRESSURE",
            Self::ClientDescriptorInvalid => "TR_CLIENT_DESCRIPTOR_INVALID",
            Self::DescriptorInvalid => "TR_DESCRIPTOR_INVALID",
            Self::DeviceError => "TR_DEVICE_ERROR",
            Self::InspectionNotCovered => "TR_INSPECTION_NOT_COVERED",
            Self::LeaseExpired => "TR_LEASE_EXPIRED",
            Self::NativeFailure => "TR_NATIVE_FAILURE",
            Self::NotEnabled => "TR_NOT_ENABLED",
            Self::PathUnavailable => "TR_PATH_UNAVAILABLE",
            Self::PeerLost => "TR_PEER_LOST",
            Self::PeerNotAdmitted => "TR_PEER_NOT_ADMITTED",
            Self::PermitMismatch => "TR_PERMIT_MISMATCH",
            Self::ProtectionUnavailable => "TR_PROTECTION_UNAVAILABLE",
            Self::RequiresHttps => "TR_REQUIRES_HTTPS",
            Self::StaleGeneration => "TR_STALE_GENERATION",
            Self::StreamTerminated => "TR_STREAM_TERMINATED",
            Self::UnsupportedCapability => "TR_UNSUPPORTED_CAPABILITY",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-09-data-transport.md");

    // The independent oracle is the seam document: the set of `TR_*` names in §6 equals this enum's, so a code
    // added, removed or renamed on either side fails here.
    #[test]
    fn the_codes_are_exactly_section_6s() {
        let s6 = SEAM
            .split("\n## 6 Failure semantics")
            .nth(1)
            .and_then(|r| r.split("\n## 7 ").next())
            .unwrap();
        let mut in_doc = BTreeSet::new();
        for (i, _) in s6.match_indices("`TR_") {
            let name: String = s6[i + 1..]
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || *c == '_')
                .collect();
            // `TR_*` in the prose is the family wildcard, not a code.
            if name.len() > "TR_".len() {
                in_doc.insert(name);
            }
        }
        let ours: BTreeSet<String> = TransportError::ALL
            .iter()
            .map(|e| e.code().to_string())
            .collect();
        assert_eq!(in_doc, ours);
        assert_eq!(ours.len(), 17);
    }
}
