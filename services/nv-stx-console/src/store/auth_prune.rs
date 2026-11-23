//! The `authorization_pruned` family of the console store (`0xC01C`; S5.16, nv-stx3's retention ruling M1, 23 November
//! 2026): one record per terminal device authorization the create's bounded retention removes, JSON
//! (`deny_unknown_fields`). Applying it removes the `0xC003` authorization of its ID, so a replay reproduces the pruned
//! set; it never changes the `0xC003` payload or that family's upsert. The writer prunes only terminal records (denied,
//! expired, cancelled, or pending past their expiry), never approved or redeemed ones (`crate::api::enroll`). A record
//! that does not decode, or names an ID in a non-canonical form, is damaged and fails the open like any other (nothing
//! is skipped). It is not a C1 audit event: the audit chain is never pruned.

use nv_stx_types::id::DeviceAuthorizationId;
use serde::{Deserialize, Serialize};

use super::enrollment::DeviceAuthorization;

/// One pruned device authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorizationPruning {
    /// The pruned authorization, `dz_…`.
    pub(crate) authorization: String,
    /// Unix milliseconds (the console's system clock).
    pub(crate) pruned_at_unix_ms: u64,
}

impl AuthorizationPruning {
    /// Whether every field is in its canonical form.
    fn valid(&self) -> bool {
        DeviceAuthorizationId::parse_text(&self.authorization)
            .is_ok_and(|id| id.to_text() == self.authorization)
    }

    pub(super) fn encode(&self) -> Option<Vec<u8>> {
        self.valid()
            .then(|| serde_json::to_vec(self).ok())
            .flatten()
    }

    pub(super) fn decode(payload: &[u8]) -> Option<Self> {
        serde_json::from_slice::<Self>(payload)
            .ok()
            .filter(Self::valid)
    }

    /// Removes the authorization of this ID from `authorizations` (an absent one is no change).
    pub(super) fn apply(self, authorizations: &mut Vec<DeviceAuthorization>) {
        authorizations.retain(|a| a.id != self.authorization);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)] // a test module; SEAM-01 §3.11

    use super::*;

    fn dz(b: u8) -> String {
        DeviceAuthorizationId::from_bytes([b; 16])
            .unwrap()
            .to_text()
    }

    /// ALLOW: a canonical record round-trips. DENY: a non-`dz_` ID, an unknown field or a non-JSON payload is refused
    /// by both directions (a damaged record, never applied).
    #[test]
    fn only_a_canonical_pruning_record_encodes_or_decodes() {
        let ok = AuthorizationPruning {
            authorization: dz(5),
            pruned_at_unix_ms: 7,
        };
        let bytes = ok.encode().unwrap();
        assert_eq!(AuthorizationPruning::decode(&bytes), Some(ok.clone()));
        let other_kind = AuthorizationPruning {
            authorization: nv_stx_types::id::NodeId::from_bytes([5; 16])
                .unwrap()
                .to_text(),
            ..ok.clone()
        };
        assert_eq!(other_kind.encode(), None);
        let unknown = format!(
            r#"{{"authorization":"{}","pruned_at_unix_ms":7,"extra":1}}"#,
            dz(5)
        );
        assert_eq!(AuthorizationPruning::decode(unknown.as_bytes()), None);
        assert_eq!(AuthorizationPruning::decode(b"not json"), None);
        let bad_id = br#"{"authorization":"dz_x","pruned_at_unix_ms":7}"#;
        assert_eq!(AuthorizationPruning::decode(bad_id), None);
    }
}
