//! The `cache_evicted` family of the console store (`0xC014`; WP-D3-29, SEAM-23 §3.16.4): one record per eviction of a
//! package-cache entry, JSON (`deny_unknown_fields`). Applying it removes the `0xC00D` entry of its digest; it never
//! changes the `0xC00D` payload or that family's upsert, so a later `0xC00D` for the same digest (a re-upload) adds
//! the entry again. A record that does not decode, or names a digest or administrator in a non-canonical form, is
//! damaged and fails the open like any other (nothing is skipped).

use nv_stx_types::id::PrincipalId;
use serde::{Deserialize, Serialize};

use super::enrollment::CacheEntry;

/// One eviction of a package-cache entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CacheEviction {
    /// The evicted entry's `ArtifactDigest`, `sha256:<64 lowercase hex>`.
    pub(crate) artifact: String,
    /// The administrator who evicted it, `pr_…`.
    pub(crate) evicted_by: String,
    /// Unix milliseconds (the console's system clock).
    pub(crate) evicted_at_unix_ms: u64,
}

/// The `<hex>` of `artifact` when it is exactly `sha256:` and 64 lowercase hex digits (the text form a cache entry
/// carries), else `None`.
pub(crate) fn canonical_digest_hex(artifact: &str) -> Option<&str> {
    artifact.strip_prefix("sha256:").filter(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

impl CacheEviction {
    /// Whether every field is in its canonical form.
    fn valid(&self) -> bool {
        canonical_digest_hex(&self.artifact).is_some()
            && PrincipalId::parse_text(&self.evicted_by).is_ok()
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

    /// Removes the entry of this digest from `cache` (an absent entry is no change).
    pub(super) fn apply(self, cache: &mut Vec<CacheEntry>) {
        cache.retain(|e| e.artifact != self.artifact);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)] // a test module; SEAM-01 §3.11

    use super::*;

    const D: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn pr() -> String {
        PrincipalId::from_bytes([3; 16]).unwrap().to_text()
    }

    /// ALLOW: a canonical record round-trips. DENY: an uppercase or short digest, a non-`pr_` actor, an unknown field
    /// or a non-JSON payload is refused by both directions (a damaged record, never applied).
    #[test]
    fn only_a_canonical_eviction_record_encodes_or_decodes() {
        let ok = CacheEviction {
            artifact: D.to_owned(),
            evicted_by: pr(),
            evicted_at_unix_ms: 7,
        };
        let bytes = ok.encode().unwrap();
        assert_eq!(CacheEviction::decode(&bytes), Some(ok.clone()));
        for bad in [
            CacheEviction {
                artifact: D.to_ascii_uppercase().replace("SHA256", "sha256"),
                ..ok.clone()
            },
            CacheEviction {
                artifact: "sha256:abc".to_owned(),
                ..ok.clone()
            },
            CacheEviction {
                evicted_by: "admin".to_owned(),
                ..ok.clone()
            },
        ] {
            assert!(bad.encode().is_none(), "{bad:?}");
            assert!(
                CacheEviction::decode(&serde_json::to_vec(&bad).unwrap()).is_none(),
                "{bad:?}"
            );
        }
        let mut extra: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        extra["pinned"] = serde_json::json!(true);
        assert!(CacheEviction::decode(&serde_json::to_vec(&extra).unwrap()).is_none());
        assert!(CacheEviction::decode(b"not json").is_none());
    }

    fn interim(kind: &str) -> crate::store::AuditRecord {
        crate::store::AuditRecord {
            kind: kind.to_owned(),
            at_unix_ms: 7,
            principal: Some(pr()),
            grant: None,
            device_authorization: None,
            node_id: None,
            outcome: format!("evicted:{D}"),
            target_principal: None,
            action: Some(36),
        }
    }

    /// ALLOW: the interim record of an unregistered kind (`con.package.evicted`, 0x000B0015 held) encodes as the v1
    /// `0xC00C` record and reads back as `Rec::Audit`. DENY (nv-stx4's ask): `InterimAudit` is never a way around C1, so
    /// a kind SEAM-18 has registered (checked against the registry here) refuses to encode and its batch writes nothing.
    #[test]
    fn an_interim_audit_record_encodes_only_for_an_unregistered_kind() {
        use nv_stx_telemetry::audit::kinds::KINDS;
        let registered = |n: &str| KINDS.iter().any(|k| k.name == n);
        assert!(!registered(crate::api::cache_evict::AUDIT_PACKAGE_EVICTED));
        let (t, v, p) = crate::store::Rec::InterimAudit(interim(
            crate::api::cache_evict::AUDIT_PACKAGE_EVICTED,
        ))
        .encode()
        .unwrap();
        assert_eq!((t, v), (crate::store::REC_AUDIT, 1));
        assert!(matches!(
            crate::store::Rec::decode(t, v, &p),
            Some(crate::store::Rec::Audit(a)) if a.kind == crate::api::cache_evict::AUDIT_PACKAGE_EVICTED
        ));
        for kind in ["con.device_group.changed", "mgt.session.created"] {
            assert!(registered(kind), "{kind} is a registered C1 kind");
            assert!(
                crate::store::Rec::InterimAudit(interim(kind))
                    .encode()
                    .is_none(),
                "{kind} encoded on the interim path"
            );
        }
    }
}
