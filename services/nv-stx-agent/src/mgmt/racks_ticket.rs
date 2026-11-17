//! S4.21 tasks 3-4: the agent's fast-session ticket issuer (SEAM-18 §3.22 `racks-session.v1`; OD-TEL-19 interim).
//!
//! INTERIM (XO ruling 1 of 15 November 2026; SEAM-13's ticket issuer key later): one Ed25519 key per agent start,
//! drawn from aws-lc-rs's CSPRNG and held only in this process's memory: never written, logged or shown in `Debug`.
//! Its public key goes to CP-020 with every ticket request over the existing management session, and CP-020 accepts
//! only the key of its current session, so an agent restart invalidates every ticket issued before it.
//!
//! The ticket is `rst1.<hex payload>.<hex signature>`: the payload is the JSON object below, the signature Ed25519
//! over [`SIGNING_CONTEXT`] ‖ payload. CP-020 (`nv_stx_cp_020_rack_telemetry::fast`) verifies the payload bytes as sent
//! and reads them only after the signature verifies. `not_before` and `expires` are nanoseconds on the publisher's
//! monotonic clock, as CP-020 reported it in the same dispatch: the agent needs no wall clock (XO ruling TT-A1).

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};
use serde_json::json;

/// The domain separation the signature covers before the payload (CP-020's `TICKET_SIGNING_CONTEXT`).
pub(crate) const SIGNING_CONTEXT: &[u8] = b"nvstx.racks-session.v1\0";

/// The ticket text's prefix.
pub(crate) const PREFIX: &str = "rst1.";

/// A ticket's lifetime, 300 s (SEAM-18 §3.22 [PROPOSED]).
pub(crate) const LIFETIME_NS: u64 = 300 * 1_000_000_000;

/// Lowercase hex.
pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// The agent's per-start issuer key.
pub(crate) struct TicketKey {
    pair: Ed25519KeyPair,
    public: [u8; 32],
    id: [u8; 8],
}

impl std::fmt::Debug for TicketKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-18 INV-TEL-07: the key is S5; only its public ID is shown
        f.debug_struct("TicketKey")
            .field("key_id", &hex(&self.id))
            .finish_non_exhaustive()
    }
}

impl TicketKey {
    /// A fresh key from the CSPRNG, or `None` when it fails (the sessions route then answers 503).
    pub(crate) fn generate() -> Option<Self> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).ok()?;
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).ok()?;
        let public: [u8; 32] = pair.public_key().as_ref().try_into().ok()?;
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &public);
        let id: [u8; 8] = d.as_ref().get(..8)?.try_into().ok()?;
        Some(Self { pair, public, id })
    }

    /// The public key, 32 bytes.
    pub(crate) fn public(&self) -> [u8; 32] {
        self.public
    }

    /// The key's ID: the first 8 bytes of SHA-256 over the public key.
    pub(crate) fn id(&self) -> [u8; 8] {
        self.id
    }

    /// The ticket text over `payload`.
    pub(crate) fn sign(&self, payload: &[u8]) -> String {
        let mut m = Vec::with_capacity(SIGNING_CONTEXT.len() + payload.len());
        m.extend_from_slice(SIGNING_CONTEXT);
        m.extend_from_slice(payload);
        let sig = self.pair.sign(&m);
        format!("{PREFIX}{}.{}", hex(payload), hex(sig.as_ref()))
    }
}

/// What a ticket names (SEAM-18 §3.22 table): this slice issues only `view` `rack_rollup`, no shards and
/// `client_kind` `native`.
pub(crate) struct Grant<'a> {
    pub(crate) ticket_id: [u8; 16],
    pub(crate) principal: PrincipalId,
    pub(crate) tenant: TenantId,
    pub(crate) namespace: NamespaceId,
    /// From CP-020's answer, as it sent them (lowercase hex).
    pub(crate) publisher_id: &'a str,
    pub(crate) publisher_boot: &'a str,
    pub(crate) endpoint_digest: &'a str,
    /// CP-020's monotonic now, ns.
    pub(crate) not_before: u64,
}

impl Grant<'_> {
    /// The expiry, [`LIFETIME_NS`] after `not_before`.
    pub(crate) fn expires(&self) -> u64 {
        self.not_before.saturating_add(LIFETIME_NS)
    }

    /// The payload's JSON bytes, signed by `key`'s ID.
    pub(crate) fn payload(&self, key: &TicketKey) -> Vec<u8> {
        json!({
            "v": 1,
            "ticket_id": hex(&self.ticket_id),
            "key_id": hex(&key.id()),
            "principal": self.principal.to_text(),
            "tenant": self.tenant.to_text(),
            "namespace": self.namespace.to_text(),
            "view": "rack_rollup",
            "publisher_id": self.publisher_id,
            "publisher_boot": self.publisher_boot,
            "endpoint_digest": self.endpoint_digest,
            "shards": [],
            "client_kind": "native",
            "not_before": self.not_before.to_string(),
            "expires": self.expires().to_string(),
        })
        .to_string()
        .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_starts_draw_two_keys_and_debug_shows_only_the_id() {
        let a = TicketKey::generate().unwrap();
        let b = TicketKey::generate().unwrap();
        assert_ne!(a.public(), b.public());
        let s = format!("{a:?}");
        assert!(s.contains(&hex(&a.id())));
        assert!(!s.contains(&hex(&a.public())));
    }

    #[test]
    fn a_ticket_verifies_under_its_own_key_only() {
        let a = TicketKey::generate().unwrap();
        let b = TicketKey::generate().unwrap();
        let t = a.sign(b"{}");
        let (p, s) = t.trim_start_matches(PREFIX).split_once('.').unwrap();
        assert_eq!(p, hex(b"{}"));
        let sig: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        let mut m = SIGNING_CONTEXT.to_vec();
        m.extend_from_slice(b"{}");
        let verify = |k: &TicketKey| {
            aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, k.public())
                .verify(&m, &sig)
                .is_ok()
        };
        assert!(verify(&a));
        assert!(!verify(&b));
    }
}
