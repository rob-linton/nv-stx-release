//! The `0xC010` `trust_policy` record (WP-D3-29 task 4; nv-stx3's SEAM-23 owner rulings D329t-R4/R5, 8 November 2026):
//! the console's one package trust policy (`S/trust`, SEAM-23 §3.17), a singleton upsert.
//!
//! - Payload v1 is JSON `{generation, synced_at_ms, policy_sha256, policy_b64}`. `policy_b64` holds EXACTLY the bytes
//!   of the accepted `PUT /v1/system/trust` body, so the digest and the view's `policy` come from them.
//! - Replay re-parses those bytes with [`TrustPolicy::from_json`] (the only parser) and checks the digest and the
//!   generation against them. A record that is damaged or no longer parses fails the open; it is never skipped.
//! - [`ConsoleStore::change_trust`] writes the record and its interim audit record as ONE durable batch, deciding under
//!   the store lock, so the caller's `If-Match` check and the append are one step.
//! - [`freshness`] is the one rule for "is this trust fresh" (SEAM-23 §3.17: `trust_synced_at` + `trust.max_age_s`,
//!   and the policy's own `freshness.expires_at_s`).

use nv_stx_auth::local::StoreError;
use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START, Frame};
use nv_stx_package::dsse::{b64_decode, b64_encode};
use nv_stx_package::trust::{PolicyClass, TrustPolicy};
use serde::{Deserialize, Serialize};

use super::{AuditRecord, ConsoleStore, PAYLOAD_V1, REC_AUDIT, REC_TRUST_POLICY, Rec, TxnError};

/// The console's stored trust policy.
#[derive(Clone, Debug)]
pub(crate) struct StoredTrust {
    /// The policy's generation (`policy.generation`), the `ETag`.
    pub(crate) generation: u64,
    /// `trust_synced_at` (Unix ms): the `issued_at_s` of the verified trust timestamp the policy's `freshness` came
    /// from (`crate::api::trust`), never the console's clock at the PUT.
    pub(crate) synced_at_ms: u64,
    /// SHA-256 of [`Self::bytes`].
    pub(crate) policy_sha256: [u8; 32],
    /// Exactly the accepted PUT body.
    pub(crate) bytes: Vec<u8>,
    /// [`Self::bytes`] parsed by [`TrustPolicy::from_json`].
    pub(crate) policy: TrustPolicy,
}

/// The JSON payload of `0xC010`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    generation: u64,
    synced_at_ms: u64,
    policy_sha256: String,
    policy_b64: String,
}

/// SHA-256 of `b`.
pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref());
    out
}

/// Lowercase hex of `b`.
pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The wire name of `c` (`schemas/formats/trust-policy.v1.schema.json`).
pub(crate) const fn class_name(c: PolicyClass) -> &'static str {
    match c {
        PolicyClass::Production => "production",
        PolicyClass::PreRelease => "pre-release",
        PolicyClass::Fixture => "fixture",
    }
}

impl StoredTrust {
    /// The record of the accepted body `bytes` (already parsed into `policy`), synced at `synced_at_ms`.
    pub(crate) fn new(bytes: Vec<u8>, policy: TrustPolicy, synced_at_ms: u64) -> Self {
        Self {
            generation: policy.generation,
            synced_at_ms,
            policy_sha256: sha256(&bytes),
            bytes,
            policy,
        }
    }

    /// The v1 payload; `None` only if it cannot be serialized.
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        serde_json::to_vec(&Payload {
            generation: self.generation,
            synced_at_ms: self.synced_at_ms,
            policy_sha256: hex(&self.policy_sha256),
            policy_b64: b64_encode(&self.bytes),
        })
        .ok()
    }

    /// Decodes a v1 payload: `None` when it is damaged, its digest or generation disagrees with its bytes, or the bytes
    /// no longer parse as a trust policy.
    pub(crate) fn decode(payload: &[u8]) -> Option<Self> {
        let p: Payload = serde_json::from_slice(payload).ok()?;
        let bytes = b64_decode(&p.policy_b64)?;
        if hex(&sha256(&bytes)) != p.policy_sha256 {
            return None;
        }
        // the only parser; a stored policy this build no longer accepts fails the open
        let policy = TrustPolicy::from_json(&bytes).ok()?;
        if policy.generation != p.generation {
            return None;
        }
        Some(Self::new(bytes, policy, p.synced_at_ms))
    }
}

/// Whether trust is fresh at `now_ms`, and the instant it stops being fresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Freshness {
    /// `now < synced_at + freshness_max_age_s` and `now < freshness.expires_at_s`.
    pub(crate) fresh: bool,
    /// The earlier of the two bounds (Unix ms).
    pub(crate) stale_after_ms: u64,
}

/// The freshness of `stored` at `now_ms` (Unix ms). Pure; the E2 executor's INV-CON-53 gate uses this rule. The age
/// bound counts from the root-signed issue time, so a re-PUT of an old timestamp never looks fresh.
// SEAM-23 INV-CON-53: trust older than trust.max_age_s (= SEAM-19 freshness_max_age_s) is not fresh
pub(crate) fn freshness(stored: &StoredTrust, now_ms: u64) -> Freshness {
    let by_age = stored
        .synced_at_ms
        .saturating_add(u64::from(stored.policy.freshness_max_age_s).saturating_mul(1000));
    let by_expiry = stored.policy.freshness.expires_at_s.saturating_mul(1000);
    let stale_after_ms = by_age.min(by_expiry);
    Freshness {
        fresh: now_ms < stale_after_ms,
        stale_after_ms,
    }
}

impl ConsoleStore {
    /// The stored trust policy, if any.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] if the store's lock is poisoned or the open was refused (a refused store replayed
    /// nothing, so "no policy" would be a guess).
    pub(crate) fn trust(&self) -> Result<Option<StoredTrust>, StoreError> {
        let s = self.live()?;
        Ok(s.trust.clone())
    }

    /// One trust change under the store lock: `f` reads the current policy and returns the next one with its audit
    /// record. Both are one durable batch (`fdatasync` before return) and are applied only once durable, so a failed
    /// write changes nothing, and `f`'s `If-Match` check sees exactly the state the write replaces.
    ///
    /// # Errors
    /// `f`'s error; [`TxnError::Store`] when the batch is refused before its first write or may or may not be durable
    /// (the next open's replay decides; nothing more is appended until then).
    pub(crate) fn change_trust<E>(
        &self,
        f: impl FnOnce(Option<&StoredTrust>) -> Result<(StoredTrust, AuditRecord), E>,
    ) -> Result<StoredTrust, TxnError<E>> {
        let mut s = self.live().map_err(TxnError::Store)?;
        let (next, audit) = f(s.trust.as_ref()).map_err(TxnError::Refused)?;
        if s.broken {
            return Err(TxnError::Store(StoreError::Unavailable));
        }
        // interim, as `change_admin`: con.trust.changed (0x000B0011) has no registered C1 kind yet, so this one record
        // stays the v1 interim record (read as legacy); it moves onto the C1 path when SEAM-18 registers the kind
        let (audit_type, audit_payload) = (
            REC_AUDIT,
            serde_json::to_vec(&audit).map_err(|_| TxnError::Store(StoreError::Unavailable))?,
        );
        let audit = Rec::Audit(audit);
        let trust_payload = next
            .encode()
            .ok_or(TxnError::Store(StoreError::Unavailable))?;
        let mut bytes = Vec::new();
        for (i, (flags, record_type, payload)) in [
            (FLAG_BATCH_START, REC_TRUST_POLICY, trust_payload),
            (FLAG_BATCH_END, audit_type, audit_payload),
        ]
        .into_iter()
        .enumerate()
        {
            let frame = Frame {
                flags,
                seq: s.next_seq.saturating_add(i as u64),
                record_type,
                payload_version: PAYLOAD_V1,
                payload,
            }
            .encode()
            .map_err(|_| TxnError::Store(StoreError::Unavailable))?;
            bytes.extend_from_slice(&frame);
        }
        // a failed write may or may not be durable: the next open's replay decides, and nothing more is appended;
        // write_batch poisons the store for this boot, so a same-boot restart never replays the page cache
        if super::write_batch(&mut s, &bytes).is_err() {
            s.broken = true;
            return Err(TxnError::Store(StoreError::OutcomeUnknown));
        }
        s.next_seq = s.next_seq.saturating_add(2);
        s.trust = Some(next.clone());
        s.enrollment.apply(audit);
        Ok(next)
    }
}
