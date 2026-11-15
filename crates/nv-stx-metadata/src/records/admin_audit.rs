//! (S1.18 (C) slice 1, code first under the pilot; SEAM-18 §3.7 T2) The value bodies of the Administrative audit
//! families the T2 append and its sealer write (`schemas/telemetry/audit-head.v1.proto`; SEAM-18's high byte 0x12):
//! - AuditEvent `0x20`, `schema_id` 0x1202 v1: the SEAM-18 `AuditEvent` envelope bytes, stored verbatim
//!   ([`AdminAuditEvent`]);
//! - AuditHead `0x21`, `schema_id` 0x1203 v1: the head's `next_seq` ([`AdminAuditHead`]);
//! - AuditBatch `0x22`: SEAM-18's `AuditBatch` body (0x1201 v1) stored verbatim ([`AdminAuditBatch`], a newtype over
//!   [`AuditBatchBody`], so the body and its one schema ID stay one claim).
//!
//! MD never decodes or re-encodes the event or batch bytes (no `nv-stx-telemetry` edge, INV-MD-59).

use super::audit_batch::{AuditBatchBody, MAX_AUDIT_BATCH_BODY};
use super::publication::{Body, bad};
use crate::error::MdCodecError;

/// `schema_id` of the AuditEvent `0x20` body (SEAM-18's high byte, 0x12; the next free after AuditBatch's 0x1201).
pub const ADMIN_AUDIT_EVENT_SCHEMA_ID: u16 = 0x1202;
/// `schema_id` of the AuditHead `0x21` body.
pub const ADMIN_AUDIT_HEAD_SCHEMA_ID: u16 = 0x1203;
/// `schema_version` of both bodies.
pub const ADMIN_AUDIT_SCHEMA_VERSION: u16 = 1;

/// The largest event body (review M5 of the T2 note): one event must always fit a sealer batch, whose events are bounded
/// by `BATCH_BUDGET` = [`MAX_AUDIT_BATCH_BODY`] less 8 KiB for the batch's own fields, and each event costs its
/// length-prefix as well (4 bytes); a larger event could never be sealed and would wedge the stream behind it.
pub const MAX_ADMIN_AUDIT_EVENT_BODY: usize = MAX_AUDIT_BATCH_BODY - 8 * 1024 - 4;

/// One administrative audit event's encoded `AuditEvent` bytes, 1..=[`MAX_ADMIN_AUDIT_EVENT_BODY`], exactly as the
/// producer encoded them.
#[derive(Clone, PartialEq, Eq)]
pub struct AdminAuditEvent(Vec<u8>);

impl core::fmt::Debug for AdminAuditEvent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // an audit record names actors and targets: only the length is rendered
        f.debug_struct("AdminAuditEvent")
            .field("len", &self.0.len())
            .finish()
    }
}

impl AdminAuditEvent {
    /// Wraps encoded event bytes after the bound check.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an empty body or one above [`MAX_ADMIN_AUDIT_EVENT_BODY`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, MdCodecError> {
        // SEAM-03 INV-MD-38: never stored empty, never larger than a sealer batch can carry (review M5)
        if bytes.is_empty() || bytes.len() > MAX_ADMIN_AUDIT_EVENT_BODY {
            return Err(bad(
                "admin audit event outside 1..=MAX_ADMIN_AUDIT_EVENT_BODY bytes",
            ));
        }
        Ok(Self(bytes))
    }

    /// The event bytes, exactly as written.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The event bytes, exactly as written.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// AuditHead `0x21` body: the seq the stream's next event takes. A missing head row means 1.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AdminAuditHead {
    /// The next event's seq, `>= 1`.
    #[prost(uint64, tag = "1")]
    pub next_seq: u64,
}

impl Body for AdminAuditHead {
    const SCHEMA_ID: u16 = ADMIN_AUDIT_HEAD_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.next_seq == 0 {
            return Err(bad("admin audit head next_seq is 0"));
        }
        Ok(())
    }
}

/// AuditBatch `0x22` body: one sealed T2 batch, SEAM-18's `AuditBatch` bytes stored verbatim (the same bytes and the same
/// body as the namespace AuditBatch `0x90`, under the Administrative family).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AdminAuditBatch(pub AuditBatchBody);

impl AdminAuditBatch {
    /// The batch bytes, exactly as written.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    #[test]
    fn a_head_round_trips_and_a_zero_head_is_refused() {
        let h = AdminAuditHead { next_seq: 7 };
        let bytes = encode_body(&h).unwrap();
        assert_eq!(bytes, vec![0x08, 0x07]);
        assert_eq!(decode_body::<AdminAuditHead>(&bytes).unwrap(), h);
        // DENY: next_seq 0 (an empty body) is not a head
        assert!(encode_body(&AdminAuditHead { next_seq: 0 }).is_err());
        assert!(decode_body::<AdminAuditHead>(&[]).is_err());
    }

    #[test]
    fn an_event_body_is_bounded_by_the_batch_budget() {
        // ALLOW: the largest body
        AdminAuditEvent::new(vec![1; MAX_ADMIN_AUDIT_EVENT_BODY]).unwrap();
        // DENY: one byte more, and an empty body (review M5)
        assert!(AdminAuditEvent::new(vec![1; MAX_ADMIN_AUDIT_EVENT_BODY + 1]).is_err());
        assert!(AdminAuditEvent::new(Vec::new()).is_err());
        assert_eq!(MAX_ADMIN_AUDIT_EVENT_BODY, 63 * 1024 - 8 * 1024 - 4);
    }
}
