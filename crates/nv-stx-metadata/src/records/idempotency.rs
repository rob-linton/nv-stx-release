//! SEAM-03 §3.4.4 / SEAM-17 §3.6 / SEAM-20 §3.16 (KMS slice 2e (ii-a2)): the namespace-domain Idempotency `0x0B` body v1
//! (`schema_id` 0x032E, a pilot allocation in MD's `0x03xx` range), the hand-written prost mirror of
//! `schemas/records/md/idempotency.v1.proto`.
//!
//! A cluster-authority management mutation's idempotency record, written in the same transaction as the mutation and
//! its T1 audit row (SEAM-17 §3.6 "Storage"). Only a committed success is recorded; a replay with the same
//! `binding_digest` answers the stored outcome, a different one is `ERR_IDEMPOTENCY_KEY_REUSED`. The key is
//! `(actor_id, idem_key)` with `idem_key` the lowercase hex of the SEAM-20 key fingerprint ([`idem_key_of`]): storage
//! never holds the `Idempotency-Key`. Decoding and encoding use [`super::publication::decode_body`] /
//! [`super::publication::encode_body`]: wire decode, the canonical re-encode check (R4), then [`Body::check`].

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the Idempotency body (pilot allocation; 0x032D is NamespaceSecurityProfile's).
pub const IDEMPOTENCY_SCHEMA_ID: u16 = 0x032E;
/// `schema_version` of the Idempotency body.
pub const IDEMPOTENCY_SCHEMA_VERSION: u16 = 1;
/// The longest `operation`, in bytes (SEAM-17 §3.2 operation names).
pub const MAX_OPERATION_BYTES: usize = 128;
/// The outbox partitions an audit position may name (SEAM-03 §3.12, `OUTBOX_PARTITIONS`).
const PARTITIONS: u32 = 256;

/// Idempotency body, namespace family `0x0B`, keyed `(actor_id:id128, idem_key:esc)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IdempotencyRecord {
    /// 16 B PrincipalId, non-zero; equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub actor_id: Vec<u8>,
    /// 8 B SEAM-20 key fingerprint; its lowercase hex is the key's `idem_key`.
    #[prost(bytes = "vec", tag = "2")]
    pub key_fingerprint: Vec<u8>,
    /// 32 B SEAM-20 binding digest, non-zero.
    #[prost(bytes = "vec", tag = "3")]
    pub binding_digest: Vec<u8>,
    /// The committed inner operation, 1-128 bytes.
    #[prost(string, tag = "4")]
    pub operation: String,
    /// The stored answer's HTTP status, 200..=299.
    #[prost(uint32, tag = "5")]
    pub status: u32,
    /// The answer's revision, >= 1 when present.
    #[prost(uint64, optional, tag = "6")]
    pub etag_revision: Option<u64>,
    /// 16 B CommitId of the writing transaction.
    #[prost(bytes = "vec", tag = "7")]
    pub commit_id: Vec<u8>,
    /// 16 B SEAM-18 event ID of the T1 audit row the transaction wrote.
    #[prost(bytes = "vec", tag = "8")]
    pub audit_event_id: Vec<u8>,
    /// That row's outbox partition.
    #[prost(uint32, tag = "9")]
    pub audit_partition: u32,
    /// That row's commit order, >= 1.
    #[prost(uint64, tag = "10")]
    pub audit_commit_order: u64,
    /// When the writer committed it, Unix ms, > 0.
    #[prost(int64, tag = "11")]
    pub committed_unix_ms: i64,
    /// (field 12) The 16-byte ID of the resource the mutation created, which a replay answers; empty when it created none.
    #[prost(bytes = "vec", tag = "12")]
    pub resource_id: Vec<u8>,
}

/// The key's `idem_key` for a key fingerprint: its 16 lowercase hex characters.
#[must_use]
pub fn idem_key_of(fingerprint: &[u8; 8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(16);
    for b in fingerprint {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// (S4.20 slice 1; SEAM-03 owner nv-stx5's ruling Q1) The `operation` of the LB adapter's `AppendMeterCheckpoint`
/// record: its `actor_id` is the checkpoint's `ProducerId` and its `key_fingerprint` the 32-byte SHA-256 of
/// `"nvstx.meter-ckpt.v1" ‖ boot_epoch ‖ seq`, so the key carries 256 bits (never an 8-byte fingerprint).
pub const METER_CHECKPOINT_OPERATION: &str = "md.lb.append_meter_checkpoint";

/// The key's `idem_key` for a meter append's 32-byte checkpoint digest: its 64 lowercase hex characters.
#[must_use]
pub fn meter_idem_key_of(digest: &[u8; 32]) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    s
}

impl IdempotencyRecord {
    /// The body's own key fields: the actor and the fingerprint's `idem_key`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` when either is malformed.
    pub fn key_fields(&self) -> Result<([u8; 16], String), MdCodecError> {
        let actor = <[u8; 16]>::try_from(self.actor_id.as_slice())
            .map_err(|_| bad("idempotency actor_id is not 16 bytes"))?;
        // (S4.20) a meter append's 32-byte checkpoint digest is its key's 64 hex characters
        if self.operation == METER_CHECKPOINT_OPERATION {
            let d = <[u8; 32]>::try_from(self.key_fingerprint.as_slice())
                .map_err(|_| bad("idempotency meter key is not 32 bytes"))?;
            return Ok((actor, meter_idem_key_of(&d)));
        }
        let fp = <[u8; 8]>::try_from(self.key_fingerprint.as_slice())
            .map_err(|_| bad("idempotency key_fingerprint is not 8 bytes"))?;
        Ok((actor, idem_key_of(&fp)))
    }
}

impl Body for IdempotencyRecord {
    const SCHEMA_ID: u16 = IDEMPOTENCY_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.actor_id,
            "idempotency actor_id is not a 16-byte non-zero id",
        )?;
        // SEAM-20 INV-ERR-24: an 8-byte SEAM-20 fingerprint, or (S4.20, nv-stx5's ruling Q1) the 32-byte checkpoint
        // digest of the LB adapter's meter append alone, so its key carries at least 128 bits
        let want = if self.operation == METER_CHECKPOINT_OPERATION {
            32
        } else {
            8
        };
        if self.key_fingerprint.len() != want {
            return Err(bad("idempotency key_fingerprint is not 8 bytes"));
        }
        if self.binding_digest.len() != 32 || self.binding_digest.iter().all(|b| *b == 0) {
            return Err(bad("idempotency binding_digest is not 32 non-zero bytes"));
        }
        if self.operation.is_empty() || self.operation.len() > MAX_OPERATION_BYTES {
            return Err(bad("idempotency operation is not 1-128 bytes"));
        }
        // SEAM-20 INV-ERR-24: only a committed success is recorded; a refusal records nothing
        if !(200..=299).contains(&self.status) {
            return Err(bad("idempotency status is not a 2xx"));
        }
        if self.etag_revision == Some(0) {
            return Err(bad("idempotency etag_revision is 0"));
        }
        id(
            &self.commit_id,
            "idempotency commit_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.audit_event_id,
            "idempotency audit_event_id is not a 16-byte non-zero id",
        )?;
        if self.audit_partition >= PARTITIONS || self.audit_commit_order == 0 {
            return Err(bad("idempotency audit position is malformed"));
        }
        if self.committed_unix_ms <= 0 {
            return Err(bad("idempotency committed_unix_ms is not positive"));
        }
        if !self.resource_id.is_empty() {
            id(
                &self.resource_id,
                "idempotency resource_id is not a 16-byte non-zero id",
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn rec() -> IdempotencyRecord {
        IdempotencyRecord {
            actor_id: vec![0x5A; 16],
            key_fingerprint: vec![0xA1, 0xB2, 0xC3, 0xD4, 0x01, 0x02, 0x03, 0x04],
            binding_digest: vec![0xD1; 32],
            operation: "metadata.namespace_security_profile.update".into(),
            status: 200,
            etag_revision: Some(2),
            commit_id: vec![0x77; 16],
            audit_event_id: vec![0xAE; 16],
            audit_partition: 0,
            audit_commit_order: 1,
            committed_unix_ms: 1_800_000_000_000,
            resource_id: Vec::new(),
        }
    }

    /// Field 12: ALLOW empty (no resource created) and a 16-byte non-zero id, which round-trips; DENY 15 bytes, 17 bytes
    /// and 16 zero bytes.
    #[test]
    fn resource_id_is_empty_or_one_id() {
        let created = IdempotencyRecord {
            resource_id: vec![0xB1; 16],
            ..rec()
        };
        let bytes = encode_body(&created).unwrap();
        assert_eq!(decode_body::<IdempotencyRecord>(&bytes).unwrap(), created);
        assert!(encode_body(&rec()).is_ok());
        for bad_id in [vec![0xB1; 15], vec![0xB1; 17], vec![0; 16]] {
            let r = IdempotencyRecord {
                resource_id: bad_id,
                ..rec()
            };
            assert!(encode_body(&r).is_err());
            let wire = prost::Message::encode_to_vec(&r);
            assert!(decode_body::<IdempotencyRecord>(&wire).is_err());
        }
    }

    #[test]
    fn a_record_round_trips_and_names_its_key() {
        let bytes = encode_body(&rec()).unwrap();
        assert_eq!(decode_body::<IdempotencyRecord>(&bytes).unwrap(), rec());
        let (actor, k) = rec().key_fields().unwrap();
        assert_eq!(actor, [0x5A; 16]);
        assert_eq!(k, "a1b2c3d401020304");
    }

    #[test]
    fn a_malformed_record_is_refused() {
        let edits: [fn(&mut IdempotencyRecord); 11] = [
            |r| r.actor_id = vec![0; 16],
            |r| r.key_fingerprint = vec![1; 7],
            |r| r.binding_digest = vec![0; 32],
            |r| r.operation.clear(),
            |r| r.operation = "a".repeat(129),
            |r| r.status = 409,
            |r| r.etag_revision = Some(0),
            |r| r.commit_id = vec![1; 15],
            |r| r.audit_event_id.clear(),
            |r| r.audit_partition = 256,
            |r| r.committed_unix_ms = 0,
        ];
        for (i, f) in edits.iter().enumerate() {
            let mut r = rec();
            f(&mut r);
            assert!(encode_body(&r).is_err(), "edit {i}");
        }
        let mut r = rec();
        r.audit_commit_order = 0;
        assert!(encode_body(&r).is_err());
        // R4: an unknown field (13, varint 1) appended to a valid body is refused, never stripped
        let mut extra = encode_body(&rec()).unwrap();
        extra.extend_from_slice(&[0x68, 0x01]);
        assert!(decode_body::<IdempotencyRecord>(&extra).is_err());
    }

    /// S4.20 slice 1 (nv-stx5's ruling Q1): ALLOW a meter append's 32-byte checkpoint digest, whose key is its 64 hex
    /// characters; DENY a 32-byte fingerprint under any other operation, and an 8-byte one under the meter operation.
    #[test]
    fn s420_a_meter_record_keys_by_its_full_digest_and_only_it() {
        let meter = IdempotencyRecord {
            key_fingerprint: (0..32).collect(),
            operation: METER_CHECKPOINT_OPERATION.into(),
            ..rec()
        };
        let bytes = encode_body(&meter).unwrap();
        assert_eq!(decode_body::<IdempotencyRecord>(&bytes).unwrap(), meter);
        let (_, k) = meter.key_fields().unwrap();
        assert_eq!(k.len(), 64);
        assert!(k.starts_with("000102030405"));
        let other = IdempotencyRecord {
            key_fingerprint: (0..32).collect(),
            ..rec()
        };
        assert!(encode_body(&other).is_err());
        let short = IdempotencyRecord {
            operation: METER_CHECKPOINT_OPERATION.into(),
            ..rec()
        };
        assert!(short.key_fields().is_err());
        assert!(encode_body(&short).is_err());
    }
}
