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

use super::publication::{Body, bad, decode_body, encode_body, id};
use crate::error::MdCodecError;
use crate::key::{AdminScope, DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// `schema_id` of the Idempotency body (pilot allocation; 0x032D is NamespaceSecurityProfile's).
pub const IDEMPOTENCY_SCHEMA_ID: u16 = 0x032E;
/// `schema_version` of the Idempotency body.
pub const IDEMPOTENCY_SCHEMA_VERSION: u16 = 1;
/// The longest `operation`, in bytes (SEAM-17 §3.2 operation names).
pub const MAX_OPERATION_BYTES: usize = 128;
/// (S4.3) The longest stored `answer` (field 13), in bytes.
pub const MAX_ANSWER_BYTES: usize = 512;
/// (S4.3) The `status` of a two-phase route's record between its admit and its finish: the step was admitted (its
/// audit row committed) and its answer is not stored yet. A replay under the same key and digest is answered "in
/// progress", never the step's outcome.
pub const STATUS_ADMITTED: u32 = 202;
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
    /// (field 13, S4.3) The stored answer body of a two-phase route (the key-rewrap step), which a replay answers
    /// verbatim; at most [`MAX_ANSWER_BYTES`], empty for every one-phase route and under [`STATUS_ADMITTED`].
    #[prost(bytes = "vec", tag = "13")]
    pub answer: Vec<u8>,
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
        // SEAM-20 INV-ERR-24: (S4.3) a bounded stored answer, and none while the step is only admitted
        if self.answer.len() > MAX_ANSWER_BYTES
            || (self.status == STATUS_ADMITTED && !self.answer.is_empty())
        {
            return Err(bad(
                "idempotency answer is over its bound or stored while admitted",
            ));
        }
        Ok(())
    }
}

/// S6.23 M9-2 (R19 as amended to (A), XO-approved; the SEAM-03 owner's confirmation, 16 November 2026): the
/// Administrative AdminIdempotency family tag at system scope (families table row 0x0B), the same body as the
/// namespace one. Its only writer is CP-019's cluster-membership declare, in the declare's own transaction.
pub const FAMILY_ADMIN_IDEMPOTENCY: u8 = 0x0B;

/// The system-scope AdminIdempotency key `<administrative> 00 0B <actor_id> esc(<idem_key>)` of `actor`'s
/// `key_fingerprint` ([`idem_key_of`]).
///
/// # Errors
/// `MD_KEY_MALFORMED` for a zero actor.
pub fn system_idempotency_key(
    actor: &[u8; 16],
    key_fingerprint: &[u8; 8],
) -> Result<Vec<u8>, MdCodecError> {
    let mut k = KeyBuf::administrative(AdminScope::System, FAMILY_ADMIN_IDEMPOTENCY)?;
    k.id(actor)?.esc(idem_key_of(key_fingerprint).as_bytes());
    k.finish()
}

/// The key's header and its `(actor_id, idem_key)`, for a system-scope AdminIdempotency key only.
fn system_key(key: &[u8]) -> Result<(KeyHeader, [u8; 16], String), MdCodecError> {
    let (kh, mut r) = read_header(key)?;
    if kh.domain != DomainClass::Administrative
        || kh.admin_scope != Some(AdminScope::System)
        || kh.family != FAMILY_ADMIN_IDEMPOTENCY
    {
        return Err(bad("a key outside the system AdminIdempotency family"));
    }
    let actor = r.id()?;
    let idem = String::from_utf8(r.esc()?).map_err(|_| bad("idem_key is not text"))?;
    r.finish()?;
    Ok((kh, actor, idem))
}

/// The stored value of `body` at the system-scope key `key`, a new record (`record_revision` 1): the §3.5 header
/// (administrative domain, no owner stamp, no protection, no flags) over the checked body, whose actor and fingerprint
/// must be the key's.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family, a body that breaks a rule or names another key.
pub fn encode_system_idempotency(
    key: &[u8],
    body: &IdempotencyRecord,
) -> Result<Vec<u8>, MdCodecError> {
    let (kh, actor, idem) = system_key(key)?;
    if body.key_fields()? != (actor, idem) {
        return Err(bad("an idempotency body under another record's key"));
    }
    let h = ValueHeader {
        domain: DomainClass::Administrative,
        family: FAMILY_ADMIN_IDEMPOTENCY,
        protection: ValueProtection::None,
        schema_id: IDEMPOTENCY_SCHEMA_ID,
        schema_version: IDEMPOTENCY_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &encode_body(body)?)
}

/// The body of the stored `bytes` at the system-scope key `key` (header, schema, version, protection and flags checked,
/// then the body rules, then the body's own key fields against the key).
///
/// # Errors
/// `MD_VALUE_MALFORMED`.
pub fn decode_system_idempotency(
    key: &[u8],
    bytes: &[u8],
) -> Result<IdempotencyRecord, MdCodecError> {
    let (kh, actor, idem) = system_key(key)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != IDEMPOTENCY_SCHEMA_ID
        || v.header.schema_version != IDEMPOTENCY_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "a system idempotency record with another schema, protection or flags",
        ));
    }
    let body: IdempotencyRecord = decode_body(&v.body)?;
    if body.key_fields()? != (actor, idem) {
        return Err(bad("an idempotency body under another record's key"));
    }
    Ok(body)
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
            answer: Vec::new(),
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

    /// (S4.3) Field 13: ALLOW an admitted (202) record with no answer and a finished (200) one whose answer is at most
    /// 512 bytes, each round-tripping. DENY an
    /// answer of 513 bytes, and an answer stored while admitted.
    #[test]
    fn s43_answer_is_bounded_and_absent_while_admitted() {
        let admitted = IdempotencyRecord {
            status: STATUS_ADMITTED,
            ..rec()
        };
        let finished = IdempotencyRecord {
            answer: vec![b'x'; MAX_ANSWER_BYTES],
            ..rec()
        };
        for r in [&admitted, &finished] {
            let bytes = encode_body(r).unwrap();
            assert_eq!(&decode_body::<IdempotencyRecord>(&bytes).unwrap(), r);
        }
        for bad in [
            IdempotencyRecord {
                answer: vec![b'x'; MAX_ANSWER_BYTES + 1],
                ..rec()
            },
            IdempotencyRecord {
                answer: b"{}".to_vec(),
                ..admitted.clone()
            },
        ] {
            assert!(encode_body(&bad).is_err());
            let wire = prost::Message::encode_to_vec(&bad);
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

    /// S6.23 M9-2: the system-scope AdminIdempotency codec. ALLOW: a body round-trips under its own key
    /// `<administrative> 00 0B <actor> esc(<idem_key>)` at record revision 1. DENY: a body under another actor's or
    /// fingerprint's key, a tenant-scope or namespace key, a zero actor, a flipped value byte and a body that breaks a
    /// rule are each refused.
    #[test]
    fn s623_m9_2_the_system_idempotency_record_round_trips_under_its_own_key_only() {
        let fp = [0xA1, 0xB2, 0xC3, 0xD4, 0x01, 0x02, 0x03, 0x04];
        let key = system_idempotency_key(&[0x5A; 16], &fp).unwrap();
        assert_eq!(
            key.get(..4),
            Some(&[0x01, 0x20, 0x00, FAMILY_ADMIN_IDEMPOTENCY][..])
        );
        let v = encode_system_idempotency(&key, &rec()).unwrap();
        assert_eq!(decode_system_idempotency(&key, &v).unwrap(), rec());
        // DENY: another actor's or fingerprint's key
        let other_actor = system_idempotency_key(&[0x5B; 16], &fp).unwrap();
        let other_fp = system_idempotency_key(&[0x5A; 16], &[9; 8]).unwrap();
        for k in [&other_actor, &other_fp] {
            assert!(encode_system_idempotency(k, &rec()).is_err());
            assert!(decode_system_idempotency(k, &v).is_err());
        }
        // DENY: a tenant-scope administrative key and a namespace key of the same family
        let mut tenant = KeyBuf::administrative(AdminScope::Tenant([0x11; 16]), 0x0B).unwrap();
        tenant
            .id(&[0x5A; 16])
            .unwrap()
            .esc(idem_key_of(&fp).as_bytes());
        let mut ns = KeyBuf::namespace(&[0x11; 16], &[0x22; 16], 0x0B).unwrap();
        ns.id(&[0x5A; 16]).unwrap().esc(idem_key_of(&fp).as_bytes());
        for k in [tenant.finish().unwrap(), ns.finish().unwrap()] {
            assert!(encode_system_idempotency(&k, &rec()).is_err());
            assert!(decode_system_idempotency(&k, &v).is_err());
        }
        assert!(system_idempotency_key(&[0; 16], &fp).is_err());
        let mut flipped = v.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(decode_system_idempotency(&key, &flipped).is_err());
        let mut broken = rec();
        broken.status = 409;
        assert!(encode_system_idempotency(&key, &broken).is_err());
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
