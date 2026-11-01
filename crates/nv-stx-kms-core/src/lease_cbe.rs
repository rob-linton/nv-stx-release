//! Canonical bytes of [`LeaseProposal`] (the `IssueLease` command payload) and [`LeaseRecord`] (the family 0x20
//! value): SEAM-22 §3.10 "Canonical encodings" (0.7), DM-CBE/1 (SEAM-02 §3.16), with the SEAM-15 §3.3 embedded forms.
//!
//! These are the plaintext bytes before SEK encryption (SEAM-22 §3.12). Every value has exactly one encoding, and a
//! decoder accepts only bytes its constructors would accept, so a member that replays the log or reopens the store
//! rebuilds the same values the leader wrote. Pure byte code with no I/O, no clock and no platform assumption
//! (operator directive D35: the KMS core carries no BlueField dependency).
//!
//! Encoding is fallible because the item list and `wrapped_dek_value` have bounds the Rust types do not carry
//! (64 items, SEAM-15 §3.24; a u16 length): a value outside them is refused at encode time, so every encoding decodes.

use std::fmt;

use nv_stx_kms_proto::keyref::{KEYREF_LEN, KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::{AuthorityStamp, KeySelector, KeyTransportReport};
use nv_stx_kms_proto::registry::{KeyOps, KmsClientRole, ReleaseMode};
use nv_stx_locks::{QualifiedNow, UnixMillis};
use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::error::DomainError;
use nv_stx_types::generation::{InstanceGeneration, KeyPolicyGeneration};
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, InstanceId, KeyRequestId, LeaseId, NodeId, RecordId,
};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;

use crate::policy::{
    AuditIndex, LeaseKind, LeaseProposal, LeaseRecord, LeaseState, PoolInfo, Recipient,
    RevocationSeq, RewrapItem, SessionFacts, UnwrapItem,
};

/// `LeaseProposal` v1 struct code (SEAM-22 §3.10, block `0x2280-0x22FF` for replicated command payloads).
pub const LEASE_PROPOSAL_STRUCT_CODE: u16 = 0x2280;
/// `LeaseRecord` v1 struct code (SEAM-22 §3.12, family 0x20).
pub const LEASE_RECORD_STRUCT_CODE: u16 = 0x2220;
/// The only schema version of both structs.
pub const LEASE_CBE_SCHEMA_VERSION: u16 = 1;
/// Most items an `Unwrap` or `Rewrap` entry may carry (SEAM-15 §3.24).
pub const MAX_ENTRY_ITEMS: u32 = 64;

const KEY_CONTEXT_LEN: usize = 40;
/// Smallest encoded `UnwrapItem`: bep 16 + key_context 40 + an empty value's length 2 + record_id 16.
const MIN_UNWRAP_ITEM: usize = 16 + KEY_CONTEXT_LEN + 2 + 16;
/// Smallest encoded `RewrapItem`: key_context 40 + an empty value's length 2.
const MIN_REWRAP_ITEM: usize = KEY_CONTEXT_LEN + 2;

const KIND_ACQUIRE: u16 = 0x0001;
const KIND_RENEW: u16 = 0x0002;
const KIND_DEK_BATCH: u16 = 0x0003;
const KIND_UNWRAP: u16 = 0x0004;
const KIND_REWRAP: u16 = 0x0005;

/// Why bytes were refused, or a value could not be encoded; the class order is the decoder's refusal order
/// (SEAM-22 §3.10 "Canonical encodings").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseCbeError {
    /// A struct code other than the expected one.
    StructCode(u16),
    /// A schema version other than 1.
    SchemaVersion(u16),
    /// Malformed DM-CBE in a field this module reads directly: truncation, trailing bytes or a bad `Option` tag.
    Malformed,
    /// An item count above 64 or above what the remaining bytes can hold.
    ItemCount(u32),
    /// An unknown variant code of a SEAM-22 enum.
    UnknownVariant {
        /// The enum.
        kind: &'static str,
        /// The code read.
        code: u16,
    },
    /// The named field's value is refused by its own rules (a zero ID, `KeyVersion` 0, an unknown SEAM-15 code, the
    /// `KeyDomain` column rule, `QualifiedNow`, `KeyRef v1`, `KeyTransportReport v1`, a zero generation, a value too
    /// long for its u16 length).
    Invalid(&'static str),
}

impl fmt::Display for LeaseCbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LeaseCbeError::StructCode(c) => write!(f, "StructCode(0x{c:04x})"),
            LeaseCbeError::SchemaVersion(v) => write!(f, "SchemaVersion({v})"),
            LeaseCbeError::Malformed => f.write_str("Malformed"),
            LeaseCbeError::ItemCount(n) => write!(f, "ItemCount({n})"),
            LeaseCbeError::UnknownVariant { kind, code } => {
                write!(f, "UnknownVariant({kind},0x{code:04x})")
            }
            LeaseCbeError::Invalid(field) => write!(f, "Invalid({field})"),
        }
    }
}

impl std::error::Error for LeaseCbeError {}

/// A primitive read by this module: any failure is malformed DM-CBE.
fn prim<T>(v: Result<T, DomainError>) -> Result<T, LeaseCbeError> {
    v.map_err(|_| LeaseCbeError::Malformed)
}

/// A typed value decoded through its own `Cbe` (and so its own rules): a failure names the field.
fn value<T: Cbe>(r: &mut Reader<'_>, field: &'static str) -> Result<T, LeaseCbeError> {
    T::decode(r).map_err(|_| LeaseCbeError::Invalid(field))
}

fn header(w: &mut Writer, code: u16) {
    w.u16(code);
    w.u16(LEASE_CBE_SCHEMA_VERSION);
}

// SEAM-22 INV-KMS-34: an unknown struct code or schema version is refused before any field is read.
fn read_header(r: &mut Reader<'_>, expected: u16) -> Result<(), LeaseCbeError> {
    let code = prim(r.u16())?;
    if code != expected {
        return Err(LeaseCbeError::StructCode(code));
    }
    let version = prim(r.u16())?;
    if version != LEASE_CBE_SCHEMA_VERSION {
        return Err(LeaseCbeError::SchemaVersion(version));
    }
    Ok(())
}

fn encode_recipient(w: &mut Writer, r: &Recipient) {
    r.node_id.encode(w);
    r.admitted_role.encode(w);
    r.role.encode(w);
    r.instance_id.encode(w);
    r.instance_generation.encode(w);
    r.admission_id.encode(w);
    w.raw(&r.client_spki_sha256);
}

fn decode_recipient(r: &mut Reader<'_>) -> Result<Recipient, LeaseCbeError> {
    Ok(Recipient {
        node_id: value::<NodeId>(r, "recipient.node_id")?,
        admitted_role: value::<ServiceRole>(r, "recipient.admitted_role")?,
        role: value::<KmsClientRole>(r, "recipient.role")?,
        instance_id: value::<InstanceId>(r, "recipient.instance_id")?,
        instance_generation: value::<InstanceGeneration>(r, "recipient.instance_generation")?,
        admission_id: value::<AdmissionId>(r, "recipient.admission_id")?,
        client_spki_sha256: prim(r.array())?,
    })
}

/// Writes the item count after checking it against the limit (`items` may not be longer than 64).
fn encode_count(w: &mut Writer, len: usize) -> Result<(), LeaseCbeError> {
    let n = u32::try_from(len).unwrap_or(u32::MAX);
    if n > MAX_ENTRY_ITEMS {
        return Err(LeaseCbeError::ItemCount(n));
    }
    w.u32(n);
    Ok(())
}

/// Reads an item count; refused above 64 or above what the remaining bytes can hold, before any allocation.
// SEAM-22 INV-KMS-34: an untrusted count never sizes an allocation the input cannot back.
fn decode_count(r: &mut Reader<'_>, min_item: usize) -> Result<usize, LeaseCbeError> {
    let n = prim(r.u32())?;
    let len = usize::try_from(n).map_err(|_| LeaseCbeError::ItemCount(n))?;
    if n > MAX_ENTRY_ITEMS || len.saturating_mul(min_item) > r.remaining() {
        return Err(LeaseCbeError::ItemCount(n));
    }
    Ok(len)
}

fn encode_value16(w: &mut Writer, v: &[u8]) -> Result<(), LeaseCbeError> {
    w.bytes16(v)
        .map_err(|_| LeaseCbeError::Invalid("wrapped_dek_value"))
}

fn encode_kind(w: &mut Writer, kind: &LeaseKind) -> Result<(), LeaseCbeError> {
    match kind {
        LeaseKind::Acquire => w.u16(KIND_ACQUIRE),
        LeaseKind::Renew => w.u16(KIND_RENEW),
        LeaseKind::DekBatch {
            count,
            bep,
            suite_code,
            wrapped_digest,
        } => {
            w.u16(KIND_DEK_BATCH);
            w.u16(*count);
            bep.encode(w);
            w.u16(*suite_code);
            w.raw(wrapped_digest);
        }
        LeaseKind::Unwrap { items } => {
            w.u16(KIND_UNWRAP);
            encode_count(w, items.len())?;
            for it in items {
                it.bep.encode(w);
                w.raw(&it.key_context);
                encode_value16(w, &it.wrapped_dek_value)?;
                it.record_id.encode(w);
            }
        }
        LeaseKind::Rewrap { to, items } => {
            w.u16(KIND_REWRAP);
            w.u64(to.get());
            encode_count(w, items.len())?;
            for it in items {
                w.raw(&it.key_context);
                encode_value16(w, &it.wrapped_dek_value)?;
            }
        }
    }
    Ok(())
}

fn decode_kind(r: &mut Reader<'_>) -> Result<LeaseKind, LeaseCbeError> {
    match prim(r.u16())? {
        KIND_ACQUIRE => Ok(LeaseKind::Acquire),
        KIND_RENEW => Ok(LeaseKind::Renew),
        KIND_DEK_BATCH => Ok(LeaseKind::DekBatch {
            count: prim(r.u16())?,
            bep: value::<BucketEncryptionProfileId>(r, "kind.bep")?,
            suite_code: prim(r.u16())?,
            wrapped_digest: prim(r.array())?,
        }),
        KIND_UNWRAP => {
            let n = decode_count(r, MIN_UNWRAP_ITEM)?;
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                items.push(UnwrapItem {
                    bep: value::<BucketEncryptionProfileId>(r, "items.bep")?,
                    key_context: prim(r.array())?,
                    wrapped_dek_value: prim(r.bytes16())?.to_vec(),
                    record_id: value::<RecordId>(r, "items.record_id")?,
                });
            }
            Ok(LeaseKind::Unwrap { items })
        }
        KIND_REWRAP => {
            let to =
                KeyVersion::new(prim(r.u64())?).map_err(|_| LeaseCbeError::Invalid("kind.to"))?;
            let n = decode_count(r, MIN_REWRAP_ITEM)?;
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                items.push(RewrapItem {
                    key_context: prim(r.array())?,
                    wrapped_dek_value: prim(r.bytes16())?.to_vec(),
                });
            }
            Ok(LeaseKind::Rewrap { to, items })
        }
        // SEAM-22 INV-KMS-34: an unknown kind is refused, never mapped to a neighbour.
        code => Err(LeaseCbeError::UnknownVariant {
            kind: "LeaseKind",
            code,
        }),
    }
}

const fn lease_state_code(s: LeaseState) -> u16 {
    match s {
        LeaseState::Active => 0x0001,
        LeaseState::Released => 0x0002,
        LeaseState::Revoked => 0x0003,
        LeaseState::Expired => 0x0004,
    }
}

fn decode_lease_state(r: &mut Reader<'_>) -> Result<LeaseState, LeaseCbeError> {
    match prim(r.u16())? {
        0x0001 => Ok(LeaseState::Active),
        0x0002 => Ok(LeaseState::Released),
        0x0003 => Ok(LeaseState::Revoked),
        0x0004 => Ok(LeaseState::Expired),
        code => Err(LeaseCbeError::UnknownVariant {
            kind: "LeaseState",
            code,
        }),
    }
}

impl LeaseProposal {
    /// The `LeaseProposal` v1 bytes (struct `0x2280`).
    ///
    /// # Errors
    /// `ItemCount` for more than 64 items; `Invalid("wrapped_dek_value")` for a value longer than 65 535 bytes.
    pub fn to_cbe_bytes(&self) -> Result<Vec<u8>, LeaseCbeError> {
        let mut w = Writer::new();
        header(&mut w, LEASE_PROPOSAL_STRUCT_CODE);
        self.request_id.encode(&mut w);
        w.raw(&self.body_digest);
        self.lease_id.encode(&mut w);
        let s = &self.session;
        encode_recipient(&mut w, &s.recipient);
        s.admission_expires.encode(&mut w);
        s.evidence_expires.encode(&mut w);
        w.u64(s.admission_feed_generation);
        s.scope.encode(&mut w);
        s.transport.encode(&mut w);
        encode_kind(&mut w, &self.kind)?;
        self.domain.encode(&mut w);
        self.selector.encode(&mut w);
        self.ops.encode(&mut w);
        self.mode.encode(&mut w);
        w.u32(self.requested_ttl_ms);
        self.leader_received_at.encode(&mut w);
        Ok(w.into_bytes())
    }

    /// Decodes exactly one `LeaseProposal` v1.
    ///
    /// # Errors
    /// The first refusal in the SEAM-22 §3.10 order, as a [`LeaseCbeError`].
    pub fn from_cbe_bytes(bytes: &[u8]) -> Result<Self, LeaseCbeError> {
        let mut r = Reader::new(bytes);
        read_header(&mut r, LEASE_PROPOSAL_STRUCT_CODE)?;
        let request_id = value::<KeyRequestId>(&mut r, "request_id")?;
        let body_digest = prim(r.array())?;
        let lease_id = value::<LeaseId>(&mut r, "lease_id")?;
        let session = SessionFacts {
            recipient: decode_recipient(&mut r)?,
            admission_expires: value::<UnixMillis>(&mut r, "session.admission_expires")?,
            evidence_expires: value::<UnixMillis>(&mut r, "session.evidence_expires")?,
            admission_feed_generation: prim(r.u64())?,
            scope: value::<NamespaceScope>(&mut r, "session.scope")?,
            transport: value::<KeyTransportReport>(&mut r, "session.transport")?,
        };
        let kind = decode_kind(&mut r)?;
        let p = LeaseProposal {
            request_id,
            body_digest,
            lease_id,
            session,
            kind,
            domain: value::<KeyDomain>(&mut r, "domain")?,
            selector: value::<KeySelector>(&mut r, "selector")?,
            ops: value::<KeyOps>(&mut r, "ops")?,
            mode: value::<ReleaseMode>(&mut r, "mode")?,
            requested_ttl_ms: prim(r.u32())?,
            leader_received_at: value::<QualifiedNow>(&mut r, "leader_received_at")?,
        };
        prim(r.finish())?;
        Ok(p)
    }
}

impl LeaseRecord {
    /// The `LeaseRecord` v1 bytes (struct `0x2220`, the SEAM-22 §3.10 field order).
    pub fn to_cbe_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        header(&mut w, LEASE_RECORD_STRUCT_CODE);
        self.lease_id.encode(&mut w);
        w.raw(&self.key.to_bytes());
        self.ops.encode(&mut w);
        self.mode.encode(&mut w);
        encode_recipient(&mut w, &self.recipient);
        self.request_id.encode(&mut w);
        self.issued.encode(&mut w);
        self.issued_at.encode(&mut w);
        w.u32(self.ttl_ms);
        w.u32(self.renewals);
        w.u16(lease_state_code(self.state));
        w.u64(self.revocation_seq_at_issue.0);
        self.policy_generation.encode(&mut w);
        w.raw(&self.transport_digest);
        match &self.pool {
            None => w.u8(0x00),
            Some(pool) => {
                w.u8(0x01);
                w.u16(pool.count);
                w.raw(&pool.wrapped_digest);
            }
        }
        w.u64(self.audit.0);
        w.into_bytes()
    }

    /// Decodes exactly one `LeaseRecord` v1.
    ///
    /// # Errors
    /// The first refusal in the SEAM-22 §3.10 order, as a [`LeaseCbeError`].
    pub fn from_cbe_bytes(bytes: &[u8]) -> Result<Self, LeaseCbeError> {
        let mut r = Reader::new(bytes);
        read_header(&mut r, LEASE_RECORD_STRUCT_CODE)?;
        let lease_id = value::<LeaseId>(&mut r, "lease_id")?;
        let key = KeyRef::from_bytes(prim(r.take(KEYREF_LEN))?)
            .map_err(|_| LeaseCbeError::Invalid("key"))?;
        let ops = value::<KeyOps>(&mut r, "ops")?;
        let mode = value::<ReleaseMode>(&mut r, "mode")?;
        let recipient = decode_recipient(&mut r)?;
        let request_id = value::<KeyRequestId>(&mut r, "request_id")?;
        let issued = value::<AuthorityStamp>(&mut r, "issued")?;
        let issued_at = value::<QualifiedNow>(&mut r, "issued_at")?;
        let ttl_ms = prim(r.u32())?;
        let renewals = prim(r.u32())?;
        let state = decode_lease_state(&mut r)?;
        let revocation_seq_at_issue = RevocationSeq(prim(r.u64())?);
        let policy_generation = value::<KeyPolicyGeneration>(&mut r, "policy_generation")?;
        let transport_digest = prim(r.array())?;
        let pool = match prim(r.u8())? {
            0x00 => None,
            0x01 => Some(PoolInfo {
                count: prim(r.u16())?,
                wrapped_digest: prim(r.array())?,
            }),
            _ => return Err(LeaseCbeError::Malformed),
        };
        let audit = AuditIndex(prim(r.u64())?);
        prim(r.finish())?;
        Ok(LeaseRecord {
            lease_id,
            key,
            ops,
            mode,
            recipient,
            request_id,
            issued,
            issued_at,
            ttl_ms,
            renewals,
            state,
            revocation_seq_at_issue,
            policy_generation,
            transport_digest,
            pool,
            audit,
        })
    }
}
