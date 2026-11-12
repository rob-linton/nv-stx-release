//! Metering evidence v1 (SEAM-25 §3.8, §3.9, §3.21): the `metering.evidence` outbox payload, hand-written with prost
//! from `schemas/records/bil/metering-evidence.v1.proto` (field numbers and types are that file's), plus [`encode`]
//! and [`decode`] with the file's rules.
//!
//! - An unknown `schema_version` (read from the wire before any decode), a `body` this reader does not know (a later
//!   additive member decodes to none), or a meter ordinal outside the catalogue is [`EvidenceError::Unsupported`]
//!   (`BIL_EVIDENCE_UNSUPPORTED`): intake stops the cursor and never skips the event (§5, §6). Unknown fields inside
//!   a known message are additive within v1 and are ignored, as protobuf ignores them.
//! - Bytes that do not decode, an event over [`MAX_EVIDENCE_BYTES`], or a field outside its bound is
//!   [`EvidenceError::Rejected`] (`BIL_EVIDENCE_REJECTED`). Every body's `time_quality` must be a SEAM-06 code,
//!   [`TIME_QUALITY_CODES`] (owner ruling STOP-1).
//!
//! The payload carries no object key, version ID, user metadata, tags, ACLs or content (INV-BIL-29): no field here can
//! hold one. Each body carries only its kind of meter (owner review of #983). Not yet here: the `LifecycleTransition`
//! codes past 1 and 2 (transition 0 is refused; §3.8 numbers them in the daily docs PR) and the intake checks that
//! need state (cumulative, assignment). `MeterCounterSet` and the epoch packing are [`crate::producer`]'s; the
//! checkpoint position classifier is [`crate::ledger`]'s.

use prost::Message;

use crate::meter::{Aggregation, MeterEvidenceSource, MeterOrdinal, by_ordinal};

/// `MeteringEvidence.schema_version` of this module.
pub const SCHEMA_VERSION: u32 = 1;
/// The SEAM-03 outbox payload limit.
pub const MAX_EVIDENCE_BYTES: usize = 16 * 1024;
/// `LifecycleDelta.deltas` holds at most this many entries.
pub const MAX_LIFECYCLE_DELTAS: usize = 4;
/// A checkpoint part carries at most this many series (≤ 95 B each encoded, so ≤ 16 KiB).
pub const MAX_SERIES_PER_PART: usize = 160;
/// A checkpoint has at most this many parts (8,192 series / 160).
pub const MAX_PARTS: u32 = 52;
/// Length of every 16-byte identity field.
pub const ID_LEN: usize = 16;
/// The SEAM-18 `ProducerKind` codes that may produce billing evidence: `LbRelay`, `StorageWorker`, `ExtensionHost`.
pub const EVIDENCE_PRODUCER_KINDS: [u32; 3] = [1, 2, 6];

/// `MeteringBoundary.kind`.
pub mod boundary_kind {
    pub const ENABLED: u32 = 1;
    pub const DISABLED: u32 = 2;
    pub const NAMESPACE_CLOSED: u32 = 3;
    pub const RESTORED: u32 = 4;
}

/// The event payload.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct MeteringEvidence {
    #[prost(uint32, tag = "1")]
    pub schema_version: u32,
    #[prost(oneof = "Body", tags = "2, 3, 4, 5, 6")]
    pub body: Option<Body>,
}

/// `MeteringEvidence.body`.
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum Body {
    #[prost(message, tag = "2")]
    Lifecycle(LifecycleDelta),
    #[prost(message, tag = "3")]
    Counter(CounterCheckpoint),
    #[prost(message, tag = "4")]
    Transfer(AttributionTransfer),
    #[prost(message, tag = "5")]
    Boundary(MeteringBoundary),
    #[prost(message, tag = "6")]
    Reconcile(ReconcileDelta),
}

/// §3.8: a lifecycle transition's level deltas, written by the kernel in the committing transaction.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct LifecycleDelta {
    #[prost(bytes = "vec", tag = "1")]
    pub bucket_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub owner_principal: Vec<u8>,
    /// Empty = anonymous.
    #[prost(bytes = "vec", tag = "3")]
    pub actor_principal: Vec<u8>,
    #[prost(uint32, tag = "4")]
    pub transition: u32,
    #[prost(message, repeated, tag = "5")]
    pub deltas: Vec<LevelDelta>,
    #[prost(int64, tag = "6")]
    pub effective_ms: i64,
    #[prost(uint32, tag = "7")]
    pub time_quality: u32,
    /// `CommitId` or `UploadId`, opaque; never exported (§3.20).
    #[prost(bytes = "vec", tag = "8")]
    pub commit_ref: Vec<u8>,
}

/// One meter's level change (bytes or a version count).
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct LevelDelta {
    #[prost(uint32, tag = "1")]
    pub meter_ordinal: u32,
    #[prost(sint64, tag = "2")]
    pub delta: i64,
}

/// §3.8: enable/disable, namespace closed, restore promotion.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct MeteringBoundary {
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(int64, tag = "2")]
    pub effective_ms: i64,
    #[prost(uint32, tag = "3")]
    pub time_quality: u32,
    #[prost(uint64, tag = "4")]
    pub config_generation: u64,
    /// `Restored` only: SEAM-24 `RestoreId`.
    #[prost(bytes = "vec", tag = "5")]
    pub restore_id: Vec<u8>,
    /// `Restored` only.
    #[prost(message, repeated, tag = "6")]
    pub levels: Vec<BucketLevels>,
}

/// A bucket's restored levels.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BucketLevels {
    #[prost(bytes = "vec", tag = "1")]
    pub bucket_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub owner_principal: Vec<u8>,
    #[prost(message, repeated, tag = "3")]
    pub levels: Vec<LevelDelta>,
}

/// §3.8/§3.13: a SEAM-21 quota reconciliation correction.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ReconcileDelta {
    #[prost(bytes = "vec", tag = "1")]
    pub bucket_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub owner_principal: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub reconciliation_id: Vec<u8>,
    #[prost(uint64, tag = "4")]
    pub reconciliation_generation: u64,
    #[prost(int64, tag = "5")]
    pub effective_ms: i64,
    #[prost(uint32, tag = "6")]
    pub time_quality: u32,
    #[prost(message, repeated, tag = "7")]
    pub drift: Vec<LevelDelta>,
}

/// §3.9: a producer's sealed counter checkpoint (one part).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CounterCheckpoint {
    #[prost(bytes = "vec", tag = "1")]
    pub producer_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub producer_kind: u32,
    #[prost(uint32, tag = "3")]
    pub producer_index: u32,
    /// SEAM-18 `ProducerEpoch` packed as `(boot_seq << 32) | boot_nonce`.
    #[prost(fixed64, tag = "4")]
    pub boot_epoch: u64,
    #[prost(uint64, tag = "5")]
    pub seq: u64,
    #[prost(int64, tag = "6")]
    pub interval_start_ms: i64,
    #[prost(int64, tag = "7")]
    pub interval_end_ms: i64,
    #[prost(uint64, tag = "8")]
    pub monotonic_elapsed_ms: u64,
    #[prost(uint32, tag = "9")]
    pub time_quality: u32,
    #[prost(bool, tag = "10")]
    pub r#final: bool,
    #[prost(uint32, tag = "11")]
    pub part: u32,
    #[prost(uint32, tag = "12")]
    pub parts: u32,
    #[prost(uint64, tag = "13")]
    pub topology_generation: u64,
    #[prost(message, repeated, tag = "14")]
    pub series: Vec<SeriesDelta>,
}

/// One series of a checkpoint.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SeriesDelta {
    /// Empty = none.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket_id: Vec<u8>,
    /// Empty = anonymous.
    #[prost(bytes = "vec", tag = "2")]
    pub principal_id: Vec<u8>,
    #[prost(uint32, tag = "3")]
    pub principal_kind: u32,
    /// Empty = none (plugin meters carry their binding).
    #[prost(bytes = "vec", tag = "4")]
    pub binding_id: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub binding_generation: u64,
    #[prost(uint32, tag = "6")]
    pub meter_ordinal: u32,
    #[prost(uint64, tag = "7")]
    pub delta: u64,
    #[prost(uint64, tag = "8")]
    pub cumulative: u64,
}

/// §3.21: a bucket ownership transfer.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct AttributionTransfer {
    #[prost(bytes = "vec", tag = "1")]
    pub bucket_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub from_owner: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub to_owner: Vec<u8>,
    #[prost(int64, tag = "4")]
    pub effective_ms: i64,
    #[prost(uint32, tag = "5")]
    pub time_quality: u32,
    #[prost(message, repeated, tag = "6")]
    pub levels: Vec<LevelDelta>,
    #[prost(bytes = "vec", tag = "7")]
    pub transfer_operation: Vec<u8>,
}

/// Why an evidence payload was refused; the string is the SEAM-25 error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceError {
    /// An unknown `schema_version` or body: intake stops the cursor.
    Unsupported(&'static str),
    /// Undecodable, oversized or out of bounds.
    Rejected(&'static str),
}

impl EvidenceError {
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Unsupported(_) => "BIL_EVIDENCE_UNSUPPORTED",
            Self::Rejected(_) => "BIL_EVIDENCE_REJECTED",
        }
    }
}

fn reject(why: &'static str) -> EvidenceError {
    EvidenceError::Rejected(why)
}

fn id(v: &[u8], why: &'static str) -> Result<(), EvidenceError> {
    if v.len() == ID_LEN {
        Ok(())
    } else {
        Err(reject(why))
    }
}

fn id_or_empty(v: &[u8], why: &'static str) -> Result<(), EvidenceError> {
    if v.is_empty() { Ok(()) } else { id(v, why) }
}

/// How a body may use a meter (§3.8, §3.9, §3.13, §3.21; SEAM-25 owner review of #983, nv-stx3, 7 November 2026).
#[derive(Clone, Copy)]
enum MeterUse {
    /// `LifecycleDelta.deltas`: a level meter the kernel captures (`storage.*`, versions included).
    Lifecycle,
    /// `AttributionTransfer.levels`, `BucketLevels.levels`: a level meter other than `storage.versions` (§3.21: it
    /// has no ADM counter); never negative.
    Level,
    /// `ReconcileDelta.drift`: a meter §3.13 maps from an ADM dimension.
    Adm,
    /// `SeriesDelta`: a counter meter (sum of deltas).
    Counter,
}

/// A meter ordinal outside the catalogue (or above u16) is `Unsupported`: intake stops the cursor (§6). A known
/// meter in a body that may not carry it is `Rejected`.
fn meter(ordinal: u32, how: MeterUse) -> Result<(), EvidenceError> {
    let row = u16::try_from(ordinal)
        .ok()
        .and_then(|o| by_ordinal(MeterOrdinal(o)))
        .ok_or(EvidenceError::Unsupported(
            "meter_ordinal not in the catalogue",
        ))?;
    let level = row.aggregation == Aggregation::TimeIntegralOfLevel;
    let ok = match how {
        MeterUse::Lifecycle => level && row.sources.contains(&MeterEvidenceSource::KernelLifecycle),
        MeterUse::Level => level && row.id.as_str() != "storage.versions",
        MeterUse::Adm => matches!(
            row.id.as_str(),
            "storage.logical_retained" | "storage.staged"
        ),
        MeterUse::Counter => row.aggregation == Aggregation::SumOfDeltas,
    };
    if ok {
        Ok(())
    } else {
        Err(reject("a meter this body may not carry"))
    }
}

/// The SEAM-06 `TimeQuality` codes: 1 Qualified, 2 Unqualified, 3 the development test clock.
pub const TIME_QUALITY_CODES: core::ops::RangeInclusive<u32> = 1..=3;

/// A `time_quality` outside the SEAM-06 codes is `Rejected` (SEAM-25 owner ruling STOP-1, nv-stx3, 9 November 2026):
/// 0 is no quality at all, never read as Qualified, and intake must be able to label every interval's time.
fn time_quality(tq: u32) -> Result<(), EvidenceError> {
    if TIME_QUALITY_CODES.contains(&tq) {
        Ok(())
    } else {
        Err(reject("time_quality outside 1..=3"))
    }
}

fn levels(ds: &[LevelDelta]) -> Result<(), EvidenceError> {
    for d in ds {
        meter(d.meter_ordinal, MeterUse::Level)?;
        if d.delta < 0 {
            return Err(reject("a negative level"));
        }
    }
    Ok(())
}

/// The file's rules on a decoded or to-be-encoded payload.
///
/// # Errors
/// [`EvidenceError`] as the module documentation says.
pub fn check(e: &MeteringEvidence) -> Result<(), EvidenceError> {
    if e.schema_version != SCHEMA_VERSION {
        return Err(EvidenceError::Unsupported("schema_version"));
    }
    match &e.body {
        None => Err(EvidenceError::Unsupported("no known body")),
        Some(Body::Lifecycle(l)) => {
            id(&l.bucket_id, "bucket_id")?;
            id(&l.owner_principal, "owner_principal")?;
            id_or_empty(&l.actor_principal, "actor_principal")?;
            if l.deltas.len() > MAX_LIFECYCLE_DELTAS {
                return Err(reject("more than 4 deltas"));
            }
            // owner ruling: §3.8's transition codes start at 1 (VersionPublished), so 0 is never a transition
            if l.transition == 0 {
                return Err(reject("transition 0"));
            }
            time_quality(l.time_quality)?;
            for d in &l.deltas {
                meter(d.meter_ordinal, MeterUse::Lifecycle)?;
            }
            Ok(())
        }
        Some(Body::Counter(c)) => {
            id(&c.producer_id, "producer_id")?;
            if !EVIDENCE_PRODUCER_KINDS.contains(&c.producer_kind) {
                return Err(reject("producer_kind"));
            }
            if u16::try_from(c.producer_index).is_err() {
                return Err(reject("producer_index"));
            }
            if c.boot_epoch == 0 || c.seq == 0 {
                return Err(reject("boot_epoch or seq is 0"));
            }
            if c.parts == 0 || c.parts > MAX_PARTS || c.part >= c.parts {
                return Err(reject("part/parts"));
            }
            if c.series.len() > MAX_SERIES_PER_PART {
                return Err(reject("more than 160 series"));
            }
            time_quality(c.time_quality)?;
            for s in &c.series {
                id_or_empty(&s.bucket_id, "series bucket_id")?;
                id_or_empty(&s.principal_id, "series principal_id")?;
                id_or_empty(&s.binding_id, "series binding_id")?;
                meter(s.meter_ordinal, MeterUse::Counter)?;
            }
            Ok(())
        }
        Some(Body::Transfer(t)) => {
            id(&t.bucket_id, "bucket_id")?;
            id(&t.from_owner, "from_owner")?;
            id(&t.to_owner, "to_owner")?;
            time_quality(t.time_quality)?;
            levels(&t.levels)
        }
        Some(Body::Boundary(b)) => {
            let restored = b.kind == boundary_kind::RESTORED;
            if !(boundary_kind::ENABLED..=boundary_kind::RESTORED).contains(&b.kind) {
                return Err(EvidenceError::Unsupported("boundary kind"));
            }
            time_quality(b.time_quality)?;
            if restored {
                id(&b.restore_id, "restore_id")?;
            } else if !b.restore_id.is_empty() || !b.levels.is_empty() {
                return Err(reject("restore fields on a non-Restored boundary"));
            }
            for l in &b.levels {
                id(&l.bucket_id, "levels bucket_id")?;
                id(&l.owner_principal, "levels owner_principal")?;
                levels(&l.levels)?;
            }
            Ok(())
        }
        Some(Body::Reconcile(r)) => {
            id(&r.bucket_id, "bucket_id")?;
            id(&r.owner_principal, "owner_principal")?;
            id(&r.reconciliation_id, "reconciliation_id")?;
            time_quality(r.time_quality)?;
            for d in &r.drift {
                meter(d.meter_ordinal, MeterUse::Adm)?;
            }
            Ok(())
        }
    }
}

/// Checks and encodes a payload.
///
/// # Errors
/// [`check`]'s, or [`EvidenceError::Rejected`] when the encoding exceeds [`MAX_EVIDENCE_BYTES`].
pub fn encode(e: &MeteringEvidence) -> Result<Vec<u8>, EvidenceError> {
    check(e)?;
    if e.encoded_len() > MAX_EVIDENCE_BYTES {
        return Err(reject("over 16 KiB"));
    }
    Ok(e.encode_to_vec())
}

/// Decodes and checks a payload.
///
/// # Errors
/// [`EvidenceError::Rejected`] for bytes over [`MAX_EVIDENCE_BYTES`] or whose top level is not protobuf;
/// [`EvidenceError::Unsupported`] for a `schema_version` other than 1, read from the wire before any decode, so a later
/// version whose bodies are not v1 wire still stops the cursor (§5); then `Rejected` if v1 bytes do not decode, and
/// [`check`]'s.
pub fn decode(bytes: &[u8]) -> Result<MeteringEvidence, EvidenceError> {
    if bytes.len() > MAX_EVIDENCE_BYTES {
        return Err(reject("over 16 KiB"));
    }
    let version = wire_schema_version(bytes).ok_or(reject("not protobuf"))?;
    if version != u64::from(SCHEMA_VERSION) {
        return Err(EvidenceError::Unsupported("schema_version"));
    }
    let e = MeteringEvidence::decode(bytes).map_err(|_| reject("not a MeteringEvidence"))?;
    check(&e)?;
    Ok(e)
}

/// The top-level `schema_version` (field 1, a varint; 0 when absent), walking the top level's fields without decoding
/// any body. `None`: the top level is not well-formed protobuf.
fn wire_schema_version(mut b: &[u8]) -> Option<u64> {
    let mut version = 0;
    while !b.is_empty() {
        let key = varint(&mut b)?;
        match (key.checked_shr(3)?, key & 7) {
            (1, 0) => version = varint(&mut b)?,
            (_, 0) => {
                varint(&mut b)?;
            }
            (_, 1) => b = b.get(8..)?,
            (_, 2) => {
                let n = usize::try_from(varint(&mut b)?).ok()?;
                b = b.get(n..)?;
            }
            (_, 5) => b = b.get(4..)?,
            _ => return None,
        }
    }
    Some(version)
}

/// One base-128 varint (at most 10 bytes), advancing `b`.
fn varint(b: &mut &[u8]) -> Option<u64> {
    let mut v: u64 = 0;
    for shift in (0..70).step_by(7) {
        let (&byte, rest) = b.split_first()?;
        *b = rest;
        v |= u64::from(byte & 0x7F).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}
