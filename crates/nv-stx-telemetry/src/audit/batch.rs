//! `AuditBatch` v1 (SEAM-18 §3.8; WP-D0-11 (e) slice 2b): the sealed integrity batch of one audit stream, the R1
//! primary copy (SEAM-03 AuditBatch `0x90`, `schema_id` 0x1201, stored verbatim) and CP-006's unit of R2 delivery.
//!
//! - [`AuditBatch`] and its parts: the protobuf mirror of `schemas/telemetry/audit-batch.v1.proto`, written by hand
//!   (prost derive only). The golden vectors in `schemas/telemetry/fixtures/audit-batch/`, written by the independent
//!   reference `tools/fixture-ref/telemetry/audit_batch_ref.py`, hold it to the schema (CT-TEL-10, golden half).
//! - [`seal`] builds an unsigned batch from the exact event bytes; [`encode_batch`] and [`decode_batch`] are the codec
//!   (only canonical bytes decode); [`verify_chain`] is the §3.8 reader rule.
//! - This crate is crypto-free (no I/O, no crypto library): the caller passes SHA-256 as a [`Sha256`] function and
//!   checks signatures itself (the kernel's identity facade). [`verify_chain`] never reports a batch it did not check
//!   as verified: an unsigned batch counts as [`Verified::unsigned`], a signed one as [`Verified::signed_unchecked`].

use super::MAX_EVENT_BYTES;
use super::proto::{AuditStreamRef, ClockQualityStamp, ClockState, ScopeKind, StreamKind};
use prost::Message as _;

/// SHA-256 of one byte string, supplied by the caller (aws-lc-rs in the services).
pub type Sha256 = fn(&[u8]) -> [u8; 32];

/// The `schema_id` of the body (SEAM-03 §3.6.11, family `0x90`).
pub const AUDIT_BATCH_SCHEMA_ID: u16 = 0x1201;
/// The body's `schema_version`.
pub const AUDIT_BATCH_SCHEMA_VERSION: u16 = 1;
/// At most this many events per batch (§3.8 close rule).
pub const MAX_BATCH_EVENTS: usize = 256;
/// A batch closes with the event that brings its events to this many bytes or more (§3.8 close rule).
pub const CLOSE_EVENT_BYTES: usize = 256 * 1024;
/// The whole encoded batch, chain included, is at most this many bytes (§3.8 "Size").
pub const MAX_BATCH_BYTES: usize = 1 << 20;
/// The carried certificate chain is at most this many bytes (§3.8).
pub const MAX_CHAIN_BYTES: usize = 4096;
/// The prefix of `seal_input` (§3.8 "Batch signature").
pub const SEAL_PREFIX: &[u8] = b"nv-stx audit-seal v1";
/// The SEAM-02 `ServiceRole` code of the T1/T2 sealer, nv-stx-storage.
pub const ROLE_STORAGE: u32 = 3;

/// `AuditBatch` v1. Its `Debug` shows the sequence numbers, counts and lengths only: the events are namespace-private.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct AuditBatch {
    /// 1: required.
    #[prost(message, optional, tag = "1")]
    pub stream: Option<AuditStreamRef>,
    /// 2: >= 1, contiguous per stream.
    #[prost(uint64, tag = "2")]
    pub batch_seq: u64,
    /// 3: >= 1.
    #[prost(uint64, tag = "3")]
    pub first_audit_seq: u64,
    /// 4: `first_audit_seq + event_count - 1`.
    #[prost(uint64, tag = "4")]
    pub last_audit_seq: u64,
    /// 5: required.
    #[prost(message, optional, tag = "5")]
    pub source_range: Option<SourceRange>,
    /// 6: 1..=256.
    #[prost(uint32, tag = "6")]
    pub event_count: u32,
    /// 7: 32 bytes.
    #[prost(bytes = "vec", tag = "7")]
    pub events_digest: Vec<u8>,
    /// 8: 32 bytes; all zero for `batch_seq` 1.
    #[prost(bytes = "vec", tag = "8")]
    pub prev_batch_digest: Vec<u8>,
    /// 9: 32 bytes.
    #[prost(bytes = "vec", tag = "9")]
    pub batch_digest: Vec<u8>,
    /// 10: required.
    #[prost(message, optional, tag = "10")]
    pub sealed_by: Option<SealedBy>,
    /// 11.
    #[prost(int64, tag = "11")]
    pub sealed_unix_ns: i64,
    /// 12: required.
    #[prost(message, optional, tag = "12")]
    pub clock: Option<ClockQualityStamp>,
    /// 13: DER, empty for an unsigned batch.
    #[prost(bytes = "vec", tag = "13")]
    pub signature: Vec<u8>,
    /// 14: `[leaf DER, CA DER]`, at most 4 KiB.
    #[prost(bytes = "vec", repeated, tag = "14")]
    pub sealer_cert_chain: Vec<Vec<u8>>,
    /// 15: the exact event bytes, in audit sequence order.
    #[prost(bytes = "vec", repeated, tag = "15")]
    pub events: Vec<Vec<u8>>,
}

impl std::fmt::Debug for AuditBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditBatch")
            .field("batch_seq", &self.batch_seq)
            .field("first_audit_seq", &self.first_audit_seq)
            .field("last_audit_seq", &self.last_audit_seq)
            .field("event_count", &self.event_count)
            .field(
                "events_len",
                &self.events.iter().map(Vec::len).sum::<usize>(),
            )
            .field("signed", &!self.signature.is_empty())
            .finish_non_exhaustive()
    }
}

/// The source positions a batch scanned.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SourceRange {
    /// Exactly one member.
    #[prost(oneof = "source_range::Range", tags = "1, 2, 3")]
    pub range: Option<source_range::Range>,
}

/// The [`SourceRange`] oneof. A member belongs to one stream kind: `Outbox` only to T1, `Head` only to T2, `Journal`
/// only to J1.
pub mod source_range {
    /// One stream's range.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Range {
        /// T1: an outbox partition's commit orders.
        #[prost(message, tag = "1")]
        Outbox(super::OutboxRange),
        /// T2 (S1.18 (C)): the administrative audit head's sequence numbers.
        #[prost(message, tag = "2")]
        Head(super::HeadRange),
        /// J1 (S4.22 S4): the host journal's sequence numbers.
        #[prost(message, tag = "3")]
        Journal(super::JournalRange),
    }
}

/// T2: `(partition, first_seq..=last_seq)` of the administrative AuditEvent `0x20` rows (SEAM-03 Administrative
/// domain). The head is gap-free, so the range equals the batch's audit sequence range.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HeadRange {
    /// 1: `<= 0xFFFF`, equal to the stream's partition.
    #[prost(uint32, tag = "1")]
    pub partition: u32,
    /// 2: `>= 1`, equal to `first_audit_seq`.
    #[prost(uint64, tag = "2")]
    pub first_seq: u64,
    /// 3: equal to `last_audit_seq`.
    #[prost(uint64, tag = "3")]
    pub last_seq: u64,
}

/// J1 (S4.22 S4; SEAM-18 §3.8, the oneof's compatible addition): the host-journal sequence numbers
/// `first_seq..=last_seq` the batch scanned. Every `0x0100` audit record in the range is one of the batch's events, in
/// order, and the ranges of consecutive batches leave no sequence number unscanned.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct JournalRange {
    /// 1: `>= 1`.
    #[prost(uint64, tag = "1")]
    pub first_seq: u64,
    /// 2: `>= first_seq`.
    #[prost(uint64, tag = "2")]
    pub last_seq: u64,
}

/// T1: `(partition, first_order..=last_order)`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct OutboxRange {
    /// 1: `<= 0xFFFF`, equal to the stream's partition.
    #[prost(uint32, tag = "1")]
    pub partition: u32,
    /// 2: `>= 1`.
    #[prost(uint64, tag = "2")]
    pub first_order: u64,
    /// 3: `>= first_order`.
    #[prost(uint64, tag = "3")]
    pub last_order: u64,
}

/// §3.8 `sealed_by`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SealedBy {
    /// 1: 16-byte `NodeId`, not all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// 2: SEAM-02 `ServiceRole` code, not 0.
    #[prost(uint32, tag = "2")]
    pub role: u32,
    /// 3: the signing leaf's key ID; empty when unsigned.
    #[prost(bytes = "vec", tag = "3")]
    pub identity_key_id: Vec<u8>,
    /// 4: 32 bytes; all zero when unsigned.
    #[prost(bytes = "vec", tag = "4")]
    pub sealer_cert_sha256: Vec<u8>,
}

/// Why a batch was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchError {
    /// The encoded batch exceeds [`MAX_BATCH_BYTES`].
    TooLarge {
        /// Its length.
        len: usize,
    },
    /// Not the canonical encoding of this message.
    Malformed,
    /// A required field is absent, or 0 where 0 is invalid.
    Missing(&'static str),
    /// A field holds a value outside its contract.
    Invalid(&'static str),
}

impl BatchError {
    /// The stable reason name: `TooLarge`, `Malformed`, `Missing(<field>)` or `Invalid(<field>)`.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::TooLarge { .. } => "TooLarge".to_owned(),
            Self::Malformed => "Malformed".to_owned(),
            Self::Missing(f) => format!("Missing({f})"),
            Self::Invalid(f) => format!("Invalid({f})"),
        }
    }
}

/// `events_digest`: SHA-256 over `u32be(len) ‖ bytes` of each event, in order.
#[must_use]
pub fn events_digest(events: &[Vec<u8>], sha: Sha256) -> [u8; 32] {
    let mut input = Vec::with_capacity(
        events
            .iter()
            .fold(0usize, |n, e| n.saturating_add(e.len().saturating_add(4))),
    );
    for e in events {
        let len = u32::try_from(e.len()).unwrap_or(u32::MAX);
        input.extend_from_slice(&len.to_be_bytes());
        input.extend_from_slice(e);
    }
    sha(&input)
}

/// `batch_digest`: SHA-256 over the canonical encoding of the batch with only fields 1-8 set.
#[must_use]
pub fn batch_digest(b: &AuditBatch, sha: Sha256) -> [u8; 32] {
    let head = AuditBatch {
        stream: b.stream.clone(),
        batch_seq: b.batch_seq,
        first_audit_seq: b.first_audit_seq,
        last_audit_seq: b.last_audit_seq,
        source_range: b.source_range.clone(),
        event_count: b.event_count,
        events_digest: b.events_digest.clone(),
        prev_batch_digest: b.prev_batch_digest.clone(),
        ..AuditBatch::default()
    };
    sha(&head.encode_to_vec())
}

/// `seal_input`: the prefix, `batch_digest`, `sealer_cert_sha256`, `i64be(sealed_unix_ns)` and the canonical encoding
/// of `clock`, the bytes a sealer signs (§3.8).
#[must_use]
pub fn seal_input(b: &AuditBatch) -> Vec<u8> {
    let mut v = SEAL_PREFIX.to_vec();
    v.extend_from_slice(&b.batch_digest);
    v.extend_from_slice(
        b.sealed_by
            .as_ref()
            .map_or(&[][..], |s| s.sealer_cert_sha256.as_slice()),
    );
    v.extend_from_slice(&b.sealed_unix_ns.to_be_bytes());
    v.extend_from_slice(
        &b.clock
            .as_ref()
            .map(prost::Message::encode_to_vec)
            .unwrap_or_default(),
    );
    v
}

/// What a sealer knows besides the events when it closes a batch.
#[derive(Debug, Clone)]
pub struct SealHeader {
    /// The stream.
    pub stream: AuditStreamRef,
    /// This batch's sequence number (the stream's last + 1).
    pub batch_seq: u64,
    /// The first audit sequence number (the stream's last + 1).
    pub first_audit_seq: u64,
    /// The positions scanned.
    pub source_range: SourceRange,
    /// The previous batch's digest, all zero for `batch_seq` 1.
    pub prev_batch_digest: [u8; 32],
    /// The sealing instance (`identity_key_id` empty and `sealer_cert_sha256` all zero when unsigned).
    pub sealed_by: SealedBy,
    /// The sealer's clock.
    pub sealed_unix_ns: i64,
    /// Its quality.
    pub clock: ClockQualityStamp,
}

/// Builds the unsigned batch of `events` (the exact stored bytes, in audit sequence order).
///
/// # Errors
/// The first value outside the contract, as [`encode_batch`] would refuse it.
pub fn seal(h: SealHeader, events: Vec<Vec<u8>>, sha: Sha256) -> Result<AuditBatch, BatchError> {
    let count = u32::try_from(events.len()).map_err(|_| BatchError::Invalid("event_count"))?;
    let last = h
        .first_audit_seq
        .checked_add(u64::from(count))
        .and_then(|x| x.checked_sub(1))
        .ok_or(BatchError::Invalid("last_audit_seq"))?;
    let mut b = AuditBatch {
        stream: Some(h.stream),
        batch_seq: h.batch_seq,
        first_audit_seq: h.first_audit_seq,
        last_audit_seq: last,
        source_range: Some(h.source_range),
        event_count: count,
        events_digest: events_digest(&events, sha).to_vec(),
        prev_batch_digest: h.prev_batch_digest.to_vec(),
        batch_digest: Vec::new(),
        sealed_by: Some(h.sealed_by),
        sealed_unix_ns: h.sealed_unix_ns,
        clock: Some(h.clock),
        signature: Vec::new(),
        sealer_cert_chain: Vec::new(),
        events,
    };
    b.batch_digest = batch_digest(&b, sha).to_vec();
    validate(&b)?;
    Ok(b)
}

/// Encodes a batch, refusing one the contract does not allow (digests are checked by [`verify_chain`]).
///
/// # Errors
/// `TooLarge`, then the first value outside the contract.
pub fn encode_batch(b: &AuditBatch) -> Result<Vec<u8>, BatchError> {
    let len = b.encoded_len();
    if len > MAX_BATCH_BYTES {
        return Err(BatchError::TooLarge { len });
    }
    validate(b)?;
    Ok(b.encode_to_vec())
}

/// Decodes and checks a batch: only the canonical encoding of a valid batch decodes.
///
/// # Errors
/// `TooLarge`; `Malformed` for bytes that are not this message or not its canonical encoding (an unknown field, a
/// default written out, fields out of order, a repeated singular field); then the first value outside the contract.
pub fn decode_batch(bytes: &[u8]) -> Result<AuditBatch, BatchError> {
    if bytes.len() > MAX_BATCH_BYTES {
        return Err(BatchError::TooLarge { len: bytes.len() });
    }
    let b = AuditBatch::decode(bytes).map_err(|_| BatchError::Malformed)?;
    // stored bytes are compared and digested: one batch has one encoding (prost keeps the last of a repeated singular
    // field and drops unknown ones, so either changes the re-encoding)
    if b.encode_to_vec() != bytes {
        return Err(BatchError::Malformed);
    }
    validate(&b)?;
    Ok(b)
}

fn ensure(ok: bool, field: &'static str) -> Result<(), BatchError> {
    if ok {
        Ok(())
    } else {
        Err(BatchError::Invalid(field))
    }
}

fn digest_ok(v: &[u8]) -> bool {
    v.len() == 32
}

/// The T1/T2 partition of a stream as a `u16`, if it has one.
fn stream_partition(s: &AuditStreamRef) -> Option<u16> {
    <[u8; 2]>::try_from(s.partition.as_slice())
        .ok()
        .map(u16::from_be_bytes)
}

fn validate(b: &AuditBatch) -> Result<(), BatchError> {
    let stream = b.stream.as_ref().ok_or(BatchError::Missing("stream"))?;
    let scope = stream
        .scope
        .as_ref()
        .ok_or(BatchError::Missing("stream.scope"))?;
    ensure(
        !matches!(
            ScopeKind::try_from(scope.kind),
            Err(_) | Ok(ScopeKind::Unspecified)
        ),
        "stream.scope.kind",
    )?;
    let kind = StreamKind::try_from(stream.stream_kind)
        .ok()
        .filter(|k| *k != StreamKind::Unspecified)
        .ok_or(BatchError::Missing("stream.stream_kind"))?;
    ensure(b.batch_seq >= 1, "batch_seq")?;
    ensure(b.first_audit_seq >= 1, "first_audit_seq")?;
    let count = usize::try_from(b.event_count).map_err(|_| BatchError::Invalid("event_count"))?;
    ensure((1..=MAX_BATCH_EVENTS).contains(&count), "event_count")?;
    ensure(b.events.len() == count, "event_count")?;
    ensure(
        b.first_audit_seq
            .checked_add(u64::from(b.event_count).saturating_sub(1))
            == Some(b.last_audit_seq),
        "last_audit_seq",
    )?;
    ensure(
        b.events
            .iter()
            .all(|e| !e.is_empty() && e.len() <= MAX_EVENT_BYTES),
        "events",
    )?;
    // the close rule: the batch closed with the event that brought it to CLOSE_EVENT_BYTES, never later
    let before_last: usize = b.events.iter().rev().skip(1).map(Vec::len).sum();
    ensure(before_last < CLOSE_EVENT_BYTES, "events")?;
    ensure(digest_ok(&b.events_digest), "events_digest")?;
    ensure(digest_ok(&b.prev_batch_digest), "prev_batch_digest")?;
    ensure(digest_ok(&b.batch_digest), "batch_digest")?;
    ensure(
        b.batch_seq != 1 || b.prev_batch_digest.iter().all(|x| *x == 0),
        "prev_batch_digest",
    )?;
    let range = b
        .source_range
        .as_ref()
        .and_then(|r| r.range.as_ref())
        .ok_or(BatchError::Missing("source_range"))?;
    match range {
        source_range::Range::Outbox(o) => {
            // an outbox range belongs to the outbox-backed stream T1, in the stream's own partition
            ensure(kind == StreamKind::T1, "source_range")?;
            ensure(
                stream_partition(stream).map(u32::from) == Some(o.partition),
                "source_range.outbox.partition",
            )?;
            ensure(o.first_order >= 1, "source_range.outbox.first_order")?;
            ensure(
                o.last_order >= o.first_order,
                "source_range.outbox.last_order",
            )?;
            // every event came from a distinct position in the range
            ensure(
                o.last_order.saturating_sub(o.first_order)
                    >= u64::from(b.event_count).saturating_sub(1),
                "source_range.outbox",
            )?;
        }
        source_range::Range::Head(h) => {
            // SEAM-18 INV-TEL-05: (S1.18 (C)) a head range belongs to the administrative head stream T2 only, in the
            // stream's own partition; the head is gap-free, so it is exactly the batch's audit sequence range
            ensure(kind == StreamKind::T2, "source_range")?;
            ensure(
                stream_partition(stream).map(u32::from) == Some(h.partition),
                "source_range.head.partition",
            )?;
            ensure(
                h.first_seq >= 1 && h.first_seq == b.first_audit_seq,
                "source_range.head.first_seq",
            )?;
            ensure(h.last_seq == b.last_audit_seq, "source_range.head.last_seq")?;
        }
        source_range::Range::Journal(j) => {
            // a journal range belongs to the host-journal stream J1, which has no partition
            ensure(kind == StreamKind::J1, "source_range")?;
            ensure(stream.partition.is_empty(), "source_range.journal")?;
            ensure(j.first_seq >= 1, "source_range.journal.first_seq")?;
            ensure(j.last_seq >= j.first_seq, "source_range.journal.last_seq")?;
            // every event came from a distinct journal record in the range
            ensure(
                j.last_seq.saturating_sub(j.first_seq)
                    >= u64::from(b.event_count).saturating_sub(1),
                "source_range.journal",
            )?;
        }
    }
    let by = b
        .sealed_by
        .as_ref()
        .ok_or(BatchError::Missing("sealed_by"))?;
    ensure(
        by.node_id.len() == 16 && by.node_id.iter().any(|x| *x != 0),
        "sealed_by.node_id",
    )?;
    ensure(by.role != 0, "sealed_by.role")?;
    ensure(
        digest_ok(&by.sealer_cert_sha256),
        "sealed_by.sealer_cert_sha256",
    )?;
    let zero_cert = by.sealer_cert_sha256.iter().all(|x| *x == 0);
    if b.signature.is_empty() {
        // unsigned (OD-TEL-22): no key, no certificate, no chain
        ensure(zero_cert, "sealed_by.sealer_cert_sha256")?;
        ensure(by.identity_key_id.is_empty(), "sealed_by.identity_key_id")?;
        ensure(b.sealer_cert_chain.is_empty(), "sealer_cert_chain")?;
    } else {
        ensure(!zero_cert, "sealed_by.sealer_cert_sha256")?;
        ensure(!by.identity_key_id.is_empty(), "sealed_by.identity_key_id")?;
    }
    ensure(
        b.sealer_cert_chain.iter().map(Vec::len).sum::<usize>() <= MAX_CHAIN_BYTES
            && b.sealer_cert_chain.len() <= 2,
        "sealer_cert_chain",
    )?;
    let clock = b.clock.as_ref().ok_or(BatchError::Missing("clock"))?;
    ensure(
        !matches!(
            ClockState::try_from(clock.state),
            Err(_) | Ok(ClockState::Unspecified)
        ),
        "clock.state",
    )?;
    Ok(())
}

/// Where a verified chain starts: the genesis ([`ChainStart::GENESIS`]) or the state after a batch already verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainStart {
    /// The `batch_seq` the first batch must have.
    pub batch_seq: u64,
    /// The digest the first batch's `prev_batch_digest` must equal.
    pub prev_batch_digest: [u8; 32],
    /// The `first_audit_seq` the first batch must have.
    pub audit_seq: u64,
    /// The first position the first batch's range must start at (the scanned ranges leave no position unscanned): T1's
    /// `first_order`, T2's `first_seq`.
    pub next_order: u64,
}

impl ChainStart {
    /// The start of a stream.
    pub const GENESIS: Self = Self {
        batch_seq: 1,
        prev_batch_digest: [0; 32],
        audit_seq: 1,
        next_order: 1,
    };
}

/// One audit-class event of the source, for the completeness check: its position and its `data` (the exact
/// `AuditEvent` bytes the outbox event or, for T2, the administrative AuditEvent `0x20` row carries).
#[derive(Debug, Clone, Copy)]
pub struct SourceEvent<'a> {
    /// Its position in the stream's partition: T1's `commit_order`, T2's head `seq`.
    pub commit_order: u64,
    /// The event bytes.
    pub data: &'a [u8],
}

/// A chain the §3.8 reader rule accepts, with how much of it is signed. An unsigned or unchecked batch is never
/// reported as signature-verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Batches checked.
    pub batches: u64,
    /// Events in them.
    pub events: u64,
    /// Batches with no signature (OD-TEL-22, or a sealer without its leaf).
    pub unsigned: u64,
    /// Signed batches whose signature this crate did not check (the caller's identity facade does).
    pub signed_unchecked: u64,
    /// Whether the T1 completeness check ran (a source was given); `false` is never reported as complete.
    pub completeness_checked: bool,
    /// Where the next batch must continue.
    pub next: ChainStart,
}

/// The first rule a chain breaks (`tel.audit.gap_detected`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyFailure {
    /// A batch outside the contract.
    Structure {
        /// Its `batch_seq`.
        batch_seq: u64,
        /// Why.
        error: BatchError,
    },
    /// Not the same stream as the first batch.
    Stream {
        /// Its `batch_seq`.
        batch_seq: u64,
    },
    /// `batch_seq` is not the expected one (a gap, a replay or a reorder).
    BatchSeq {
        /// Expected.
        expected: u64,
        /// Found.
        found: u64,
    },
    /// `prev_batch_digest` is not the previous batch's digest.
    Chain {
        /// Its `batch_seq`.
        batch_seq: u64,
    },
    /// `first_audit_seq` does not continue the stream.
    AuditSeq {
        /// Its `batch_seq`.
        batch_seq: u64,
    },
    /// `events_digest` does not cover the events.
    EventsDigest {
        /// Its `batch_seq`.
        batch_seq: u64,
    },
    /// `batch_digest` does not cover the header.
    BatchDigest {
        /// Its `batch_seq`.
        batch_seq: u64,
    },
    /// The scanned ranges leave positions unscanned or overlap.
    SourceRange {
        /// Its `batch_seq`.
        batch_seq: u64,
    },
    /// The events are not exactly the source's audit-class events of the range, each once, in order.
    Completeness {
        /// Its `batch_seq`.
        batch_seq: u64,
    },
}

impl VerifyFailure {
    /// The stable reason name.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Structure { .. } => "Structure",
            Self::Stream { .. } => "Stream",
            Self::BatchSeq { .. } => "BatchSeq",
            Self::Chain { .. } => "Chain",
            Self::AuditSeq { .. } => "AuditSeq",
            Self::EventsDigest { .. } => "EventsDigest",
            Self::BatchDigest { .. } => "BatchDigest",
            Self::SourceRange { .. } => "SourceRange",
            Self::Completeness { .. } => "Completeness",
        }
    }
}

/// The §3.8 reader rule over consecutive batches of one stream from `start`: each batch valid, `batch_seq` and
/// `audit_seq` contiguous, `prev_batch_digest` the previous `batch_digest`, both digests recomputed, and the scanned
/// ranges (T1 outbox orders, T2 head sequence numbers) contiguous and, given `source` (the stream partition's
/// audit-class outbox events for T1, its administrative AuditEvent rows for T2), every source event
/// in a batch's range present exactly once, in order, and nothing else. Signatures are counted, not checked.
///
/// # Errors
/// The first rule broken.
pub fn verify_chain(
    batches: &[AuditBatch],
    start: ChainStart,
    source: Option<&[SourceEvent<'_>]>,
    sha: Sha256,
) -> Result<Verified, VerifyFailure> {
    let mut next = start;
    let mut out = Verified {
        batches: 0,
        events: 0,
        unsigned: 0,
        signed_unchecked: 0,
        completeness_checked: source.is_some(),
        next,
    };
    let first_stream = batches.first().and_then(|b| b.stream.clone());
    for b in batches {
        let seq = b.batch_seq;
        validate(b).map_err(|error| VerifyFailure::Structure {
            batch_seq: seq,
            error,
        })?;
        if b.stream != first_stream {
            return Err(VerifyFailure::Stream { batch_seq: seq });
        }
        if seq != next.batch_seq {
            return Err(VerifyFailure::BatchSeq {
                expected: next.batch_seq,
                found: seq,
            });
        }
        if b.prev_batch_digest != next.prev_batch_digest {
            return Err(VerifyFailure::Chain { batch_seq: seq });
        }
        if b.first_audit_seq != next.audit_seq {
            return Err(VerifyFailure::AuditSeq { batch_seq: seq });
        }
        if b.events_digest != events_digest(&b.events, sha) {
            return Err(VerifyFailure::EventsDigest { batch_seq: seq });
        }
        let digest = batch_digest(b, sha);
        if b.batch_digest != digest {
            return Err(VerifyFailure::BatchDigest { batch_seq: seq });
        }
        // T1's outbox orders, T2's head sequence numbers or J1's journal sequence numbers: the positions scanned,
        // contiguous from batch to batch, with the same completeness check
        let (first, last) = match b.source_range.as_ref().and_then(|r| r.range.as_ref()) {
            Some(source_range::Range::Outbox(o)) => (o.first_order, o.last_order),
            Some(source_range::Range::Head(h)) => (h.first_seq, h.last_seq),
            Some(source_range::Range::Journal(j)) => (j.first_seq, j.last_seq),
            None => {
                return Err(VerifyFailure::Structure {
                    batch_seq: seq,
                    error: BatchError::Missing("source_range"),
                });
            }
        };
        if first != next.next_order {
            return Err(VerifyFailure::SourceRange { batch_seq: seq });
        }
        if let Some(src) = source {
            let want: Vec<&[u8]> = src
                .iter()
                .filter(|e| (first..=last).contains(&e.commit_order))
                .map(|e| e.data)
                .collect();
            let got: Vec<&[u8]> = b.events.iter().map(Vec::as_slice).collect();
            let ordered = src
                .windows(2)
                .all(|w| w.first().map(|a| a.commit_order) < w.get(1).map(|c| c.commit_order));
            if !ordered || want != got {
                return Err(VerifyFailure::Completeness { batch_seq: seq });
            }
        }
        if b.signature.is_empty() {
            out.unsigned = out.unsigned.saturating_add(1);
        } else {
            out.signed_unchecked = out.signed_unchecked.saturating_add(1);
        }
        out.batches = out.batches.saturating_add(1);
        out.events = out.events.saturating_add(u64::from(b.event_count));
        // a u64 sequence never wraps: at the end of the range the next batch cannot continue and is refused
        next = ChainStart {
            batch_seq: seq.saturating_add(1),
            prev_batch_digest: digest,
            audit_seq: b.last_audit_seq.saturating_add(1),
            next_order: last.saturating_add(1),
        };
        out.next = next;
    }
    Ok(out)
}
