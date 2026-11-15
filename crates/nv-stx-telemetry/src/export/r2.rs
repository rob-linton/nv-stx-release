//! R2 audit delivery (S4.22 S4; SEAM-18 §3.7 R2, §3.8 "Audit acknowledgment contract", §3.29; owner rulings Q6, Q8;
//! nv-stx6's C3/C4): the pure half that both ends of CP-006's `nvpv/1` family use.
//!
//! - **Bodies** of the host methods [`METHOD_AUDIT_BATCHES`] (2) and [`METHOD_AUDIT_ACK`] (3), CP-006 → host
//!   (`schemas/telemetry/telemetry-export.v1.proto`). `audit_batches` is unary: an [`AuditPosition`] cursor and a
//!   maximum count in, the exact stored batch bytes out. `audit_ack` reports one batch's outcome at its R2 sink.
//! - **The J1 batcher** [`seal_j1`] (ruling Q8): the agent's host-journal audit records become unsigned, hash-chained
//!   `AuditBatch` v1 batches (OD-TEL-22 (a) `unsigned_until_anchored`), each carrying the exact stored event bytes.
//! - **The cursor rule** [`advance`]: the R2 cursor `(sink, stream) → last durable batch_seq` moves only on `Durable`
//!   for the exact `batch_digest` of the batch the host sent, and only to the next `batch_seq` (SEAM-18 §3.8,
//!   INV-TEL-06). `Received`, `Rejected`, a wrong digest, a replayed or older seq and a gap never move it.
//! - **Where a new sink starts** [`delivery_start`] (CT-TEL-58): at the latest chain-carrying batch; a J1 stream is
//!   unsigned and carries no certificate chain, so its anchor is the genesis batch.
//!
//! Pure: no I/O, no clock, no crypto (the caller passes SHA-256).

use prost::Message as _;

use crate::audit::batch::{
    self, AuditBatch, BatchError, ChainStart, JournalRange, MAX_BATCH_EVENTS, SealHeader, SealedBy,
    Sha256, SourceRange, source_range,
};
use crate::audit::proto::{
    AuditStreamRef, ClockQualityStamp, ClockState, ScopeKind, StreamKind, TelemetryScope,
};

/// Host method 2, `audit_batches` (ruling Q1; nv-stx6's C4).
pub const METHOD_AUDIT_BATCHES: u16 = 2;
/// Host method 3, `audit_ack` (nv-stx6's C3).
pub const METHOD_AUDIT_ACK: u16 = 3;
/// The largest sink receipt a `Durable` ack carries (ruling Q6, SEAM-18 §3.8 `BoundedBytes<512>`).
pub const MAX_RECEIPT_BYTES: usize = 512;
/// The longest `retained_until` text (RFC 3339) an ack carries.
pub const MAX_RETAINED_UNTIL_BYTES: usize = 64;
/// The most batches one `audit_batches` answer carries.
pub const MAX_BATCHES_PER_ANSWER: u32 = 16;
/// A J1 batch closes with the event that brings its events to this many bytes or more: half the §3.8 close size, so
/// one sealed batch (events of at most 12 KiB each) always fits one 256 KiB `nvpv/1` body.
pub const J1_CLOSE_EVENT_BYTES: usize = 128 * 1024;
/// The SEAM-02 `ServiceRole` code of the J1 sealer, nv-stx-agent (INV-TEL-53).
pub const ROLE_AGENT: u32 = 1;

/// A position in one sink's delivery of one stream: the last batch the sink acknowledged durably. `batch_seq` 0 is
/// "none yet" (and its digest is empty).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AuditPosition {
    /// The last durable `batch_seq`; 0 when none.
    #[prost(uint64, tag = "1")]
    pub batch_seq: u64,
    /// Its `batch_digest` (32 bytes); empty when `batch_seq` is 0.
    #[prost(bytes = "vec", tag = "2")]
    pub batch_digest: Vec<u8>,
}

/// The `audit_batches` `REQUEST` body (CP-006 → host).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AuditBatchesRequest {
    /// The R2 sink's configured name.
    #[prost(string, tag = "1")]
    pub sink: String,
    /// The position the provider last learned; advisory: the host serves after its own journalled cursor.
    #[prost(message, optional, tag = "2")]
    pub cursor: Option<AuditPosition>,
    /// At most this many batches (1..=[`MAX_BATCHES_PER_ANSWER`]).
    #[prost(uint32, tag = "3")]
    pub max_count: u32,
}

/// The `audit_batches` `RESPONSE` body (host → CP-006).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct AuditBatchesResponse {
    /// The host's journalled cursor for this sink: the batches follow it.
    #[prost(message, optional, tag = "1")]
    pub cursor: Option<AuditPosition>,
    /// The exact stored batch bytes, in `batch_seq` order, the first `cursor.batch_seq + 1`.
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub batches: Vec<Vec<u8>>,
}

// SEAM-18 INV-TEL-10: the batches hold namespace-private events; Debug shows counts and lengths only
impl std::fmt::Debug for AuditBatchesResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditBatchesResponse")
            .field("cursor", &self.cursor.as_ref().map(|c| c.batch_seq))
            .field("batches", &self.batches.len())
            .finish()
    }
}

/// What the R2 sink answered for one batch (ruling Q6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum AckOutcome {
    /// Invalid on the wire.
    Unspecified = 0,
    /// A `200` whose body echoed the exact `batch_digest` with a receipt: the only outcome that moves the cursor.
    Durable = 1,
    /// Any other `2xx`: received, not durable.
    Received = 2,
    /// A `4xx`: the sink refused the batch.
    Rejected = 3,
}

/// The `audit_ack` `REQUEST` body (CP-006 → host).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AuditAckRequest {
    /// The R2 sink's configured name.
    #[prost(string, tag = "1")]
    pub sink: String,
    /// The batch's `batch_seq`.
    #[prost(uint64, tag = "2")]
    pub batch_seq: u64,
    /// `Durable`: the digest the sink's receipt echoed; otherwise the digest of the batch sent.
    #[prost(bytes = "vec", tag = "3")]
    pub batch_digest: Vec<u8>,
    /// The outcome.
    #[prost(enumeration = "AckOutcome", tag = "4")]
    pub outcome: i32,
    /// `Durable`: the sink's receipt, at most [`MAX_RECEIPT_BYTES`].
    #[prost(bytes = "vec", tag = "5")]
    pub receipt: Vec<u8>,
    /// `Durable`: the sink's `retained_until` (RFC 3339), if it gave one.
    #[prost(string, tag = "6")]
    pub retained_until: String,
}

/// The `audit_ack` `RESPONSE` body (host → CP-006).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AuditAckResponse {
    /// Whether this ack moved the cursor.
    #[prost(bool, tag = "1")]
    pub advanced: bool,
    /// The host's cursor after it.
    #[prost(message, optional, tag = "2")]
    pub cursor: Option<AuditPosition>,
    /// When not advanced: the [`Hold::reason`].
    #[prost(string, tag = "3")]
    pub hold: String,
}

/// Why a body was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum R2BodyError {
    /// Not the message.
    Malformed,
    /// A member outside its bounds (the text names it).
    Invalid(&'static str),
}

/// Reads an `audit_batches` request.
///
/// # Errors
/// [`R2BodyError`]: not the message, an empty sink name, or a count outside `1..=`[`MAX_BATCHES_PER_ANSWER`].
pub fn decode_batches_request(body: &[u8]) -> Result<AuditBatchesRequest, R2BodyError> {
    let r = AuditBatchesRequest::decode(body).map_err(|_| R2BodyError::Malformed)?;
    if r.sink.is_empty() || r.sink.len() > super::sink::MAX_NAME_BYTES {
        return Err(R2BodyError::Invalid("sink"));
    }
    if !(1..=MAX_BATCHES_PER_ANSWER).contains(&r.max_count) {
        return Err(R2BodyError::Invalid("max_count"));
    }
    Ok(r)
}

/// Reads an `audit_ack` request.
///
/// # Errors
/// [`R2BodyError`]: not the message, an empty sink name, a `batch_seq` of 0, a digest that is not 32 bytes, an
/// unspecified outcome, a receipt over [`MAX_RECEIPT_BYTES`] or a `retained_until` over its bound.
pub fn decode_ack_request(body: &[u8]) -> Result<AuditAckRequest, R2BodyError> {
    let r = AuditAckRequest::decode(body).map_err(|_| R2BodyError::Malformed)?;
    if r.sink.is_empty() || r.sink.len() > super::sink::MAX_NAME_BYTES {
        return Err(R2BodyError::Invalid("sink"));
    }
    if r.batch_seq == 0 {
        return Err(R2BodyError::Invalid("batch_seq"));
    }
    if r.batch_digest.len() != 32 {
        return Err(R2BodyError::Invalid("batch_digest"));
    }
    if !matches!(
        AckOutcome::try_from(r.outcome),
        Ok(AckOutcome::Durable | AckOutcome::Received | AckOutcome::Rejected)
    ) {
        return Err(R2BodyError::Invalid("outcome"));
    }
    if r.receipt.len() > MAX_RECEIPT_BYTES {
        return Err(R2BodyError::Invalid("receipt"));
    }
    if r.retained_until.len() > MAX_RETAINED_UNTIL_BYTES {
        return Err(R2BodyError::Invalid("retained_until"));
    }
    Ok(r)
}

/// The R2 cursor of one `(sink, stream)`: the last batch acknowledged `Durable`. `batch_seq` 0 is "none yet".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct R2Cursor {
    /// The last durable `batch_seq`; 0 when none.
    pub batch_seq: u64,
    /// Its `batch_digest`; all zero when none.
    pub batch_digest: [u8; 32],
}

impl R2Cursor {
    /// No batch acknowledged yet.
    pub const NONE: Self = Self {
        batch_seq: 0,
        batch_digest: [0; 32],
    };

    /// The wire form.
    #[must_use]
    pub fn position(&self) -> AuditPosition {
        AuditPosition {
            batch_seq: self.batch_seq,
            batch_digest: if self.batch_seq == 0 {
                Vec::new()
            } else {
                self.batch_digest.to_vec()
            },
        }
    }
}

/// One batch the host sent and has not seen acknowledged: its sequence number and digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    /// `batch_seq`.
    pub batch_seq: u64,
    /// `batch_digest`.
    pub batch_digest: [u8; 32],
}

/// Why an ack does not move the cursor (SEAM-18 §3.8: only `Durable` for that exact `batch_digest`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// The sink received the batch but did not retain it durably.
    NotDurable,
    /// The sink refused the batch.
    Rejected,
    /// `Durable`, but for another digest than the batch the host sent.
    WrongDigest,
    /// A `batch_seq` at or below the cursor: a replay or an older batch.
    Replayed,
    /// A `batch_seq` that is not the cursor's next, or one the host has not sent.
    NotNext,
}

impl Hold {
    /// The stable reason name.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Hold::NotDurable => "not_durable",
            Hold::Rejected => "rejected",
            Hold::WrongDigest => "wrong_digest",
            Hold::Replayed => "replayed",
            Hold::NotNext => "not_next",
        }
    }
}

/// The cursor rule: `ack` (a decoded `audit_ack`) moves `cursor` to its batch only when the batch is the cursor's next,
/// the host sent it (`sent`, the host's own record of that `batch_seq`), the outcome is `Durable`, and the echoed digest
/// is exactly the sent batch's.
///
/// # Errors
/// The [`Hold`]: checked in the order replay, gap or unsent, outcome, digest.
pub fn advance(
    cursor: R2Cursor,
    sent: Option<Sent>,
    ack: &AuditAckRequest,
) -> Result<R2Cursor, Hold> {
    // SEAM-18 INV-TEL-06: the cursor never moves back, and never past a batch not acknowledged durably
    if ack.batch_seq <= cursor.batch_seq {
        return Err(Hold::Replayed);
    }
    let Some(sent) = sent.filter(|s| {
        s.batch_seq == ack.batch_seq && cursor.batch_seq.checked_add(1) == Some(ack.batch_seq)
    }) else {
        return Err(Hold::NotNext);
    };
    match AckOutcome::try_from(ack.outcome) {
        Ok(AckOutcome::Durable) => {}
        Ok(AckOutcome::Rejected) => return Err(Hold::Rejected),
        _ => return Err(Hold::NotDurable),
    }
    // SEAM-18 INV-TEL-06: only the exact digest of the batch the host sent is durable for this cursor
    if ack.batch_digest.as_slice() != sent.batch_digest.as_slice() {
        return Err(Hold::WrongDigest);
    }
    Ok(R2Cursor {
        batch_seq: sent.batch_seq,
        batch_digest: sent.batch_digest,
    })
}

/// Where a sink's delivery of a stream continues: after its durable cursor's batch, or, for a sink with no durable
/// batch yet, at the stream's chain anchor (CT-TEL-58: the latest chain-carrying batch at or before its start). A J1
/// stream is unsigned (OD-TEL-22 (a)) and no batch carries a certificate chain, so its anchor is the genesis batch.
#[must_use]
pub fn delivery_start(resume: Option<ChainStart>) -> ChainStart {
    resume.unwrap_or(ChainStart::GENESIS)
}

/// The J1 stream of `node`: node scope, no partition.
#[must_use]
pub fn j1_stream(node: [u8; 16]) -> AuditStreamRef {
    AuditStreamRef {
        scope: Some(TelemetryScope {
            kind: ScopeKind::Node as i32,
            node_id: node.to_vec(),
            ..TelemetryScope::default()
        }),
        stream_kind: StreamKind::J1 as i32,
        partition: Vec::new(),
    }
}

/// Seals the J1 audit `records` (`(journal seq, exact stored event bytes)`, ascending seq, every one at or after
/// `start.next_order`) into at most `max_batches` unsigned batches continuing the chain at `start`. A batch closes at
/// [`MAX_BATCH_EVENTS`] events or with the event that brings it to [`J1_CLOSE_EVENT_BYTES`]; its journal range runs
/// from the end of the previous batch's range to its last event's seq, so no seq is left unscanned. The batches are
/// returned with their encoded bytes, which are what the host stores and sends.
///
/// # Errors
/// [`BatchError`] for an event the batch contract refuses (empty or over 12 KiB), or records out of order or before
/// `start`.
pub fn seal_j1(
    start: ChainStart,
    records: &[(u64, Vec<u8>)],
    node: [u8; 16],
    sealed_unix_ns: i64,
    max_batches: usize,
    sha: Sha256,
) -> Result<Vec<(AuditBatch, Vec<u8>)>, BatchError> {
    let mut out = Vec::new();
    let mut next = start;
    let mut rest = records;
    while !rest.is_empty() && out.len() < max_batches {
        let mut take = 0usize;
        let mut bytes = 0usize;
        for (_, e) in rest {
            if take >= MAX_BATCH_EVENTS || bytes >= J1_CLOSE_EVENT_BYTES {
                break;
            }
            take = take.saturating_add(1);
            bytes = bytes.saturating_add(e.len());
        }
        let (chunk, tail) = rest.split_at(take.min(rest.len()));
        let (Some((first_seq, _)), Some((last_seq, _))) = (chunk.first(), chunk.last()) else {
            break;
        };
        // the records are the journal's, in seq order, after the chain's position
        if *first_seq < next.next_order || !chunk.is_sorted_by(|a, b| a.0 < b.0) {
            return Err(BatchError::Invalid("source_range.journal"));
        }
        let h = SealHeader {
            stream: j1_stream(node),
            batch_seq: next.batch_seq,
            first_audit_seq: next.audit_seq,
            source_range: SourceRange {
                range: Some(source_range::Range::Journal(JournalRange {
                    first_seq: next.next_order,
                    last_seq: *last_seq,
                })),
            },
            prev_batch_digest: next.prev_batch_digest,
            // SEAM-18 OD-TEL-22: J1 is unsigned until anchored, option (a): no key, no certificate
            sealed_by: SealedBy {
                node_id: node.to_vec(),
                role: ROLE_AGENT,
                identity_key_id: Vec::new(),
                sealer_cert_sha256: vec![0; 32],
            },
            sealed_unix_ns,
            clock: ClockQualityStamp {
                state: ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            },
        };
        // the events are the exact stored bytes, never a re-encoding (SEAM-18 §3.5)
        let b = batch::seal(h, chunk.iter().map(|(_, e)| e.clone()).collect(), sha)?;
        let encoded = batch::encode_batch(&b)?;
        let digest: [u8; 32] = b
            .batch_digest
            .as_slice()
            .try_into()
            .map_err(|_| BatchError::Invalid("batch_digest"))?;
        next = ChainStart {
            batch_seq: next.batch_seq.saturating_add(1),
            prev_batch_digest: digest,
            audit_seq: b.last_audit_seq.saturating_add(1),
            next_order: last_seq.saturating_add(1),
        };
        out.push((b, encoded));
        rest = tail;
    }
    Ok(out)
}

/// The chain position after `b` (a batch [`seal_j1`] made or [`batch::decode_batch`] read): where the next batch
/// continues.
///
/// # Errors
/// [`BatchError::Missing`] when `b` has no journal range, [`BatchError::Invalid`] for a digest that is not 32 bytes.
pub fn after(b: &AuditBatch) -> Result<ChainStart, BatchError> {
    let Some(source_range::Range::Journal(j)) =
        b.source_range.as_ref().and_then(|r| r.range.as_ref())
    else {
        return Err(BatchError::Missing("source_range.journal"));
    };
    Ok(ChainStart {
        batch_seq: b.batch_seq.saturating_add(1),
        prev_batch_digest: b
            .batch_digest
            .as_slice()
            .try_into()
            .map_err(|_| BatchError::Invalid("batch_digest"))?,
        audit_seq: b.last_audit_seq.saturating_add(1),
        next_order: j.last_seq.saturating_add(1),
    })
}

#[cfg(test)]
mod tests;
