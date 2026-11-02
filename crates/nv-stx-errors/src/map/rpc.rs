//! The `ErrorStatus` wire model and the §3.22 decoding rules (SEAM-20 0.14).
//!
//! `ErrorStatus` is the error every authenticated internal wire carries (`schemas/errors/error-status.v1.proto`):
//! nvrpc/1 (SEAM-08), nvwk/1 (SEAM-16), nvcc/1 (SEAM-23) and nvkms/1 (SEAM-15). This module is dependency-free: the
//! structs below hold the proto fields as plain values, and each wire crate converts its prost mirror to and from
//! them. [`NvStxError::to_status`] builds the message for the `Internal` audience, the only audience that receives
//! it (§3.22 item 3). [`decode_status`] turns a received message into a [`DecodedStatus`]: the classification the
//! receiver acts on, with every peer defect it found. It never yields success and never weakens a peer's effect.

use crate::error::is_guard_name;
use crate::generated::kinds::ErrorKind;
use crate::registry;
use crate::{Effect, ErrorCode, NvStxError, ReconcileRef, RetryAfter, RetryClass, err};

/// Largest encoded `ErrorStatus` a receiver keeps whole (§3.22, §8): above it, params and partial are dropped.
pub const MAX_ENCODED: usize = 2048;
/// Most detail params in one status.
pub const MAX_PARAMS: usize = 16;
/// Most bytes of detail params in one status: the sum of key, value (8 for an integer) and owner-scope lengths.
pub const MAX_PARAMS_BYTES: usize = 1024;
/// Longest `guard` (a `GuardId`).
pub const MAX_GUARD: usize = 64;
/// Longest `origin`.
pub const MAX_ORIGIN: usize = 64;
/// Longest `vendor` detail.
pub const MAX_VENDOR: usize = 128;

/// `ErrorStatus`, field for field (proto field numbers in brackets). Zero, empty and `None` mean "absent".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ErrorStatus {
    /// \[1\] `ErrorCode`; 0 invalid.
    pub code: u32,
    /// \[2\] `ErrorKind` wire value.
    pub kind: u32,
    /// \[3\] `RetryClass` wire value.
    pub retry: u32,
    /// \[4\] `Effect` wire value.
    pub effect: u32,
    /// \[5\] `GuardId`.
    pub guard: String,
    /// \[6\] Retry-after hint in milliseconds; 0 = none.
    pub retry_after_ms: u32,
    /// \[7\] The reconcile identity.
    pub reconcile: Option<WireReconcile>,
    /// \[8\] Detail params.
    pub params: Vec<WireParam>,
    /// \[9\] Partial-outcome summary.
    pub partial: Option<WirePartial>,
    /// \[10\] Origin component (operator audience).
    pub origin: String,
    /// \[11\] Registry message ID.
    pub message_id: String,
    /// \[12\] Vendor detail (operator audience).
    pub vendor: Vec<u8>,
}

/// `ReconcileRef` on the wire (§3.22 table: which fields each `kind` uses).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WireReconcile {
    /// \[1\] 1 Commit … 9 Checkpoint; 0 invalid.
    pub kind: u32,
    /// \[2\] 16-byte big-endian ID, or the 8-byte fingerprint of kinds 4 and 6.
    pub id: Vec<u8>,
    /// \[3\] Upload part (0 = the whole upload) or VendorTask owner code.
    pub part: u32,
    /// \[4\] ChannelOperation artifact digest (32 bytes) or empty.
    pub digest: Vec<u8>,
    /// \[5\] Job attempt.
    pub attempt: u32,
}

/// `DetailParam`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireParam {
    /// \[1\] Registered detail key.
    pub key: String,
    /// \[2-5\] The value (`oneof`).
    pub value: Option<WireValue>,
    /// \[6\] Owner scope of an `OwnScope` param: empty, or a 1-byte ScopeKind and a 16-byte ID.
    pub owner_scope: Vec<u8>,
}

/// The `DetailParam.value` oneof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireValue {
    /// \[2\] `uint64`.
    U(u64),
    /// \[3\] `sint64`.
    I(i64),
    /// \[4\] `string`.
    S(String),
    /// \[5\] `bytes` (an ID).
    Id(Vec<u8>),
}

/// `PartialSummary`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WirePartial {
    /// \[1\]
    pub total: u64,
    /// \[2\]
    pub succeeded: u64,
    /// \[3\]
    pub failed: u64,
    /// \[4\]
    pub indeterminate: u64,
    /// \[5\]
    pub skipped: u64,
    /// \[6\]
    pub cancelled: u64,
    /// \[7\]
    pub items_cursor: Vec<u8>,
}

/// What the call that received the status was, for the effect of an unclassifiable or uncertain reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    /// The call changed nothing; its effect is `none` whatever the reply.
    Read,
    /// The call may have changed state. Carries the caller's own reconcile identity for the request (its
    /// `CommitId`, upload, operation or job), used when the reply leaves the effect unknown without one.
    Mutation(Option<ReconcileRef>),
}

/// A defect in a received status (§3.22: "logged as a peer defect"). None changes the call's outcome towards
/// success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerDefect {
    /// `code` was 0, or not an `ErrorCode` layout (domain 0 or ≥ 0x80, reserved bits set, ordinal 0).
    InvalidCode,
    /// A known code arrived with a different, non-zero wire kind; the registry kind was used.
    KindMismatch {
        /// The wire kind.
        wire: u32,
    },
    /// The wire retry class is not in the code's `retry_allowed`, or not a retry class; the default was used.
    RetryNotAllowed {
        /// The wire value.
        wire: u32,
    },
    /// The wire effect is not in the code's allowed effects, or not an effect; it was never weakened.
    EffectNotAllowed {
        /// The wire value.
        wire: u32,
    },
    /// `effect = partial`, which needs a `PartialSummary` (and `PartialOutcome`, §3.18, does not exist yet).
    PartialUnsupported,
    /// `effect = unknown` with no valid `reconcile`.
    UnknownWithoutReconcile,
    /// The `reconcile` fields do not match its kind's row (§3.22 table).
    InvalidReconcile,
    /// The encoding exceeded [`MAX_ENCODED`]; params and partial were dropped.
    Oversize {
        /// The encoded length.
        len: usize,
    },
    /// More than [`MAX_PARAMS`] params, or more than [`MAX_PARAMS_BYTES`]; all were dropped.
    ParamsOverBound,
    /// The guard was too long or not a `GuardId`; it was dropped.
    BadGuard,
    /// The origin was too long; it was dropped.
    OriginOverBound,
    /// The vendor detail was too long; it was dropped.
    VendorOverBound,
    /// A `FAILED` (or other non-OK) reply carried no `ErrorStatus`.
    MissingStatus,
    /// The `ErrorStatus` could not be decoded at all.
    Malformed,
}

/// The receiver's classification of a reply (§3.22 decoding rules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedStatus {
    /// The code the receiver acts on: the wire code when it is classifiable, else the `ERR_*` substitute.
    pub code: ErrorCode,
    /// The raw wire code.
    pub wire_code: u32,
    /// The kind.
    pub kind: ErrorKind,
    /// The retry class.
    pub retry: RetryClass,
    /// The effect: never weaker than the peer's.
    pub effect: Effect,
    /// The reconcile identity: the peer's when valid, else the caller's for an uncertain mutation.
    pub reconcile: Option<ReconcileRef>,
    /// The guard, validated.
    pub guard: Option<String>,
    /// The retry-after hint.
    pub retry_after: Option<RetryAfter>,
    /// The origin.
    pub origin: Option<String>,
    /// The detail params, kept for logging until `SafeDetail` (§3.9) exists.
    pub params: Vec<WireParam>,
    /// The vendor detail.
    pub vendor: Vec<u8>,
    /// Every defect found.
    pub defects: Vec<PeerDefect>,
}

const ID_LEN: usize = 16;
const FINGERPRINT_LEN: usize = 8;
const DIGEST_LEN: usize = 32;

/// A 16-byte ID: exactly 16 bytes and never all zeros, since no SEAM-02 ID is zero (a zero `Commit` could never be
/// reconciled; nv-stx5's review of #462).
fn id16(b: &[u8]) -> Option<u128> {
    <[u8; ID_LEN]>::try_from(b)
        .ok()
        .map(u128::from_be_bytes)
        .filter(|v| *v != 0)
}

impl ReconcileRef {
    /// The wire form (§3.22 table). An `Upload` part 0 is the whole upload (part numbers start at 1).
    pub fn to_wire(&self) -> WireReconcile {
        let id = |v: u128| v.to_be_bytes().to_vec();
        let w = |kind, id, part, digest: Vec<u8>, attempt| WireReconcile {
            kind,
            id,
            part,
            digest,
            attempt,
        };
        match *self {
            Self::Commit { commit_id } => w(1, id(commit_id), 0, Vec::new(), 0),
            Self::Upload { upload_id, part } => {
                w(2, id(upload_id), part.unwrap_or(0), Vec::new(), 0)
            }
            Self::Operation { operation_id } => w(3, id(operation_id), 0, Vec::new(), 0),
            Self::Idempotency { key_fingerprint } => {
                w(4, key_fingerprint.to_vec(), 0, Vec::new(), 0)
            }
            Self::Job { job_id, attempt } => w(5, id(job_id), 0, Vec::new(), attempt),
            Self::ChannelOperation {
                key_fingerprint,
                artifact_digest,
            } => w(
                6,
                key_fingerprint.to_vec(),
                0,
                artifact_digest.map_or_else(Vec::new, |d| d.to_vec()),
                0,
            ),
            Self::KeyLease { lease_id } => w(7, id(lease_id), 0, Vec::new(), 0),
            Self::VendorTask { owner, task } => {
                w(8, task.to_vec(), u32::from(owner), Vec::new(), 0)
            }
            Self::Checkpoint { checkpoint_id } => w(9, id(checkpoint_id), 0, Vec::new(), 0),
        }
    }

    /// Reads a wire reference. `None` for kind 0, an unknown kind, or any field outside its kind's row or of the
    /// wrong length (§3.22 table).
    pub fn from_wire(w: &WireReconcile) -> Option<Self> {
        let no_part = w.part == 0;
        let no_digest = w.digest.is_empty();
        let no_attempt = w.attempt == 0;
        let plain = no_part && no_digest && no_attempt;
        match w.kind {
            1 if plain => Some(Self::Commit {
                commit_id: id16(&w.id)?,
            }),
            2 if no_digest && no_attempt => Some(Self::Upload {
                upload_id: id16(&w.id)?,
                part: (w.part != 0).then_some(w.part),
            }),
            3 if plain => Some(Self::Operation {
                operation_id: id16(&w.id)?,
            }),
            4 if plain => Some(Self::Idempotency {
                key_fingerprint: <[u8; FINGERPRINT_LEN]>::try_from(w.id.as_slice()).ok()?,
            }),
            5 if no_part && no_digest => Some(Self::Job {
                job_id: id16(&w.id)?,
                attempt: w.attempt,
            }),
            6 if no_part && no_attempt => Some(Self::ChannelOperation {
                key_fingerprint: <[u8; FINGERPRINT_LEN]>::try_from(w.id.as_slice()).ok()?,
                artifact_digest: if no_digest {
                    None
                } else {
                    Some(<[u8; DIGEST_LEN]>::try_from(w.digest.as_slice()).ok()?)
                },
            }),
            7 if plain => Some(Self::KeyLease {
                lease_id: id16(&w.id)?,
            }),
            8 if no_digest && no_attempt => Some(Self::VendorTask {
                owner: u16::try_from(w.part).ok()?,
                task: id16(&w.id)?.to_be_bytes(),
            }),
            9 if plain => Some(Self::Checkpoint {
                checkpoint_id: id16(&w.id)?,
            }),
            _ => None,
        }
    }
}

impl NvStxError {
    /// The wire form for the `Internal` audience, the only one that receives an `ErrorStatus` (§3.22 item 3):
    /// it carries the guard and the origin. Params and partial stay empty until `SafeDetail` and `PartialOutcome`
    /// exist (§3.9, §3.18).
    // SEAM-20 INV-ERR-05: an ErrorStatus never reaches an S3 client or tenant caller, so operator fields are safe here.
    pub fn to_status(&self) -> ErrorStatus {
        ErrorStatus {
            code: self.code().get(),
            kind: u32::from(self.kind().to_wire()),
            retry: u32::from(self.retry().to_wire()),
            effect: u32::from(self.effect().to_wire()),
            guard: self
                .guard()
                .map_or_else(String::new, |g| g.as_str().to_owned()),
            retry_after_ms: self.retry_after().map_or(0, RetryAfter::as_millis),
            reconcile: self.reconcile().map(ReconcileRef::to_wire),
            params: Vec::new(),
            partial: None,
            origin: self.origin().unwrap_or("").to_owned(),
            message_id: self
                .entry()
                .map_or_else(String::new, |e| e.message_id().to_owned()),
            vendor: Vec::new(),
        }
    }
}

fn params_len(params: &[WireParam]) -> usize {
    params.iter().fold(0usize, |acc, p| {
        let value = match &p.value {
            None => 0,
            Some(WireValue::U(_) | WireValue::I(_)) => 8,
            Some(WireValue::S(s)) => s.len(),
            Some(WireValue::Id(b)) => b.len(),
        };
        acc.saturating_add(p.key.len())
            .saturating_add(value)
            .saturating_add(p.owner_scope.len())
    })
}

/// Decodes a received `ErrorStatus` (§3.22). `wire_len` is its encoded length as the codec read it.
// SEAM-20 INV-ERR-01: no branch yields success; an unclassifiable reply is ERR_UNKNOWN_CODE, an uncertain mutation
// stays unknown.
pub fn decode_status(s: &ErrorStatus, wire_len: usize, call: Call) -> DecodedStatus {
    let mut defects = Vec::new();
    let mutation = matches!(call, Call::Mutation(_));
    let wire_code = ErrorCode::from_wire(s.code);
    if wire_code.is_none() {
        defects.push(PeerDefect::InvalidCode);
    }
    let entry = wire_code.and_then(registry::lookup);
    let wire_kind = u16::try_from(s.kind).ok().and_then(ErrorKind::from_wire);
    let wire_retry = u8::try_from(s.retry).ok().and_then(RetryClass::from_wire);
    let wire_effect = u8::try_from(s.effect).ok().and_then(Effect::from_wire);

    let wire_ref = match &s.reconcile {
        None => None,
        Some(w) => {
            let r = ReconcileRef::from_wire(w);
            if r.is_none() {
                defects.push(PeerDefect::InvalidReconcile);
            }
            r
        }
    };

    let (code, kind, retry, effect) = if let Some(e) = entry {
        let kind = e.kind();
        if s.kind != 0 && wire_kind != Some(kind) {
            defects.push(PeerDefect::KindMismatch { wire: s.kind });
        }
        let retry = match wire_retry {
            Some(r) if e.allows_retry(r) => r,
            _ if s.retry == 0 => e.retry(),
            _ => {
                defects.push(PeerDefect::RetryNotAllowed { wire: s.retry });
                e.retry()
            }
        };
        let effect = match wire_effect {
            Some(Effect::Partial) => Effect::Partial,
            Some(x) if e.allows_effect(x) => x,
            _ if s.effect == 0 => e.effect(),
            other => {
                defects.push(PeerDefect::EffectNotAllowed { wire: s.effect });
                // Never weaken the peer's effect: a disallowed non-`none` effect on a mutation is `unknown`.
                if mutation && other != Some(Effect::None) {
                    Effect::Unknown
                } else {
                    e.effect()
                }
            }
        };
        (e.code(), kind, retry, effect)
    } else if let Some(k) = wire_kind {
        let retry = wire_retry.unwrap_or(k.default_retry());
        let effect = match wire_effect {
            Some(x) => x,
            None if mutation && s.effect != 0 => Effect::Unknown,
            None => k.default_effect(),
        };
        (wire_code.unwrap_or(err::ERR_UNKNOWN_CODE), k, retry, effect)
    } else {
        let effect = if mutation {
            Effect::Unknown
        } else {
            Effect::None
        };
        (
            err::ERR_UNKNOWN_CODE,
            ErrorKind::Internal,
            RetryClass::No,
            effect,
        )
    };

    // A read changed nothing, whatever the reply says.
    let effect = match (effect, mutation) {
        (_, false) => Effect::None,
        (Effect::Partial, true) => {
            // SEAM-20 INV-ERR-13: some items may have committed and no PartialOutcome can be carried yet.
            defects.push(PeerDefect::PartialUnsupported);
            Effect::Unknown
        }
        (e, true) => e,
    };

    let mut d = DecodedStatus {
        code,
        wire_code: s.code,
        kind,
        retry,
        effect,
        reconcile: None,
        guard: None,
        retry_after: RetryAfter::from_millis(s.retry_after_ms),
        origin: None,
        params: Vec::new(),
        vendor: Vec::new(),
        defects,
    };
    settle_unknown(&mut d, wire_ref, wire_effect == Some(Effect::Unknown), call);

    // Bounds: an over-bound field is dropped, never trusted.
    if wire_len > MAX_ENCODED {
        d.defects.push(PeerDefect::Oversize { len: wire_len });
    } else if s.params.len() > MAX_PARAMS || params_len(&s.params) > MAX_PARAMS_BYTES {
        d.defects.push(PeerDefect::ParamsOverBound);
    } else {
        d.params = s.params.clone();
    }
    if !s.guard.is_empty() {
        if s.guard.len() <= MAX_GUARD && is_guard_name(s.guard.as_bytes()) {
            d.guard = Some(s.guard.clone());
        } else {
            d.defects.push(PeerDefect::BadGuard);
        }
    }
    if !s.origin.is_empty() {
        if s.origin.len() <= MAX_ORIGIN {
            d.origin = Some(s.origin.clone());
        } else {
            d.defects.push(PeerDefect::OriginOverBound);
        }
    }
    if s.vendor.len() <= MAX_VENDOR {
        d.vendor = s.vendor.clone();
    } else {
        d.defects.push(PeerDefect::VendorOverBound);
    }
    d
}

/// The reconcile identity of an `unknown` effect (INV-ERR-13). The peer's valid reference wins, else the caller's.
/// An unknown effect the peer sent without a valid reference is a defect, and the caller sees `outcome_unknown`
/// with its own identity. With no identity at all the result is `outcome_unknown` with none: never replay.
fn settle_unknown(
    d: &mut DecodedStatus,
    wire_ref: Option<ReconcileRef>,
    peer_said_unknown: bool,
    call: Call,
) {
    if d.effect != Effect::Unknown {
        d.reconcile = None;
        return;
    }
    let caller = match call {
        Call::Mutation(r) => r,
        Call::Read => None,
    };
    if wire_ref.is_some() {
        d.reconcile = wire_ref;
        return;
    }
    let outcome_unknown = peer_said_unknown || caller.is_none();
    if peer_said_unknown {
        d.defects.push(PeerDefect::UnknownWithoutReconcile);
    }
    d.reconcile = caller;
    if outcome_unknown {
        d.code = err::ERR_OUTCOME_UNKNOWN;
        d.kind = ErrorKind::OutcomeUnknown;
        d.retry = RetryClass::Reconcile;
    }
}

/// A non-OK reply (for example `RpcStatus` 23 `FAILED`) that carried no `ErrorStatus`: decoded like an unknown code
/// with an unknown kind (§3.22).
pub fn decode_missing(call: Call) -> DecodedStatus {
    let mut d = decode_status(&ErrorStatus::default(), 0, call);
    d.defects.retain(|x| *x != PeerDefect::InvalidCode);
    d.defects.push(PeerDefect::MissingStatus);
    d
}

/// An `ErrorStatus` the codec could not decode: `ERR_MALFORMED_MESSAGE` (`protocol_violation`), with the effect
/// `unknown` for a mutation (§3.27).
pub fn decode_malformed(call: Call) -> DecodedStatus {
    let mutation = matches!(call, Call::Mutation(_));
    let mut d = DecodedStatus {
        code: err::ERR_MALFORMED_MESSAGE,
        wire_code: 0,
        kind: ErrorKind::ProtocolViolation,
        retry: RetryClass::No,
        effect: if mutation {
            Effect::Unknown
        } else {
            Effect::None
        },
        reconcile: None,
        guard: None,
        retry_after: None,
        origin: None,
        params: Vec::new(),
        vendor: Vec::new(),
        defects: vec![PeerDefect::Malformed],
    };
    settle_unknown(&mut d, None, false, call);
    d
}

#[cfg(test)]
mod tests;
