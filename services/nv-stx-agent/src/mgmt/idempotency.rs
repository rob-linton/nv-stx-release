//! Durable management idempotency at node authority (SEAM-17 §3.6 and INV-MGT-07/-10; SEAM-20 §3.16): the one helper
//! every node-authority mutation route uses to replay, refuse or record under an `Idempotency-Key`.
//!
//! - **Binding.** [`Binding::new`] computes SEAM-20 §3.16 `binding_digest` over the node authority, the actor (system
//!   scope: every node-local principal is a system principal), the operation name, the route's target, the exact
//!   `If-Match` and the body digest ([`body_digest`]: SHA-256 of the body's RFC 8785 bytes, or of the raw bytes when
//!   the body is not I-JSON). The tuple's bytes are `nv_stx_errors::idempotency`'s.
//! - **Store.** The `0x0042` records of the host journal (`nv_stx_mgmt_api::idempotency`) are the store; there is no
//!   second, in-memory table. Every lookup ([`prior`]) folds the journal's committed frames under the journal lock, so
//!   an agent that restarts over the same journal answers a retry from the record a previous process wrote.
//! - **Record.** [`record`] builds the `0x0042` frame for the batch of the mutation it answers (SEAM-19 §3.20 batch
//!   rule: state records, the idempotency record, the audit record, one `fdatasync`), and [`admit`] re-checks, under
//!   the same lock as that append, that no record of the binding landed meanwhile and that the capacity holds. Only a
//!   committed outcome is recorded: a refusal never is (SEAM-20 §3.16 `state`).
//! - **Retention.** A record expires at `created + 24 h` (OD-ERR-06's default), but only while the node's time is
//!   qualified; while it is not, expiry waits (SEAM-20 §3.16 protocol rule). This agent has no time qualification
//!   source (no trusted time, SEAM-06), so [`NODE_CLOCK`] is [`TimeQuality::Unqualified`] and records expire only by
//!   that rule's capacity bound: 1,024 records or 1 MiB (OD-ERR-06), past which a new mutation is refused
//!   `MGT_LOCAL_PERSIST_FAILED` (`resource_exhausted`), nothing run.
//! - **Replay.** [`replay`] answers the recorded status, body and entity tag with `Idempotent-Replayed: true`. A body
//!   over 1 KiB is recorded as its SHA-256 and the resource link the route renders it from again; a rendering that is
//!   unavailable or differs is `ERR_IDEMPOTENCY_STORE_UNAVAILABLE`, never a second execution.

use nv_stx_errors::idempotency::{ActorScope, AuthorityScope, BindingTuple};
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::idempotency::{
    self as rec, DEFAULT_RETENTION_MS, IdempotencyRecord, IdempotencyState, MAX_INLINE_BODY,
    ReplayBody,
};
use nv_stx_package::sha256;
use nv_stx_types::id::{AuditEventId, PrincipalId};

use super::local::Refusal;
use super::session::Answer;

/// Whether the node's time is qualified (SEAM-20 §3.16 `created_at`: the host wall clock with its qualification state).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimeQuality {
    /// No qualification: records never expire (expiry waits, bounded by capacity).
    Unqualified,
    /// Qualified: a record past `expires_unix_ms` is gone.
    Qualified,
}

/// The node's clock state for retention: this agent has no qualification source (SEAM-06 trusted time is absent), so
/// expiry never runs (SEAM-20 §3.16).
pub(crate) const NODE_CLOCK: TimeQuality = TimeQuality::Unqualified;

/// The most live records the node journal holds (SEAM-20 OD-ERR-06).
pub(crate) const CAPACITY_RECORDS: usize = 1024;
/// The most bytes of live record payloads (SEAM-20 OD-ERR-06: 1 MiB).
pub(crate) const CAPACITY_BYTES: usize = 1024 * 1024;
/// An upper bound on one record's payload: a 1 KiB body, a 128-byte key, operation and etag, a 512-byte link and
/// location, the fixed members and the map heads. What a route that learns its body late reserves before it runs.
pub(crate) const MAX_RECORD_BYTES: usize = 2 * 1024 + 512;

/// One request's idempotency binding: the record key (actor, key), the operation, and the digest compared on replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Binding {
    pub(crate) actor: PrincipalId,
    pub(crate) key: String,
    pub(crate) operation: &'static str,
    pub(crate) digest: [u8; 32],
}

/// SHA-256 of `body`'s RFC 8785 (JCS) bytes when it is I-JSON, else of its raw bytes (SEAM-20 §3.16 `body_digest`).
pub(crate) fn body_digest(body: &[u8]) -> [u8; 32] {
    match nv_stx_package::json::parse_strict(body, true).and_then(|v| nv_stx_package::json::jcs(&v))
    {
        Ok(canonical) => sha256(&canonical),
        Err(_) => sha256(body),
    }
}

impl Binding {
    /// The binding of a request at node authority on `node` by `actor` under `key` for `operation` on `target`, with
    /// the exact `if_match` and the body's [`body_digest`].
    ///
    /// # Errors
    /// `ERR_IDEMPOTENCY_KEY_INVALID` for a key outside SEAM-20 §3.16's rule, `ERR_INTERNAL` for a target with no
    /// encoding.
    pub(crate) fn new(
        node: [u8; 16],
        actor: PrincipalId,
        key: &str,
        operation: &'static str,
        target: &str,
        if_match: Option<&str>,
        body_digest: [u8; 32],
    ) -> Result<Self, ErrorCode> {
        if !nv_stx_errors::idempotency::valid_key(key.as_bytes()) {
            return Err(err::ERR_IDEMPOTENCY_KEY_INVALID);
        }
        // SEAM-17 INV-MGT-10: the record binds actor scope, target, operation and body (SEAM-20 §3.16)
        let input = BindingTuple {
            authority_scope: AuthorityScope::Node,
            authority_id: node,
            actor_scope: ActorScope::System,
            actor: *actor.as_bytes(),
            operation,
            target,
            if_match: if_match.map(str::as_bytes),
            schema_digest: None,
            body_digest,
        }
        .digest_input()
        .map_err(|_| err::ERR_INTERNAL)?;
        Ok(Self {
            actor,
            key: key.to_owned(),
            operation,
            digest: sha256(&input),
        })
    }
}

/// What the journal holds for a binding.
#[derive(Debug)]
pub(crate) enum Prior {
    /// No live record: the request runs.
    Fresh,
    /// A live record with the same digest: its answer is replayed.
    Replay(Box<IdempotencyRecord>),
    /// A live record under the same actor and key with another digest: 409, nothing runs.
    Conflict,
}

fn live(r: &IdempotencyRecord, now_ms: u64, clock: TimeQuality) -> bool {
    // Per SEAM-20 §3.16, retention expiry never runs while the node's time is unqualified
    clock == TimeQuality::Unqualified || now_ms < r.expires_unix_ms
}

/// The latest `0x0042` record of `b`'s actor and key among `frames`, judged live at `now_ms`.
///
/// # Errors
/// `ERR_IDEMPOTENCY_STORE_UNAVAILABLE` when a `0x0042` frame that is, or may be, this actor's and key's does not
/// decode: the store cannot be read, so the mutation is not run (SEAM-20 §3.16). A record that does not decode but
/// names another actor or key is not this request's and is passed over.
pub(crate) fn prior(
    frames: &[Frame],
    b: &Binding,
    now_ms: u64,
    clock: TimeQuality,
) -> Result<Prior, ErrorCode> {
    let mut latest: Option<IdempotencyRecord> = None;
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        match rec::decode_idempotency_record(&f.payload, f.payload_version) {
            Ok(r) => {
                if r.actor == b.actor && r.key == b.key {
                    latest = Some(r);
                }
            }
            Err(e) => {
                let ours = rec::actor_key_of(&f.payload)
                    .is_none_or(|(actor, key)| actor == b.actor && key == b.key);
                if ours {
                    tracing::error!(f.seq = f.seq, error = %e, "idempotency: a 0x0042 record does not decode");
                    return Err(err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE);
                }
            }
        }
    }
    Ok(match latest {
        Some(r) if live(&r, now_ms, clock) => {
            if r.binding_digest == b.digest {
                Prior::Replay(Box::new(r))
            } else {
                Prior::Conflict
            }
        }
        _ => Prior::Fresh,
    })
}

/// Whether one more record of `extra` payload bytes fits the capacity (SEAM-20 OD-ERR-06) beside the live records of
/// `frames` at `now_ms`. An undecodable `0x0042` frame counts as live.
pub(crate) fn room(frames: &[Frame], now_ms: u64, clock: TimeQuality, extra: usize) -> bool {
    let (mut n, mut bytes) = (0usize, 0usize);
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        let counts = rec::decode_idempotency_record(&f.payload, f.payload_version)
            .map_or(true, |r| live(&r, now_ms, clock));
        if counts {
            n = n.saturating_add(1);
            bytes = bytes.saturating_add(f.payload.len());
        }
    }
    n < CAPACITY_RECORDS && bytes.saturating_add(extra) <= CAPACITY_BYTES
}

/// Why a record cannot be appended now.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotAdmitted {
    /// A live record of the binding's actor and key landed first (same or other digest): the caller replays or
    /// refuses, and appends nothing.
    Recorded,
    /// The capacity is full: `MGT_LOCAL_PERSIST_FAILED`, nothing appended.
    Full,
    /// The store cannot be read: `ERR_IDEMPOTENCY_STORE_UNAVAILABLE`, nothing appended.
    Unreadable,
}

impl NotAdmitted {
    /// The refusal's code.
    pub(crate) fn code(&self) -> ErrorCode {
        match self {
            NotAdmitted::Recorded => err::ERR_IDEMPOTENCY_KEY_REUSED,
            NotAdmitted::Full => mgt::MGT_LOCAL_PERSIST_FAILED,
            NotAdmitted::Unreadable => err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE,
        }
    }
}

/// The last check before the batch is appended, under the same journal lock: `b` is still unrecorded and a record of
/// `len` bytes fits.
///
/// # Errors
/// [`NotAdmitted`].
pub(crate) fn admit(
    frames: &[Frame],
    b: &Binding,
    now_ms: u64,
    clock: TimeQuality,
    len: usize,
) -> Result<(), NotAdmitted> {
    // Per SEAM-20 §3.16, of concurrent first requests with one key exactly one atomic write wins
    match prior(frames, b, now_ms, clock) {
        Ok(Prior::Fresh) => {}
        Ok(_) => return Err(NotAdmitted::Recorded),
        Err(_) => return Err(NotAdmitted::Unreadable),
    }
    // Per SEAM-20 §3.16, a node journal full of unexpired keys refuses new mutations (resource_exhausted)
    if !room(frames, now_ms, clock, len) {
        tracing::warn!(
            capacity_records = CAPACITY_RECORDS,
            capacity_bytes = CAPACITY_BYTES,
            "idempotency: the node journal's idempotency capacity is full; the mutation is refused"
        );
        return Err(NotAdmitted::Full);
    }
    Ok(())
}

/// The committed outcome a record answers.
pub(crate) struct Outcome<'a> {
    /// A 2xx.
    pub(crate) status: u16,
    /// The exact response body.
    pub(crate) body: &'a [u8],
    /// The resource the body is rendered from again when it is over 1 KiB.
    pub(crate) link: &'a str,
    /// The response's quoted entity tag.
    pub(crate) etag: Option<&'a str>,
    /// The created or changed resource's ID.
    pub(crate) resource_id: Option<[u8; 16]>,
}

/// The `0x0042` frame `(record_type, payload_version, payload)` for `b`'s outcome `o`, the mutation's audit event
/// `audit_ref`, committed at `now_ms`.
///
/// # Errors
/// `ERR_INTERNAL` when the record does not encode (a link or etag over its bound).
pub(crate) fn record(
    b: &Binding,
    o: &Outcome<'_>,
    audit_ref: AuditEventId,
    now_ms: u64,
    clock: TimeQuality,
) -> Result<(u16, u16, Vec<u8>), ErrorCode> {
    // SEAM-20 OD-ERR-06: inline replay bodies <= 1 KiB on the node journal; a longer one is its digest and link
    let body = if o.body.len() <= MAX_INLINE_BODY {
        ReplayBody::Inline(o.body.to_vec())
    } else {
        ReplayBody::Linked {
            sha256: sha256(o.body),
            link: o.link.to_owned(),
        }
    };
    let r = IdempotencyRecord {
        key: b.key.clone(),
        actor: b.actor,
        operation: b.operation.to_owned(),
        binding_digest: b.digest,
        state: IdempotencyState::Completed,
        http_status: o.status,
        resource_id: o.resource_id,
        body,
        etag: o.etag.map(str::to_owned),
        location: None,
        created_unix_ms: now_ms,
        expires_unix_ms: now_ms.saturating_add(DEFAULT_RETENTION_MS),
        time_qualified: clock == TimeQuality::Qualified,
        audit_ref,
    };
    let bytes = rec::encode_idempotency_record(&r).map_err(|e| {
        tracing::warn!(error = %e, operation = b.operation, "idempotency: the 0x0042 record does not encode");
        err::ERR_INTERNAL
    })?;
    Ok((rec::RECORD_TYPE, rec::PAYLOAD_VERSION, bytes))
}

/// The SEAM-18 event ID of an encoded `0x0100` audit record, for a record's `audit_ref`.
pub(crate) fn audit_ref(audit: &(u16, u16, Vec<u8>)) -> Option<AuditEventId> {
    let ev = nv_stx_telemetry::audit::decode(&audit.2).ok()?;
    let id = <[u8; 16]>::try_from(ev.event().event_id.as_slice()).ok()?;
    AuditEventId::from_bytes(id).ok()
}

/// A route's renderer of a longer body: from the journal's `frames`, the record's link and entity tag, the exact body
/// the first response carried, or `None` when it cannot be rendered.
pub(crate) type Render<'a> = &'a dyn Fn(&[Frame], &str, Option<&str>) -> Option<Vec<u8>>;

/// The replay of `r` (SEAM-17 §3.6 "Replay"): the recorded status, body and entity tag, with `Idempotent-Replayed:
/// true`. A linked body is rendered by `render` and must hash to the recorded digest.
pub(crate) fn replay(r: &IdempotencyRecord, frames: &[Frame], render: Render<'_>) -> Answer {
    let body = match &r.body {
        ReplayBody::Inline(b) => b.clone(),
        ReplayBody::Linked { sha256: d, link } => {
            match render(frames, link, r.etag.as_deref()) {
                Some(b) if sha256(&b) == *d => b,
                other => {
                    // Per SEAM-20 §3.16, a record that cannot be read back to its answer runs nothing a second time
                    tracing::error!(
                        operation = %r.operation,
                        rendered = other.is_some(),
                        "idempotency: a replay's linked body cannot be rendered to the recorded digest"
                    );
                    return Answer::Refused(Refusal::problem(
                        err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE,
                    ));
                }
            }
        }
    };
    match &r.etag {
        Some(t) => Answer::ReplayedTagged(r.http_status, body, t.clone()),
        None => Answer::Replayed(r.http_status, body),
    }
}

/// A renderer for a route whose longer bodies cannot be rendered again: such a replay is
/// `ERR_IDEMPOTENCY_STORE_UNAVAILABLE`.
pub(crate) fn no_render(_: &[Frame], _: &str, _: Option<&str>) -> Option<Vec<u8>> {
    None
}

#[cfg(test)]
mod tests;
