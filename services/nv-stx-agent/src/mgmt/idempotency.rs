//! Durable management idempotency at node authority (SEAM-17 §3.6 and INV-MGT-07/-10; SEAM-20 §3.16): the one helper
//! every node-authority mutation route uses to replay, refuse or record under an `Idempotency-Key`.
//!
//! - **Binding.** [`Binding::new`] computes SEAM-20 §3.16 `binding_digest` over the node authority, the actor (system
//!   scope: every node-local principal is a system principal), the operation name, the route's target, the exact
//!   `If-Match` and the body digest ([`body_digest`]: SHA-256 of the body's RFC 8785 bytes, or of the raw bytes when
//!   the body is not I-JSON). The tuple's bytes are `nv_stx_errors::idempotency`'s.
//! - **Store.** The `0x0042` records of the host journal (`nv_stx_mgmt_api::idempotency`) are the store; there is no
//!   second, in-memory table. Every lookup ([`prior`]) folds the journal's committed frames under the journal lock, so
//!   an agent that restarts over the same journal answers a retry from the record a previous process wrote. A host's
//!   [`Decoded`] only caches each frame's decoding by seq, so a scan is a lookup per record, not a decode.
//! - **Record.** [`record`] builds the `0x0042` frame for the batch of the mutation it answers (SEAM-19 §3.20 batch
//!   rule: state records, the idempotency record, the audit record, one `fdatasync`), and [`admit`] re-checks, under
//!   the same lock as that append, that no record of the binding landed meanwhile and that the capacity holds. Only a
//!   committed outcome is recorded: a refusal never is (SEAM-20 §3.16 `state`).
//! - **Retention** (XO ruling, 10 November 2026, under SEAM-20 §3.16). Expiry runs on the boot clock, never the wall
//!   clock (the card has no trusted time, SEAM-06): every record carries the boot ID and `CLOCK_BOOTTIME` at its
//!   terminal outcome ([`record`]), and [`expired`] is the one rule, used by the lookup ([`prior`]) and the capacity
//!   ([`room`]) alike. A record of this boot expires once `R` ([`RETENTION_NS`], OD-ERR-06's 24 h) has passed on the
//!   boot clock; one of an earlier boot once this boot's clock has passed `R`. It fails to keep: an unstamped record, an
//!   unreadable boot ID or boot clock, or a journal that is not this node's never expires. An expired record is never
//!   replayed (a retry is a fresh request) and does not count against the capacity, 1,024 unexpired records or 1 MiB
//!   (OD-ERR-06), past which a new mutation is refused `MGT_LOCAL_PERSIST_FAILED` (`resource_exhausted`), nothing run.
//!   No row is deleted: expired rows stay in the journal (its byte bound is owed to a SEAM-19 fold rule and the
//!   compaction caller).
//! - **Replay.** [`replay`] answers the recorded status, body and entity tag with `Idempotent-Replayed: true`. A body
//!   over 1 KiB is recorded as its SHA-256 and the resource link the route renders it from again; a rendering that is
//!   unavailable or differs is `ERR_IDEMPOTENCY_STORE_UNAVAILABLE`, never a second execution.

use std::sync::Arc;

use nv_stx_errors::idempotency::{ActorScope, AuthorityScope, BindingTuple};
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::idempotency::{
    self as rec, BootStamp, DEFAULT_RETENTION_MS, IdempotencyRecord, IdempotencyState,
    MAX_INLINE_BODY, ReplayBody,
};
use nv_stx_package::sha256;
use nv_stx_types::id::{AuditEventId, PrincipalId};

use super::local::Refusal;
use super::session::Answer;

/// `R`, the retention on the boot clock: SEAM-20 OD-ERR-06's default, 24 h (no configuration key sets it today).
pub(crate) const RETENTION_NS: u64 = DEFAULT_RETENTION_MS.saturating_mul(1_000_000);

/// The kernel's ID of the running boot (a UUID in text, read once at start).
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
/// The kernel's boot clock in seconds: `/proc/uptime`'s first field is `CLOCK_BOOTTIME` (suspend included), read with
/// `std` alone, so the agent needs no new crate or rustix feature for it.
const UPTIME_PATH: &str = "/proc/uptime";

/// The node's boot clock at one instant.
pub(crate) type BootNow = BootStamp;

/// Where the boot clock comes from: the kernel ([`SystemBoot`]) or a test's.
pub(crate) trait BootSource: Send + Sync {
    /// The ID of the boot the agent started in, read once at start; `None` when it could not be read or parsed.
    fn boot_id(&self) -> Option<[u8; 16]>;
    /// `CLOCK_BOOTTIME` now, in nanoseconds; `None` when it cannot be read.
    fn boottime_ns(&self) -> Option<u64>;
}

/// The kernel's boot clock: the boot ID read once when built, `CLOCK_BOOTTIME` read at each call.
pub(crate) struct SystemBoot {
    boot_id: Option<[u8; 16]>,
}

impl SystemBoot {
    /// Reads the boot ID once. An unreadable or unparseable one is logged and leaves every record unexpired.
    pub(crate) fn read() -> Self {
        let boot_id = std::fs::read_to_string(BOOT_ID_PATH)
            .ok()
            .as_deref()
            .and_then(parse_boot_id);
        if boot_id.is_none() {
            tracing::warn!(
                f.path = BOOT_ID_PATH,
                "idempotency: the boot ID cannot be read; no idempotency record expires"
            );
        }
        Self { boot_id }
    }
}

impl BootSource for SystemBoot {
    fn boot_id(&self) -> Option<[u8; 16]> {
        self.boot_id
    }
    fn boottime_ns(&self) -> Option<u64> {
        std::fs::read_to_string(UPTIME_PATH)
            .ok()
            .as_deref()
            .and_then(parse_uptime_ns)
    }
}

/// The 16 bytes of a boot ID as the kernel prints it (`8-4-4-4-12` hex digits, one trailing newline); `None` for any
/// other text or an all-zero ID.
pub(crate) fn parse_boot_id(text: &str) -> Option<[u8; 16]> {
    let t = text.strip_suffix('\n').unwrap_or(text);
    let groups: Vec<&str> = t.split('-').collect();
    if groups.iter().map(|g| g.len()).collect::<Vec<_>>() != [8, 4, 4, 4, 12] {
        return None;
    }
    let digits: String = groups.concat();
    let mut out = [0u8; 16];
    for (o, pair) in out.iter_mut().zip(digits.as_bytes().chunks(2)) {
        let s = std::str::from_utf8(pair).ok()?;
        *o = u8::from_str_radix(s, 16).ok()?;
    }
    // from_str_radix takes a leading '+'; a boot ID has none
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) || out == [0; 16] {
        return None;
    }
    Some(out)
}

/// `CLOCK_BOOTTIME` now in nanoseconds, from `/proc/uptime` (a local file read, no other call); `None` when it cannot be
/// read. S4.28 slice 1: the observation times of node `/capabilities` integration facets.
pub(crate) fn boottime_now_ns() -> Option<u64> {
    std::fs::read_to_string(UPTIME_PATH)
        .ok()
        .as_deref()
        .and_then(parse_uptime_ns)
}

/// `/proc/uptime`'s first field (`<seconds>.<fraction>`) in nanoseconds; `None` when it does not parse or overflows.
pub(crate) fn parse_uptime_ns(text: &str) -> Option<u64> {
    let first = text.split_ascii_whitespace().next()?;
    let (whole, frac) = first.split_once('.').unwrap_or((first, ""));
    if whole.is_empty()
        || frac.len() > 9
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let secs: u64 = whole.parse().ok()?;
    let mut nanos: u64 = 0;
    for (i, b) in frac.bytes().enumerate() {
        let digit = u64::from(b.checked_sub(b'0')?);
        let place = 10u64.checked_pow(u32::try_from(8usize.checked_sub(i)?).ok()?)?;
        nanos = nanos.checked_add(digit.checked_mul(place)?)?;
    }
    secs.checked_mul(1_000_000_000)?.checked_add(nanos)
}

/// The retention clock of one node's management routes: its boot source and the node it is.
#[derive(Clone)]
pub(crate) struct Retention {
    source: Option<Arc<dyn BootSource>>,
    this_node: Option<[u8; 16]>,
}

impl Retention {
    /// No source and no node: records are never stamped and never expire (a host not yet wired, and tests that do
    /// not exercise retention).
    pub(crate) fn unwired() -> Self {
        Self {
            source: None,
            this_node: None,
        }
    }

    /// The clock of `this_node` on `source`.
    pub(crate) fn new(source: Arc<dyn BootSource>, this_node: [u8; 16]) -> Self {
        Self {
            source: Some(source),
            this_node: Some(this_node),
        }
    }

    /// The boot clock now: the boot ID and `CLOCK_BOOTTIME`, or `None` when either cannot be read.
    pub(crate) fn now(&self) -> Option<BootNow> {
        let s = self.source.as_ref()?;
        Some(BootNow {
            boot_id: s.boot_id()?,
            boottime_ns: s.boottime_ns()?,
        })
    }

    /// The clock and node a scan of the journal of `journal_node` judges records by.
    pub(crate) fn at(&self, journal_node: Option<[u8; 16]>) -> At {
        At {
            boot: self.now(),
            node: ThisNode {
                agent: self.this_node,
                journal: journal_node,
            },
        }
    }
}

/// The node the agent is, and the node the journal holding the records was opened for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ThisNode {
    /// The agent's node (its activated `NodeId`).
    pub(crate) agent: Option<[u8; 16]>,
    /// The journal's node (`Journal::node_id`).
    pub(crate) journal: Option<[u8; 16]>,
}

impl ThisNode {
    fn local(self) -> bool {
        matches!((self.agent, self.journal), (Some(a), Some(j)) if a == j)
    }
}

/// One scan's clock: the boot clock read once, and the node check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct At {
    /// The boot clock, or `None` when it cannot be read.
    pub(crate) boot: Option<BootNow>,
    /// The node check.
    pub(crate) node: ThisNode,
}

/// Why a record that might have expired is kept (fail to keep).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kept {
    /// The boot ID or the boot clock cannot be read now.
    NoClock,
    /// The record carries no boot stamp.
    Unstamped,
    /// The journal is not this node's, or a node is unknown.
    ForeignNode,
}

/// A record's state under the retention rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Expiry {
    /// Within `R`: replayed and counted.
    Live,
    /// Past `R`: never replayed, not counted.
    Expired,
    /// Not judged, so kept as live.
    Kept(Kept),
}

/// THE retention rule (XO ruling, 10 November 2026, under SEAM-20 §3.16), the one function the lookup and the capacity
/// both use. A record of the current boot has expired once `now - its boottime >= R`; one of another boot once
/// `now >= R` (at least `R` of this boot has passed since it was written). It fails to keep: no clock, no stamp, or a
/// journal not this node's is [`Expiry::Kept`], never read as "another boot, so expired".
pub(crate) fn expired(
    r: &IdempotencyRecord,
    now_boot: Option<BootNow>,
    this_node: ThisNode,
) -> Expiry {
    // Per SEAM-20 §3.16 (XO ruling, 10 November 2026), a record whose age cannot be proven on this node's boot clock
    // is kept, never expired
    let Some(now) = now_boot else {
        return Expiry::Kept(Kept::NoClock);
    };
    let Some(stamp) = r.boot else {
        return Expiry::Kept(Kept::Unstamped);
    };
    if !this_node.local() {
        return Expiry::Kept(Kept::ForeignNode);
    }
    let past = if stamp.boot_id == now.boot_id {
        now.boottime_ns.saturating_sub(stamp.boottime_ns) >= RETENTION_NS
    } else {
        now.boottime_ns >= RETENTION_NS
    };
    if past { Expiry::Expired } else { Expiry::Live }
}

fn warn_kept(why: Kept, n: usize) {
    tracing::warn!(
        f.cause = ?why,
        f.records = n,
        "idempotency: records whose age cannot be proven on this node's boot clock are kept unexpired"
    );
}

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
            operation_id: operation,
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

/// One `0x0042` frame, decoded: the record, or why it does not decode with the actor and key read alone.
type DecodedFrame =
    Result<IdempotencyRecord, (rec::IdempotencyCodecError, Option<(PrincipalId, String)>)>;

/// The `0x0042` frames of one host's journal, each decoded once (by seq), so a lookup or a capacity count is a map
/// lookup per record rather than a decode. A committed frame never changes its payload under its seq (compaction
/// keeps 0x0042 verbatim, SEAM-19 CT-DEP-86); an entry whose payload length or version differs is decoded again. A
/// cache only: the journal's frames stay the store, and every scan still walks them.
#[derive(Default)]
pub(crate) struct Decoded(std::sync::Mutex<DecodedBySeq>);

/// seq → (payload length, payload version, its decoding).
type DecodedBySeq = std::collections::HashMap<u64, (usize, u16, Arc<DecodedFrame>)>;

impl Decoded {
    fn get(&self, f: &Frame) -> Arc<DecodedFrame> {
        // a poisoned lock only means a panicking request; an entry is inserted whole or not at all
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((len, version, d)) = m.get(&f.seq)
            && *len == f.payload.len()
            && *version == f.payload_version
        {
            return Arc::clone(d);
        }
        let d = Arc::new(
            rec::decode_idempotency_record(&f.payload, f.payload_version)
                .map_err(|e| (e, rec::actor_key_of(&f.payload))),
        );
        m.insert(f.seq, (f.payload.len(), f.payload_version, Arc::clone(&d)));
        d
    }
}

/// The latest `0x0042` record of `b`'s actor and key among `frames` (decoded through `memo`), judged by [`expired`] at
/// `at`: an expired one is no record (the request is fresh).
///
/// # Errors
/// `ERR_IDEMPOTENCY_STORE_UNAVAILABLE` when a `0x0042` frame that is, or may be, this actor's and key's does not
/// decode: the store cannot be read, so the mutation is not run (SEAM-20 §3.16). A record that does not decode but
/// names another actor or key is not this request's and is passed over.
pub(crate) fn prior(
    memo: &Decoded,
    frames: &[Frame],
    b: &Binding,
    at: &At,
) -> Result<Prior, ErrorCode> {
    let mut latest: Option<Arc<DecodedFrame>> = None;
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        let d = memo.get(f);
        match &*d {
            Ok(r) => {
                if r.actor == b.actor && r.key == b.key {
                    latest = Some(Arc::clone(&d));
                }
            }
            Err((e, who)) => {
                let ours = who
                    .as_ref()
                    .is_none_or(|(actor, key)| *actor == b.actor && *key == b.key);
                if ours {
                    tracing::error!(f.seq = f.seq, error = %e, "idempotency: a 0x0042 record does not decode");
                    return Err(err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE);
                }
            }
        }
    }
    let latest = latest.as_deref().and_then(|d| d.as_ref().ok()).cloned();
    let Some(r) = latest else {
        return Ok(Prior::Fresh);
    };
    match expired(&r, at.boot, at.node) {
        // Per SEAM-20 §3.16, an expired record is never replayed: the retry is a fresh request
        Expiry::Expired => return Ok(Prior::Fresh),
        Expiry::Kept(why) => warn_kept(why, 1),
        Expiry::Live => {}
    }
    Ok(if r.binding_digest == b.digest {
        Prior::Replay(Box::new(r))
    } else {
        Prior::Conflict
    })
}

/// The unexpired `0x0042` records of `frames` (decoded through `memo`) at `at`, as `(count, payload bytes)`: what the
/// capacity counts. An undecodable `0x0042` frame counts (it cannot be proven expired).
pub(crate) fn live_usage(memo: &Decoded, frames: &[Frame], at: &At) -> (usize, usize) {
    let (mut n, mut bytes) = (0usize, 0usize);
    let mut kept: Option<(Kept, usize)> = None;
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        let state = memo
            .get(f)
            .as_ref()
            .as_ref()
            .map_or(Expiry::Live, |r| expired(r, at.boot, at.node));
        if let Expiry::Kept(why) = state {
            kept = Some((why, kept.map_or(1, |(_, k)| k.saturating_add(1))));
        }
        if state != Expiry::Expired {
            n = n.saturating_add(1);
            bytes = bytes.saturating_add(f.payload.len());
        }
    }
    // one warning per scan, with no key or body content
    if let Some((why, k)) = kept {
        warn_kept(why, k);
    }
    (n, bytes)
}

/// Whether one more record of `extra` payload bytes fits the capacity (SEAM-20 OD-ERR-06) beside the unexpired records
/// of `frames` at `at`.
pub(crate) fn room(memo: &Decoded, frames: &[Frame], at: &At, extra: usize) -> bool {
    let (n, bytes) = live_usage(memo, frames, at);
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
    memo: &Decoded,
    frames: &[Frame],
    b: &Binding,
    at: &At,
    len: usize,
) -> Result<(), NotAdmitted> {
    // Per SEAM-20 §3.16, of concurrent first requests with one key exactly one atomic write wins
    match prior(memo, frames, b, at) {
        Ok(Prior::Fresh) => {}
        Ok(_) => return Err(NotAdmitted::Recorded),
        Err(_) => return Err(NotAdmitted::Unreadable),
    }
    // Per SEAM-20 §3.16, a node journal full of unexpired keys refuses new mutations (resource_exhausted)
    if !room(memo, frames, at, len) {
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
/// `audit_ref`, committed at wall-clock `now_ms` and boot clock `boot` (`None`: the record is unstamped and never
/// expires).
///
/// # Errors
/// `ERR_INTERNAL` when the record does not encode (a link or etag over its bound).
pub(crate) fn record(
    b: &Binding,
    o: &Outcome<'_>,
    audit_ref: AuditEventId,
    now_ms: u64,
    boot: Option<BootNow>,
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
        // no trusted time on the card (SEAM-06): the wall-clock keys are informational and expiry never reads them
        time_qualified: false,
        audit_ref,
        boot,
    };
    if boot.is_none() {
        tracing::warn!(
            operation = b.operation,
            "idempotency: the boot clock cannot be read; this record is written unstamped and never expires"
        );
    }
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

/// A test's boot clock: a boot ID and `CLOCK_BOOTTIME` it is set to, either of which may be made unreadable.
#[cfg(test)]
pub(crate) struct FakeBoot(std::sync::Mutex<(Option<[u8; 16]>, Option<u64>)>);

#[cfg(test)]
impl FakeBoot {
    /// A clock in boot `boot_id` at `ns`.
    pub(crate) fn at(boot_id: [u8; 16], ns: u64) -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::new((Some(boot_id), Some(ns)))))
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, (Option<[u8; 16]>, Option<u64>)> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    /// Sets the boot ID and the clock (`None`: unreadable).
    pub(crate) fn set(&self, boot_id: Option<[u8; 16]>, ns: Option<u64>) {
        *self.lock() = (boot_id, ns);
    }
    /// Moves the clock forward by `by` nanoseconds.
    pub(crate) fn advance(&self, by: u64) {
        let mut g = self.lock();
        g.1 = g.1.map(|n| n.saturating_add(by));
    }
}

#[cfg(test)]
impl BootSource for FakeBoot {
    fn boot_id(&self) -> Option<[u8; 16]> {
        self.lock().0
    }
    fn boottime_ns(&self) -> Option<u64> {
        self.lock().1
    }
}

#[cfg(test)]
mod tests;
