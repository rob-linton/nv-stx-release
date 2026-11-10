//! The `0x0042` IdempotencyRecord host-journal payload (SEAM-17 §3.6 "Storage", node authority; the logical fields
//! are SEAM-20 §3.16's "Record"; SEAM-19 §3.20 registry row `0x0042`, owner MGT/ERR, not critical).
//!
//! Pure: no I/O. The payload is one `nvstx-dcbor-v1` map (SEAM-02 §3.16b) whose rule is `idempotency-record-v1` in
//! `schemas/records/mgmt/host-journal-mgt.v1.cddl`. Golden vectors come from the independent reference
//! `tools/fixture-ref/mgt_idempotency_ref.py` (written from the CDDL, never from this codec) and live in
//! `tests/vectors/host-journal-mgt-idempotency-v1.txt`.
//!
//! One record is written in the batch of the mutation it answers (SEAM-17 §3.6, SEAM-19 §3.20 batch rule) and only
//! for a committed outcome (SEAM-20 §3.16 `state`): a refusal is never recorded, so `http_status` is a 2xx. The
//! response body is kept inline up to [`MAX_INLINE_BODY`] bytes (SEAM-20 OD-ERR-06's node-journal bound); a longer
//! one is its SHA-256 and the resource link it is rendered from again (SEAM-20 §3.16 `result`).
//!
//! Keys 18 and 19 ([`BootStamp`]) carry the node's boot ID and `CLOCK_BOOTTIME` at the terminal outcome: retention is
//! measured on the boot clock, never on the wall-clock keys 14-16 (XO ruling, 10 November 2026, under SEAM-20 §3.16).
//! They were added before payload version 1 left this branch, so they are version 1 keys; a record without them is
//! valid and never expires.

use core::fmt;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::id::{AuditEventId, OperationId, PrincipalId};

/// The host-journal record type of an IdempotencyRecord (SEAM-19 §3.20 registry; SEAM-17 and SEAM-20 own the payload).
pub const RECORD_TYPE: u16 = 0x0042;
/// The only payload version this codec reads or writes; a new field is payload_version 2.
pub const PAYLOAD_VERSION: u16 = 1;
/// The longest response body kept inline (SEAM-20 OD-ERR-06: node-journal replay bodies ≤ 1 KiB).
pub const MAX_INLINE_BODY: usize = 1024;
/// The longest operation name in bytes.
pub const MAX_OPERATION_BYTES: usize = 128;
/// The longest resource link or `Location` in bytes.
pub const MAX_LINK_BYTES: usize = 512;
/// The longest entity tag in bytes.
pub const MAX_ETAG_BYTES: usize = 128;
/// The shortest retention (SEAM-20 OD-ERR-06: 1 h).
pub const MIN_RETENTION_MS: u64 = 3_600_000;
/// The longest retention (SEAM-20 OD-ERR-06: 7 d).
pub const MAX_RETENTION_MS: u64 = 604_800_000;
/// The default retention (SEAM-20 OD-ERR-06: 24 h after the terminal outcome).
pub const DEFAULT_RETENTION_MS: u64 = 86_400_000;

/// The record's state (SEAM-20 §3.16): only committed outcomes are recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdempotencyState {
    /// Code 1: an asynchronous operation was accepted (`202` naming `operation_id`).
    Accepted(OperationId),
    /// Code 2: the mutation's outcome is final.
    Completed,
}

impl IdempotencyState {
    /// The payload code.
    pub const fn code(&self) -> u64 {
        match self {
            IdempotencyState::Accepted(_) => 1,
            IdempotencyState::Completed => 2,
        }
    }
}

/// The recorded response body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayBody {
    /// Key 9: the exact bytes, at most [`MAX_INLINE_BODY`].
    Inline(Vec<u8>),
    /// Keys 10 and 11: a longer body's SHA-256 and the resource link it is rendered from again.
    Linked {
        /// Key 10.
        sha256: [u8; 32],
        /// Key 11: 1..=512 bytes.
        link: String,
    },
}

/// The node's boot clock at a record's terminal outcome (keys 18 and 19, both or neither).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootStamp {
    /// Key 18: `/proc/sys/kernel/random/boot_id`, parsed to its 16 bytes; never all-zero.
    pub boot_id: [u8; 16],
    /// Key 19: `CLOCK_BOOTTIME`, nanoseconds since that boot.
    pub boottime_ns: u64,
}

/// One `0x0042` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdempotencyRecord {
    /// Key 1: the `Idempotency-Key`, 16..=128 bytes of `[A-Za-z0-9._~-]`.
    pub key: String,
    /// Key 2: the actor (the record is keyed by actor and key, SEAM-20 §3.16).
    pub actor: PrincipalId,
    /// Key 3: the SEAM-17 operation name, 1..=128 bytes.
    pub operation: String,
    /// Key 4: SEAM-20 §3.16 `binding_digest`.
    pub binding_digest: [u8; 32],
    /// Key 5 (and key 6 for `Accepted`).
    pub state: IdempotencyState,
    /// Key 7: a 2xx; `202` when `Accepted`.
    pub http_status: u16,
    /// Key 8: never all-zero.
    pub resource_id: Option<[u8; 16]>,
    /// Keys 9-11.
    pub body: ReplayBody,
    /// Key 12: the response's quoted entity tag, 1..=128 bytes.
    pub etag: Option<String>,
    /// Key 13: the response's `Location`, 1..=512 bytes.
    pub location: Option<String>,
    /// Key 14: the host wall clock at the commit, Unix milliseconds.
    pub created_unix_ms: u64,
    /// Key 15: `created_unix_ms` + the retention (1 h..=7 d).
    pub expires_unix_ms: u64,
    /// Key 16: whether the node's time was qualified at `created_unix_ms` (SEAM-20 §3.16 `created_at`).
    pub time_qualified: bool,
    /// Key 17: the SEAM-18 audit event of the mutation this record answers.
    pub audit_ref: AuditEventId,
    /// Keys 18 and 19: the boot clock at the terminal outcome; `None` when it could not be read (never expires).
    pub boot: Option<BootStamp>,
}

/// Why a payload is refused. No variant carries payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdempotencyCodecError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b).
    Malformed(DcborError),
    /// A map key outside 1..=19.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A payload rule is broken; the text names it.
    Rule(&'static str),
}

impl IdempotencyCodecError {
    /// The class name the golden vectors use.
    pub fn class(&self) -> &'static str {
        match self {
            IdempotencyCodecError::Malformed(_) => "Malformed",
            IdempotencyCodecError::UnknownKey => "UnknownKey",
            IdempotencyCodecError::UnknownPayloadVersion(_) => "UnknownPayloadVersion",
            IdempotencyCodecError::Rule(_) => "Rule",
        }
    }
}

impl fmt::Display for IdempotencyCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdempotencyCodecError::Malformed(e) => write!(f, "0x0042 payload: {e}"),
            IdempotencyCodecError::UnknownKey => write!(f, "0x0042 payload: unknown key"),
            IdempotencyCodecError::UnknownPayloadVersion(v) => {
                write!(f, "0x0042 payload: unknown payload_version {v}")
            }
            IdempotencyCodecError::Rule(r) => write!(f, "0x0042 payload: {r}"),
        }
    }
}

impl std::error::Error for IdempotencyCodecError {}

type Res<T> = Result<T, IdempotencyCodecError>;

const K_KEY: u64 = 1;
const K_ACTOR: u64 = 2;
const K_OPERATION: u64 = 3;
const K_DIGEST: u64 = 4;
const K_STATE: u64 = 5;
const K_OPERATION_ID: u64 = 6;
const K_STATUS: u64 = 7;
const K_RESOURCE: u64 = 8;
const K_BODY: u64 = 9;
const K_BODY_SHA256: u64 = 10;
const K_LINK: u64 = 11;
const K_ETAG: u64 = 12;
const K_LOCATION: u64 = 13;
const K_CREATED: u64 = 14;
const K_EXPIRES: u64 = 15;
const K_TIME_QUALIFIED: u64 = 16;
const K_AUDIT_REF: u64 = 17;
const K_BOOT_ID: u64 = 18;
const K_BOOTTIME: u64 = 19;

fn rule(what: &'static str) -> IdempotencyCodecError {
    IdempotencyCodecError::Rule(what)
}

fn field(entries: &[(DValue, DValue)], key: u64) -> Option<&DValue> {
    entries
        .iter()
        .find(|(k, _)| *k == DValue::Uint(key))
        .map(|(_, v)| v)
}

fn need<'a>(entries: &'a [(DValue, DValue)], key: u64, what: &'static str) -> Res<&'a DValue> {
    field(entries, key).ok_or(rule(what))
}

fn uint(v: &DValue, what: &'static str) -> Res<u64> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(rule(what)),
    }
}

fn text(v: &DValue, what: &'static str) -> Res<String> {
    match v {
        DValue::Text(t) => Ok(t.clone()),
        _ => Err(rule(what)),
    }
}

fn fixed<const N: usize>(v: &DValue, what: &'static str) -> Res<[u8; N]> {
    match v {
        DValue::Bytes(b) => <[u8; N]>::try_from(b.as_slice()).map_err(|_| rule(what)),
        _ => Err(rule(what)),
    }
}

fn bounded(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max
}

/// The rules every record obeys, checked by the decoder after parsing and by the encoder before writing, so the
/// encoder never writes what the decoder refuses.
fn check(rec: &IdempotencyRecord) -> Res<()> {
    // Per SEAM-20 §3.16, 16-128 bytes of [A-Za-z0-9._~-]
    if !nv_stx_errors::idempotency::valid_key(rec.key.as_bytes()) {
        return Err(rule("key is not 16..=128 bytes of [A-Za-z0-9._~-]"));
    }
    if !bounded(&rec.operation, MAX_OPERATION_BYTES) {
        return Err(rule("operation is not 1..=128 bytes"));
    }
    // Per SEAM-20 §3.16, only committed outcomes are recorded; a refusal never is
    if !(200..=299).contains(&rec.http_status) {
        return Err(rule("http_status is not a 2xx"));
    }
    if matches!(rec.state, IdempotencyState::Accepted(_)) && rec.http_status != 202 {
        return Err(rule("an accepted record's http_status is not 202"));
    }
    if rec.resource_id == Some([0; 16]) {
        return Err(rule("resource_id is all-zero"));
    }
    match &rec.body {
        ReplayBody::Inline(b) if b.len() > MAX_INLINE_BODY => {
            return Err(rule("an inline body is over 1024 bytes"));
        }
        ReplayBody::Linked { link, .. } if !bounded(link, MAX_LINK_BYTES) => {
            return Err(rule("link is not 1..=512 bytes"));
        }
        _ => {}
    }
    if rec
        .etag
        .as_deref()
        .is_some_and(|e| !bounded(e, MAX_ETAG_BYTES))
    {
        return Err(rule("etag is not 1..=128 bytes"));
    }
    if rec
        .location
        .as_deref()
        .is_some_and(|l| !bounded(l, MAX_LINK_BYTES))
    {
        return Err(rule("location is not 1..=512 bytes"));
    }
    // SEAM-20 OD-ERR-06: the retention is 1 h..=7 d
    let retention = rec.expires_unix_ms.checked_sub(rec.created_unix_ms);
    if !retention.is_some_and(|r| (MIN_RETENTION_MS..=MAX_RETENTION_MS).contains(&r)) {
        return Err(rule("expires_unix_ms is not created_unix_ms + 1 h..=7 d"));
    }
    if rec.boot.is_some_and(|b| b.boot_id == [0; 16]) {
        return Err(rule("boot_id is all-zero"));
    }
    Ok(())
}

/// The actor and key of a `0x0042` payload, read without the other rules, or `None` when even that fails: what a
/// reader needs to know whether an undecodable record could be the one it looks for.
#[must_use]
pub fn actor_key_of(bytes: &[u8]) -> Option<(PrincipalId, String)> {
    let DValue::Map(m) = nv_stx_dcbor::decode(bytes, MAX_CAP).ok()? else {
        return None;
    };
    let actor = PrincipalId::from_bytes(fixed::<16>(field(&m, K_ACTOR)?, "").ok()?).ok()?;
    let key = text(field(&m, K_KEY)?, "").ok()?;
    Some((actor, key))
}

/// Decodes a `0x0042` payload of the given `payload_version`.
///
/// # Errors
/// [`IdempotencyCodecError::UnknownPayloadVersion`] before any byte is read; [`IdempotencyCodecError::Malformed`]
/// when the bytes are not `nvstx-dcbor-v1`; [`IdempotencyCodecError::UnknownKey`] for a key outside 1..=19;
/// otherwise [`IdempotencyCodecError::Rule`].
pub fn decode_idempotency_record(bytes: &[u8], payload_version: u16) -> Res<IdempotencyRecord> {
    if payload_version != PAYLOAD_VERSION {
        return Err(IdempotencyCodecError::UnknownPayloadVersion(
            payload_version,
        ));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(IdempotencyCodecError::Malformed)?;
    let DValue::Map(m) = &value else {
        return Err(rule("the 0x0042 payload is not a map"));
    };
    // SEAM-17 INV-MGT-32: an unknown key is refused, never skipped (a new field is payload_version 2)
    if m.iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (K_KEY..=K_BOOTTIME).contains(n)))
    {
        return Err(IdempotencyCodecError::UnknownKey);
    }
    let key = text(need(m, K_KEY, "key is missing")?, "key is not a tstr")?;
    // SEAM-02 INV-DM-24: an all-zero ID is refused by its constructor
    let actor = PrincipalId::from_bytes(fixed(
        need(m, K_ACTOR, "actor is missing")?,
        "actor is not a 16-byte bstr",
    )?)
    .map_err(|_| rule("actor is all-zero"))?;
    let operation = text(
        need(m, K_OPERATION, "operation is missing")?,
        "operation is not a tstr",
    )?;
    let binding_digest = fixed(
        need(m, K_DIGEST, "binding_digest is missing")?,
        "binding_digest is not a 32-byte bstr",
    )?;
    let operation_id = field(m, K_OPERATION_ID)
        .map(|v| {
            OperationId::from_bytes(fixed(v, "operation_id is not a 16-byte bstr")?)
                .map_err(|_| rule("operation_id is all-zero"))
        })
        .transpose()?;
    let state = match (
        uint(need(m, K_STATE, "state is missing")?, "state is not a uint")?,
        operation_id,
    ) {
        (1, Some(op)) => IdempotencyState::Accepted(op),
        (1, None) => return Err(rule("an accepted record has no operation_id")),
        (2, None) => IdempotencyState::Completed,
        (2, Some(_)) => return Err(rule("a completed record has an operation_id")),
        _ => return Err(rule("state is not 1 or 2")),
    };
    let http_status = u16::try_from(uint(
        need(m, K_STATUS, "http_status is missing")?,
        "http_status is not a uint",
    )?)
    .map_err(|_| rule("http_status is not a 2xx"))?;
    let resource_id = field(m, K_RESOURCE)
        .map(|v| fixed(v, "resource_id is not a 16-byte bstr"))
        .transpose()?;
    let body = match (field(m, K_BODY), field(m, K_BODY_SHA256), field(m, K_LINK)) {
        (Some(DValue::Bytes(b)), None, None) => ReplayBody::Inline(b.clone()),
        (Some(_), None, None) => return Err(rule("body is not a bstr")),
        (None, Some(d), Some(l)) => ReplayBody::Linked {
            sha256: fixed(d, "body_sha256 is not a 32-byte bstr")?,
            link: text(l, "link is not a tstr")?,
        },
        _ => {
            return Err(rule(
                "exactly one of body, or body_sha256 with link, is present",
            ));
        }
    };
    let etag = field(m, K_ETAG)
        .map(|v| text(v, "etag is not a tstr"))
        .transpose()?;
    let location = field(m, K_LOCATION)
        .map(|v| text(v, "location is not a tstr"))
        .transpose()?;
    let created_unix_ms = uint(
        need(m, K_CREATED, "created_unix_ms is missing")?,
        "created_unix_ms is not a uint",
    )?;
    let expires_unix_ms = uint(
        need(m, K_EXPIRES, "expires_unix_ms is missing")?,
        "expires_unix_ms is not a uint",
    )?;
    let time_qualified = match need(m, K_TIME_QUALIFIED, "time_qualified is missing")? {
        DValue::Bool(b) => *b,
        _ => return Err(rule("time_qualified is not a bool")),
    };
    let audit_ref = AuditEventId::from_bytes(fixed(
        need(m, K_AUDIT_REF, "audit_ref is missing")?,
        "audit_ref is not a 16-byte bstr",
    )?)
    .map_err(|_| rule("audit_ref is all-zero"))?;
    // the boot stamp is both members or neither (an unstamped record never expires)
    let boot = match (field(m, K_BOOT_ID), field(m, K_BOOTTIME)) {
        (None, None) => None,
        (Some(id), Some(t)) => Some(BootStamp {
            boot_id: fixed(id, "boot_id is not a 16-byte bstr")?,
            boottime_ns: uint(t, "boottime_ns is not a uint")?,
        }),
        _ => return Err(rule("boot_id and boottime_ns are not both present")),
    };
    let rec = IdempotencyRecord {
        key,
        actor,
        operation,
        binding_digest,
        state,
        http_status,
        resource_id,
        body,
        etag,
        location,
        created_unix_ms,
        expires_unix_ms,
        time_qualified,
        audit_ref,
        boot,
    };
    check(&rec)?;
    Ok(rec)
}

/// Encodes a record as its `0x0042` `payload_version` 1 bytes.
///
/// # Errors
/// [`IdempotencyCodecError::Rule`] for every record the decoder refuses (the key, lengths, a non-2xx status, an
/// accepted record without `202`, an all-zero resource, the retention bounds).
pub fn encode_idempotency_record(rec: &IdempotencyRecord) -> Res<Vec<u8>> {
    check(rec)?;
    let mut map = vec![
        (DValue::Uint(K_KEY), DValue::Text(rec.key.clone())),
        (
            DValue::Uint(K_ACTOR),
            DValue::Bytes(rec.actor.as_bytes().to_vec()),
        ),
        (
            DValue::Uint(K_OPERATION),
            DValue::Text(rec.operation.clone()),
        ),
        (
            DValue::Uint(K_DIGEST),
            DValue::Bytes(rec.binding_digest.to_vec()),
        ),
        (DValue::Uint(K_STATE), DValue::Uint(rec.state.code())),
        (
            DValue::Uint(K_STATUS),
            DValue::Uint(u64::from(rec.http_status)),
        ),
        (DValue::Uint(K_CREATED), DValue::Uint(rec.created_unix_ms)),
        (DValue::Uint(K_EXPIRES), DValue::Uint(rec.expires_unix_ms)),
        (
            DValue::Uint(K_TIME_QUALIFIED),
            DValue::Bool(rec.time_qualified),
        ),
        (
            DValue::Uint(K_AUDIT_REF),
            DValue::Bytes(rec.audit_ref.as_bytes().to_vec()),
        ),
    ];
    if let IdempotencyState::Accepted(op) = rec.state {
        map.push((
            DValue::Uint(K_OPERATION_ID),
            DValue::Bytes(op.as_bytes().to_vec()),
        ));
    }
    if let Some(r) = rec.resource_id {
        map.push((DValue::Uint(K_RESOURCE), DValue::Bytes(r.to_vec())));
    }
    match &rec.body {
        ReplayBody::Inline(b) => map.push((DValue::Uint(K_BODY), DValue::Bytes(b.clone()))),
        ReplayBody::Linked { sha256, link } => {
            map.push((DValue::Uint(K_BODY_SHA256), DValue::Bytes(sha256.to_vec())));
            map.push((DValue::Uint(K_LINK), DValue::Text(link.clone())));
        }
    }
    if let Some(e) = &rec.etag {
        map.push((DValue::Uint(K_ETAG), DValue::Text(e.clone())));
    }
    if let Some(l) = &rec.location {
        map.push((DValue::Uint(K_LOCATION), DValue::Text(l.clone())));
    }
    if let Some(b) = rec.boot {
        map.push((DValue::Uint(K_BOOT_ID), DValue::Bytes(b.boot_id.to_vec())));
        map.push((DValue::Uint(K_BOOTTIME), DValue::Uint(b.boottime_ns)));
    }
    let bytes =
        nv_stx_dcbor::encode(&DValue::Map(map)).map_err(IdempotencyCodecError::Malformed)?;
    // the decoder caps at MAX_CAP, so the encoder never writes more
    if bytes.len() > MAX_CAP {
        return Err(IdempotencyCodecError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}
