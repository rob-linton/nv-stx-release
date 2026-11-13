//! `S/trust` (WP-D3-29 task 4; nv-stx3's SEAM-23/SEAM-17 owner rulings D329t-R1..R6, 8 November 2026): the console's
//! package trust policy, `GET` and `PUT /v1/system/trust` on `console.api` under `console:trust.admin` (SEAM-23 §11),
//! which `console.read-only` never holds.
//!
//! - `GET` answers the view and `ETag: "<generation>"`; with no policy `{"generation":"0","policy":null}` and `"0"`.
//! - `PUT` takes the `trust-policy.v1` JSON, parsed only by [`TrustPolicy::from_json`]. `If-Match` is required (428
//!   `ERR_PRECONDITION_REQUIRED`); a value that is not the current `"<generation>"` is 412 `ERR_REVISION_CONFLICT`
//!   (there is no Idempotency-Key, so a replay after success is 412 too and the client re-reads). A body that does not
//!   parse is the field problem `policy`, and so is one that lists one of the console's own keys as a signing key
//!   (task 7b, SEAM-23 INV-CON-48, [`crate::release_keys`]); a production console refuses `policy_class = fixture`, and once a policy
//!   exists its class never changes (field `policy_class`); a generation not above the current one is
//!   `DEP_ROLLBACK_REFUSED`. The checks and the append are one step under the store lock, and the record and its
//!   interim `con.trust.changed` audit record are one durable batch before the 200 (the card's `update_trust`
//!   semantics, `services/nv-stx-agent/src/mgmt/package.rs`).
//! - The `freshness` block comes only from a trust-root-signed timestamp (finding F3 of #2150; SEAM-23 INV-CON-53). The
//!   envelope (`application/vnd.nv-stx.trust-timestamp.v1+json`) travels in [`TIMESTAMP_HEADER`] as unpadded base64url
//!   of its JSON bytes; the body stays the bare policy, so `GET`, the record and `policy_sha256` do not see it. When
//!   there is no policy yet or `freshness` differs from the stored one, the header is required: it must verify under
//!   [`verify_trust_timestamp`] against the STORED policy's roots (the new policy's own roots for the first policy, the
//!   operator anchor), the verified block must equal the body's `freshness` exactly, its `sequence` must be above the
//!   stored one (else `DEP_ROLLBACK_REFUSED`), and its `issued_at_s` at most [`MAX_ISSUED_AHEAD_S`] ahead of this
//!   console's clock. A missing, repeated, undecodable or unverifiable header, or a mismatch, is the field problem
//!   `freshness`, with nothing written. When `freshness` is unchanged (a publisher-only edit, say) no header is needed;
//!   one sent anyway must still verify and match.
//! - Every view member is server-owned; `trust_synced_at` is the verified timestamp's `issued_at_s` (kept as stored when
//!   `freshness` did not change), never this console's clock, and `fresh`/`stale_after` come from
//!   [`crate::store::trust::freshness`].

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{ErrorCode, dep, err};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_mgmt_api::recovery::b64url_decode;
use nv_stx_package::trust::{PolicyClass, TrustPolicy, verify_trust_timestamp};
use nv_stx_types::id::PrincipalId;
use serde::Serialize;

use super::enroll::store_answer;
use super::grants::admit;
use super::{Answer, Console};
use crate::release_keys::first_release_collision;
use crate::store::trust::{StoredTrust, class_name, freshness, hex};
use crate::store::{AuditRecord, ROLE_PRODUCTION};

/// The route.
pub(crate) const TRUST_PATH: &str = "/v1/system/trust";

/// The request header carrying the trust timestamp envelope (lowercase, as the head parser stores names).
pub(crate) const TIMESTAMP_HEADER: &str = "x-nv-stx-trust-timestamp";

/// How far ahead of this console's clock a timestamp's `issued_at_s` may be.
pub(crate) const MAX_ISSUED_AHEAD_S: u64 = 300;

/// The audit kind of every accepted PUT (nv-stx3: kind 0x000B0011 once the C1 path carries it).
pub(crate) const AUDIT_TRUST_CHANGED: &str = "con.trust.changed";
/// Its shared audit action code.
pub(crate) const AUDIT_TRUST_CHANGED_ACTION: u16 = 28;

/// The view's members other than `policy`, which is spliced in verbatim.
#[derive(Serialize)]
struct Members<'a> {
    generation: String,
    policy_class: &'static str,
    policy_sha256: String,
    trust_synced_at: &'a Rfc3339Millis,
    freshness_max_age_s: u32,
    fresh: bool,
    stale_after: &'a Rfc3339Millis,
}

/// Why a PUT was refused.
enum Refusal {
    Code(ErrorCode),
    /// The field problem naming this field.
    Field(&'static str),
}

/// A 200 JSON answer with `ETag: "<generation>"`.
fn tagged(generation: u64, body: Vec<u8>) -> Answer {
    Answer::Tagged(200, format!("\"{generation}\""), body)
}

/// The view of `stored` at `now_ms`, or `None` if a time is out of range.
fn view(stored: Option<&StoredTrust>, now_ms: u64) -> Option<(u64, Vec<u8>)> {
    let Some(t) = stored else {
        return Some((0, br#"{"generation":"0","policy":null}"#.to_vec()));
    };
    let f = freshness(t, now_ms);
    let synced = Rfc3339Millis::from_unix_millis(t.synced_at_ms)?;
    let stale = Rfc3339Millis::from_unix_millis(f.stale_after_ms)?;
    let mut out = serde_json::to_vec(&Members {
        generation: t.generation.to_string(),
        policy_class: class_name(t.policy.policy_class),
        policy_sha256: hex(&t.policy_sha256),
        trust_synced_at: &synced,
        freshness_max_age_s: t.policy.freshness_max_age_s,
        fresh: f.fresh,
        stale_after: &stale,
    })
    .ok()?;
    // the stored bytes are one strict I-JSON object (TrustPolicy::from_json accepted them): spliced in verbatim
    if out.pop() != Some(b'}') {
        return None;
    }
    out.extend_from_slice(br#","policy":"#);
    out.extend_from_slice(&t.bytes);
    out.push(b'}');
    Some((t.generation, out))
}

/// The field problem of `field` (`MGT_FIELD_INVALID`; the field is named, its value never echoed).
fn field_problem(field: &'static str) -> Answer {
    let pointer = if field == "policy" {
        String::new()
    } else {
        format!("/{field}")
    };
    let constraint = match field {
        "policy_class" => {
            "production or pre-release on a production console; unchanged once a policy exists"
        }
        "freshness" => {
            "unchanged, or exactly the block of a trust timestamp signed by a stored trust root, sent in \
             X-Nv-Stx-Trust-Timestamp"
        }
        _ => "a trust-policy.v1 document that lists no key of this console's own",
    };
    super::field_invalid(field, pointer, constraint)
}

fn audit(actor: PrincipalId, from: u64, next: &StoredTrust, at_unix_ms: u64) -> AuditRecord {
    AuditRecord {
        kind: AUDIT_TRUST_CHANGED.to_owned(),
        at_unix_ms,
        principal: Some(actor.to_text()),
        grant: None,
        device_authorization: None,
        node_id: None,
        // D329t-R6: the generations, the digest and the class; never the policy bytes or key material
        outcome: format!(
            "from_generation={from};to_generation={};policy_class={};policy_sha256={}",
            next.generation,
            class_name(next.policy.policy_class),
            hex(&next.policy_sha256)
        ),
        target_principal: None,
        action: Some(AUDIT_TRUST_CHANGED_ACTION),
    }
}

/// The trust-timestamp rule of the module doc for the parsed body `next` over `current`, with the [`TIMESTAMP_HEADER`]
/// values `headers`, at `now_ms` (Unix ms): the `synced_at_ms` to store, or the refusal. Logs each refusal, never the
/// envelope's bytes.
// SEAM-23 INV-CON-53: trust_synced_at is the root-signed issue time, and the revocation sequence never goes back
fn timestamp_synced_at(
    headers: &[&str],
    current: Option<&StoredTrust>,
    next: &TrustPolicy,
    now_ms: u64,
    actor: PrincipalId,
) -> Result<u64, Refusal> {
    let refuse = |reason: &'static str| {
        tracing::warn!(
            f.principal_id = %actor.to_text(),
            f.reason = reason,
            "console trust policy refused: its freshness is not a trust-root-signed timestamp"
        );
        Refusal::Field("freshness")
    };
    let kept = current.filter(|c| c.policy.freshness == next.freshness);
    let text = match (headers, kept) {
        ([], Some(c)) => return Ok(c.synced_at_ms),
        ([], None) => return Err(refuse("timestamp_missing")),
        ([one], _) => *one,
        _ => return Err(refuse("timestamp_repeated")),
    };
    let Some(envelope) = b64url_decode(text) else {
        return Err(refuse("timestamp_not_base64url"));
    };
    // the stored roots sign every later timestamp; the first policy is the operator anchor, verified by its own roots
    let roots = current.map_or(next.roots.as_slice(), |c| c.policy.roots.as_slice());
    let verified = verify_trust_timestamp(&envelope, roots).map_err(|e| refuse(e.reason()))?;
    if verified != next.freshness {
        return Err(refuse("timestamp_mismatch"));
    }
    // a publisher-only edit with the stored timestamp sent anyway: verified, and the stored sync time kept
    if let Some(c) = kept {
        return Ok(c.synced_at_ms);
    }
    if let Some(c) = current
        && verified.sequence <= c.policy.freshness.sequence
    {
        tracing::warn!(
            f.principal_id = %actor.to_text(),
            f.seq = verified.sequence,
            "console trust policy refused: the timestamp sequence is not above the stored sequence"
        );
        return Err(Refusal::Code(dep::DEP_ROLLBACK_REFUSED));
    }
    let issued_ms = verified.issued_at_s.saturating_mul(1000);
    if issued_ms > now_ms.saturating_add(MAX_ISSUED_AHEAD_S.saturating_mul(1000)) {
        return Err(refuse("timestamp_issued_in_future"));
    }
    Ok(issued_ms)
}

/// `GET /v1/system/trust`.
pub(crate) fn get(console: &Console) -> Answer {
    match console.store.trust() {
        Ok(t) => view(t.as_ref(), console.wall_ms()).map_or_else(
            || Answer::Problem(err::ERR_INTERNAL, None),
            |(g, b)| tagged(g, b),
        ),
        Err(_) => Answer::Problem(nv_stx_errors::auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `PUT /v1/system/trust`, with every [`TIMESTAMP_HEADER`] value sent in `timestamp`.
pub(crate) fn put(
    if_match: Option<&str>,
    timestamp: &[&str],
    body: &[u8],
    session: &VerifiedSession,
    console: &Console,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    // SEAM-17 INV-MGT-11: If-Match on the existing resource, 428 when missing
    let Some(if_match) = if_match else {
        return Answer::Problem(err::ERR_PRECONDITION_REQUIRED, None);
    };
    let production = console.store.identity().role == ROLE_PRODUCTION;
    let actor = session.principal_id;
    let now = console.wall_ms();
    let done = console.store.change_trust(|current| {
        let from = current.map_or(0, |c| c.generation);
        // the check and the append are one step: a stale or repeated If-Match is 412 with nothing written
        if if_match != format!("\"{from}\"") {
            return Err(Refusal::Code(err::ERR_REVISION_CONFLICT));
        }
        let Ok(next) = TrustPolicy::from_json(body) else {
            return Err(Refusal::Field("policy"));
        };
        // SEAM-23 INV-CON-48: a policy that lists one of this console's own keys as a signing key is refused, nothing
        // written (K8)
        if let Some((name, key_id)) = first_release_collision(&console.release_points, &next) {
            tracing::warn!(
                f.principal_id = %actor.to_text(),
                f.key = name,
                f.key_id = %key_id,
                "console trust policy refused: it lists a console key as a release-signing key"
            );
            return Err(Refusal::Field("policy"));
        }
        // D329t-R2: a production console never takes the fixture class, the one that admits fixture keys
        if production && next.policy_class == PolicyClass::Fixture {
            return Err(Refusal::Field("policy_class"));
        }
        // as the card's update_trust: no class change through the route
        if current.is_some_and(|c| c.policy.policy_class != next.policy_class) {
            return Err(Refusal::Field("policy_class"));
        }
        // the trust generation never goes back or repeats
        if next.generation <= from {
            return Err(Refusal::Code(dep::DEP_ROLLBACK_REFUSED));
        }
        // F3 of #2150: a changed freshness block only from a root-signed timestamp, and synced at its issue time
        let synced_at_ms = timestamp_synced_at(timestamp, current, &next, now, actor)?;
        let next = StoredTrust::new(body.to_vec(), next, synced_at_ms);
        let record = audit(actor, from, &next, now);
        Ok((next, record))
    });
    match done {
        Ok(t) => {
            tracing::info!(
                f.principal_id = %actor.to_text(),
                f.generation = t.generation,
                f.policy_class = class_name(t.policy.policy_class),
                "console trust policy replaced"
            );
            view(Some(&t), now).map_or_else(
                || Answer::Problem(err::ERR_INTERNAL, None),
                |(g, b)| tagged(g, b),
            )
        }
        Err(e) => store_answer(e, |r| match r {
            Refusal::Code(c) => Answer::Problem(c, None),
            Refusal::Field(f) => field_problem(f),
        }),
    }
}
