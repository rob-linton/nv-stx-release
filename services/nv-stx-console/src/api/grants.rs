//! `/v1/system/enrollment-grants` (SEAM-23 §3.4.5, the `S/enrollment-grants` row of §11; content SEAM-13 §3.6 rule 7;
//! WP-D1-01 task 4): the administrator mints a bounded, single-use unattended enrollment grant, and a card's create
//! that carries it is approved without a human (consumption in [`super::enroll`]).
//!
//! - `POST` mints one: `{allowed_fingerprints, delegated_actions, ttl_s}`. The grant is a COSE_Sign1 (ES256, the
//!   device-management CA) over deterministic CBOR with SEAM-13's integer keys 1-9; `allowed` carries fingerprints
//!   only (key 4, map key 1) and there are no `extensions` (key 10). The 201 is the one place the signed bytes ever
//!   appear (`enrollment_grant`, standard base64); the store keeps their SHA-256, never the bytes.
//! - `GET` list and `GET /{eg}`: metadata only, never the bytes or their digest.
//! - `POST /{eg}/revoke` (`{reason}`, bounded, not stored): `active` → `revoked`; a consumed grant stays consumed.
//! - Every route needs this console's session, unrestricted and not under `must_change` (else `AUZ_DENIED`); every
//!   slice-2 administrator holds `console:devices.approve`.
//! - Create, revoke and consume (and a create whose grant does not apply) each write an interim `con.enrollment.grant_*`
//!   audit record in the same store batch (XO, 8 November 2026), naming IDs only.

use std::sync::Arc;

use nv_stx_auth::session::{Restriction, VerifiedSession};
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_dcbor::DValue;
use nv_stx_errors::{ErrorCode, auz, con, err};
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_types::id::{EnrollmentGrantId, NodeId};
use serde::{Deserialize, Serialize};

use super::audit;
use super::enroll::{Items, b64, hex, json, now_ms, parse, sha256, store_answer};
use super::{Answer, Console, entropy};
use crate::store::{Enrollment, EnrollmentGrant, GrantState, Rec};

/// The collection.
pub(crate) const ENROLLMENT_GRANTS_PATH: &str = "/v1/system/enrollment-grants";
/// The create request's `enrollment_grant` bound (§3.4.2: ≤ 4 KiB).
pub(crate) const MAX_GRANT_B64: usize = 4096;
/// SEAM-13 §3.6 rule 7: `not_after ≤ issued_at + 24 h` (`identity.enrollment.grant_max_ttl_s`).
const MAX_TTL_S: u64 = 86_400;
/// Fingerprints one grant may name.
const MAX_ALLOWED: usize = 16;
/// SEAM-13 §3.6 rule 7 key table.
const GRANT_VERSION: u64 = 1;

/// The audit kinds (interim, until the console's SEAM-18 path C1).
pub(crate) use nv_stx_telemetry::audit::kinds::{
    CON_ENROLLMENT_GRANT_CONSUMED as AUDIT_CONSUMED, CON_ENROLLMENT_GRANT_CREATED as AUDIT_CREATED,
    CON_ENROLLMENT_GRANT_MISMATCH as AUDIT_MISMATCH, CON_ENROLLMENT_GRANT_REVOKED as AUDIT_REVOKED,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateGrantRequest {
    allowed_fingerprints: Vec<String>,
    delegated_actions: Vec<String>,
    ttl_s: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeRequest {
    reason: String,
}

/// The administrator's view of a grant: never its bytes or their digest.
#[derive(Debug, Serialize)]
struct GrantView {
    enrollment_grant_id: String,
    allowed_fingerprints: Vec<String>,
    delegated_actions: Vec<String>,
    issued_by: String,
    issued_at: Option<Rfc3339Millis>,
    not_after: Option<Rfc3339Millis>,
    /// `active`, `consumed`, `revoked`, or `expired` (an active grant past `not_after`).
    state: &'static str,
    consumed_by: Option<String>,
}

/// The 201: the view plus the one-time reveal of the signed grant.
#[derive(Debug, Serialize)]
struct CreatedGrant {
    #[serde(flatten)]
    view: GrantView,
    /// The COSE_Sign1 bytes, standard base64: shown here once, never again.
    enrollment_grant: String,
}

fn view(g: &EnrollmentGrant, now: u64) -> GrantView {
    GrantView {
        enrollment_grant_id: g.id.clone(),
        allowed_fingerprints: g.allowed_fingerprints.clone(),
        delegated_actions: g.delegated_actions.clone(),
        issued_by: g.issued_by.clone(),
        issued_at: Rfc3339Millis::from_unix_millis(g.issued_unix_ms),
        not_after: Rfc3339Millis::from_unix_millis(g.not_after_unix_ms),
        state: match g.state {
            GrantState::Active if now >= g.not_after_unix_ms => "expired",
            GrantState::Active => "active",
            GrantState::Consumed => "consumed",
            GrantState::Revoked => "revoked",
        },
        consumed_by: g.consumed_by.clone(),
    }
}

/// The C1 record of a grant change (C1a): the grant (and the redeeming card, when known) as the target, `who` as the
/// actor, the refusal's code when `refused`; IDs and a code only, never the grant bytes or a user code.
#[allow(clippy::too_many_arguments)]
pub(crate) fn audit(
    e: &Enrollment,
    console_id: [u8; 16],
    now: u64,
    kind: u32,
    who: audit::Who,
    grant: Option<&str>,
    node: Option<&str>,
    refused: Option<ErrorCode>,
) -> Result<Rec, ErrorCode> {
    audit::record(e, console_id, now, &draft(kind, who, grant, node, refused)?)
}

/// The draft [`audit`] records, for a batch that chains it with other C1 records ([`audit::records`]).
pub(crate) fn draft(
    kind: u32,
    who: audit::Who,
    grant: Option<&str>,
    node: Option<&str>,
    refused: Option<ErrorCode>,
) -> Result<audit::Draft, ErrorCode> {
    let grant = grant
        .map(|g| EnrollmentGrantId::parse_text(g).map(|g| *g.as_bytes()))
        .transpose()
        .map_err(|_| err::ERR_INTERNAL)?;
    let node = node
        .map(|n| NodeId::parse_text(n).map(|n| *n.as_bytes()))
        .transpose()
        .map_err(|_| err::ERR_INTERNAL)?;
    let action = match kind {
        AUDIT_CREATED => audit::ACTION_GRANTS_CREATE,
        AUDIT_REVOKED => audit::ACTION_GRANTS_REVOKE,
        _ => audit::ACTION_GRANTS_REDEEM,
    };
    Ok(audit::Draft {
        kind,
        action,
        who,
        what: audit::What::Grant { grant, node },
        refused,
        details: None,
    })
}

/// The grant routes' session rule: unrestricted and not under `must_change` (`AUZ_DENIED`); a failed store read is
/// the dependency's 503.
pub(crate) fn admit(session: &VerifiedSession, console: &Console) -> Result<(), ErrorCode> {
    if session.restriction != Restriction::None {
        return Err(auz::AUZ_DENIED);
    }
    match console.store.admin_must_change(session.principal_id) {
        Ok(Some(false)) => Ok(()),
        Ok(_) => Err(auz::AUZ_DENIED),
        Err(_) => Err(auz::AUZ_DEPENDENCY_UNAVAILABLE),
    }
}

/// The SEAM-13 §3.6 rule 7 payload (keys 1-9; no key 10).
fn payload(
    id: &EnrollmentGrantId,
    console_identity: &str,
    allowed: &[NodeFingerprint],
    times: (u64, u64),
    issued_by: &[u8; 16],
    actions: &[ActionGroup],
) -> DValue {
    let u = DValue::Uint;
    DValue::Map(vec![
        (u(1), u(GRANT_VERSION)),
        (u(2), DValue::Bytes(id.as_bytes().to_vec())),
        (u(3), DValue::text(console_identity)),
        (
            u(4),
            DValue::Map(vec![(
                u(1),
                DValue::Array(
                    allowed
                        .iter()
                        .map(|f| DValue::Bytes(f.as_bytes().to_vec()))
                        .collect(),
                ),
            )]),
        ),
        (u(5), u(1)),
        (u(6), u(times.0)),
        (u(7), u(times.1)),
        (u(8), DValue::Bytes(issued_by.to_vec())),
        (
            u(9),
            DValue::Array(actions.iter().map(|a| u(u64::from(a.code()))).collect()),
        ),
    ])
}

/// `POST /v1/system/enrollment-grants`.
pub(crate) async fn create(
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    let Some(req) = parse::<CreateGrantRequest>(body) else {
        return malformed();
    };
    if !(1..=MAX_TTL_S).contains(&req.ttl_s)
        || !(1..=MAX_ALLOWED).contains(&req.allowed_fingerprints.len())
        || !(1..=ActionGroup::ALL.len()).contains(&req.delegated_actions.len())
    {
        return malformed();
    }
    // never a wildcard (OD-CON-15): each entry is one exact fingerprint, each action one known group
    let Ok(mut allowed) = req
        .allowed_fingerprints
        .iter()
        .map(|f| NodeFingerprint::parse_display(f))
        .collect::<Result<Vec<_>, _>>()
    else {
        return malformed();
    };
    let Some(mut actions) = req
        .delegated_actions
        .iter()
        .map(|a| ActionGroup::from_name(a))
        .collect::<Option<Vec<_>>>()
    else {
        return malformed();
    };
    // D329a-R4: a production console's ceiling excludes dev; no grant is minted
    if let Err(code) =
        super::role::refuse_dev_on_production(console, actions.iter().map(|a| a.name()))
    {
        return Answer::Problem(code, None);
    }
    allowed.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    allowed.dedup_by(|a, b| a.as_bytes() == b.as_bytes());
    actions.sort_by_key(|a| a.code());
    actions.dedup();
    let Ok(eg) = EnrollmentGrantId::generate(&mut entropy()) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let now = now_ms();
    let Some(not_after) = req.ttl_s.checked_mul(1000).and_then(|t| now.checked_add(t)) else {
        return malformed();
    };
    let by = session.principal_id;
    let signed = console.issuer.sign_grant(&payload(
        &eg,
        &console.name.identity,
        &allowed,
        (now, not_after),
        by.as_bytes(),
        &actions,
    ));
    let Ok(signed) = signed else {
        tracing::error!(f.enrollment_grant_id = %eg.to_text(), "console: the CA could not sign an enrollment grant");
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let grant = EnrollmentGrant {
        id: eg.to_text(),
        allowed_fingerprints: allowed.iter().map(NodeFingerprint::display).collect(),
        delegated_actions: actions.iter().map(|a| a.name().to_owned()).collect(),
        issued_by: by.to_text(),
        issued_unix_ms: now,
        not_after_unix_ms: not_after,
        state: GrantState::Active,
        grant_sha256_hex: hex(&sha256(&[&signed])),
        consumed_by: None,
        revoked_by: None,
    };
    let created = CreatedGrant {
        view: view(&grant, now),
        enrollment_grant: b64(&signed, false),
    };
    let c = Arc::clone(console);
    let who = audit::Who::Admin {
        principal: *by.as_bytes(),
        session: Some(*session.session_id.as_bytes()),
    };
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let a = audit(
                e,
                c.store.console_id_bytes(),
                now,
                AUDIT_CREATED,
                who,
                Some(&grant.id),
                None,
                None,
            )?;
            Ok::<_, ErrorCode>((vec![Rec::Grant(grant), a], ()))
        })
    })
    .await;
    match done {
        Ok(Ok(())) => {
            tracing::info!(
                f.enrollment_grant_id = %eg.to_text(),
                f.principal_id = %by.to_text(),
                "console: enrollment grant created"
            );
            json(201, &created)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /v1/system/enrollment-grants`: every grant, oldest first.
pub(crate) fn list(session: &VerifiedSession, console: &Console) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    let now = now_ms();
    match console
        .store
        .read(|e| e.grants.iter().map(|g| view(g, now)).collect::<Vec<_>>())
    {
        Ok(items) => json(200, &Items { items }),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /v1/system/enrollment-grants/{eg}`.
pub(crate) fn get(eg: &str, session: &VerifiedSession, console: &Console) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    let now = now_ms();
    match console.store.read(|e| e.grant(eg).map(|g| view(g, now))) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `POST /v1/system/enrollment-grants/{eg}/revoke`: an active grant (expired or not) becomes `revoked`; a revoked one
/// answers its view again with nothing written; a consumed one is `CON_AUTHORIZATION_CONSUMED`.
pub(crate) async fn revoke(
    eg: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    let Some(req) = parse::<RevokeRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    if req.reason.len() > 256 {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let (c, eg, by, now) = (
        Arc::clone(console),
        eg.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let who = audit::Who::Admin {
        principal: *session.principal_id.as_bytes(),
        session: Some(*session.session_id.as_bytes()),
    };
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(g) = e.grant(&eg) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            match g.state {
                GrantState::Active => {}
                GrantState::Revoked => return Ok((Vec::new(), view(g, now))),
                GrantState::Consumed => return Err(con::CON_AUTHORIZATION_CONSUMED),
            }
            let revoked = EnrollmentGrant {
                state: GrantState::Revoked,
                revoked_by: Some(by.clone()),
                ..g.clone()
            };
            let v = view(&revoked, now);
            let a = audit(
                e,
                c.store.console_id_bytes(),
                now,
                AUDIT_REVOKED,
                who,
                Some(&revoked.id),
                None,
                None,
            )?;
            Ok((vec![Rec::Grant(revoked), a], v))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.enrollment_grant_id = %v.enrollment_grant_id,
                f.principal_id = %session.principal_id.to_text(),
                "console: enrollment grant revoked"
            );
            json(200, &v)
        }
        Ok(Err(e)) => store_answer(e, |code: ErrorCode| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}
