//! `/v1/system/console-administrators` (WP-D1-01 T3, second slice; nv-stx3's SEAM-23 and nv-stx7's SEAM-14 rulings of
//! 8 November 2026): a `console.admin` creates an administrator with a role, or changes an administrator's role.
//!
//! - `POST` `{login, password, role}` → 201 `{principal_id, login, role, must_change}`. The new administrator must
//!   change the password the creator chose (`must_change`). A login already held is `CON_LOGIN_TAKEN` (409).
//! - `PATCH /{principal_id}` `{role}` → 200 `{principal_id, login, role}`; the same role again is 200 with nothing
//!   written. Demoting the last active `console.admin` not under `must_change` (the last one who can administer) is
//!   `CON_LAST_ADMIN` (409), decided in the same store
//!   transaction as the write, so two concurrent demotions cannot both pass. An unknown administrator is the concealed
//!   404. The change applies to the target's next request (the action gate reads the role at every request).
//! - Both are `console:administrators.admin`, which only `console.admin` holds (the action gate), and need an
//!   unrestricted session not under `must_change` ([`super::grants::admit`]).
//! - Each write is one store batch with its C1 `con.admin.role_changed` record (SEAM-17 audit code 25), built through
//!   [`super::audit::record`] from the same state, so it continues the C1 chain: the actor and the target
//!   administrator (`PrincipalId`s) and the stored role codes before (absent on a create) and after, never a login,
//!   password, verifier, session or credential (nv-stx3's shape, 9 November 2026). The
//!   record holds the request's ID, so a batch whose outcome is unknown answers `ERR_OUTCOME_UNKNOWN` with
//!   `reconcile: {kind: request}` (SEAM-20 INV-ERR-13).

use nv_stx_auth::local::{CredentialState, LoginName, SecretBytes};
use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{ErrorCode, con, err};
use nv_stx_telemetry::audit::kinds::CON_ADMIN_ROLE_CHANGED;
use nv_stx_telemetry::audit::proto::{ConAdminRoleChanged, audit_details::Details};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, PrincipalId};
use serde::{Deserialize, Serialize};

use super::enroll::{json, now_ms, parse, store_answer};
use super::grants::admit;
use super::{Answer, Console, audit, entropy};
use crate::store::{
    Admin, CONSOLE_ADMIN_ROLE, CONSOLE_READ_ONLY_ROLE, ConsoleRole, Enrollment, Rec,
};

/// The collection.
pub(crate) const ADMINISTRATORS_PATH: &str = "/v1/system/console-administrators";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    login: String,
    password: String,
    role: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchRequest {
    role: String,
}

#[derive(Serialize)]
struct AdminView {
    principal_id: String,
    login: String,
    role: &'static str,
    must_change: bool,
}

/// A role a request may set: only the two presets, never an unknown code.
fn role_of(name: &str) -> Option<ConsoleRole> {
    match name {
        CONSOLE_ADMIN_ROLE => Some(ConsoleRole::Admin),
        CONSOLE_READ_ONLY_ROLE => Some(ConsoleRole::ReadOnly),
        _ => None,
    }
}

fn view(a: &Admin) -> AdminView {
    AdminView {
        principal_id: a.principal_id.to_text(),
        login: a.login.as_str().to_owned(),
        role: a.role.name(),
        must_change: a.must_change,
    }
}

/// The `con.admin.role_changed` draft of `actor`'s change of administrator `target` from stored role `from` (`None`:
/// a create) to `to` (action 25; nv-stx3's shape). IDs and role codes only: the actor carries no session, and nothing
/// holds a login, password, verifier or credential.
pub(crate) fn role_changed_draft(
    actor: PrincipalId,
    target: PrincipalId,
    from: Option<ConsoleRole>,
    to: ConsoleRole,
) -> audit::Draft {
    audit::Draft {
        kind: CON_ADMIN_ROLE_CHANGED,
        action: audit::ACTION_ADMINISTRATORS_ROLE_CHANGE,
        who: audit::Who::Admin {
            principal: *actor.as_bytes(),
            session: None,
        },
        what: audit::What::Administrator(*target.as_bytes()),
        refused: None,
        details: Some(Details::ConAdminRoleChanged(ConAdminRoleChanged {
            actor: actor.as_bytes().to_vec(),
            target: target.as_bytes().to_vec(),
            from_role: from.map(|r| u32::from(r.code())),
            to_role: Some(u32::from(to.code())),
        })),
    }
}

/// The C1 record of [`role_changed_draft`] by `session`'s administrator, next in `state`'s chain.
fn role_record(
    state: &Enrollment,
    console: &Console,
    session: &VerifiedSession,
    target: PrincipalId,
    from: Option<ConsoleRole>,
    to: ConsoleRole,
) -> Result<Rec, Refusal> {
    let draft = role_changed_draft(session.principal_id, target, from, to);
    audit::record(state, console.store.console_id_bytes(), now_ms(), &draft).map_err(Refusal::Audit)
}

/// Why a write was refused.
enum Refusal {
    LoginTaken,
    LastAdmin,
    NotFound,
    /// Its audit record could not be built: nothing is written.
    Audit(ErrorCode),
}

fn refused(r: Refusal) -> Answer {
    match r {
        Refusal::LoginTaken => Answer::Problem(con::CON_LOGIN_TAKEN, None),
        Refusal::LastAdmin => Answer::Problem(con::CON_LAST_ADMIN, None),
        Refusal::NotFound => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Refusal::Audit(code) => Answer::Problem(code, None),
    }
}

/// `POST /v1/system/console-administrators`.
pub(crate) async fn create(body: &[u8], session: &VerifiedSession, console: &Console) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    let Some(req) = parse::<CreateRequest>(body) else {
        return malformed();
    };
    let (Some(role), Ok(login)) = (role_of(&req.role), LoginName::new(&req.login)) else {
        return malformed();
    };
    // the SEAM-14 §3.4 policy's length bounds; the value is never echoed or stored, only its verifier
    let Ok(secret) = SecretBytes::new_password(req.password.as_bytes()) else {
        return malformed();
    };
    drop(req);
    let policy = console.policy;
    let Ok(Ok(verifier)) = super::audit::blocking(move || policy.hash(&secret)).await else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let mut e = entropy();
    let (Ok(principal_id), Ok(credential_id)) = (
        PrincipalId::generate(&mut e),
        CredentialId::generate(&mut e),
    ) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let result = console.store.change_admin(|admins, state| {
        if admins.iter().any(|a| a.login == login) {
            return Err(Refusal::LoginTaken);
        }
        let admin = Admin {
            principal_id,
            login,
            credential_id,
            verifier,
            generation: CredentialGeneration::FIRST,
            must_change: true,
            state: CredentialState::Active,
            role,
        };
        let record = role_record(state, console, session, principal_id, None, role)?;
        Ok(Some((admin, vec![record])))
    });
    match result {
        Ok(Some(a)) => {
            tracing::info!(
                f.principal_id = %a.principal_id.to_text(),
                f.role = a.role.name(),
                "console administrator created"
            );
            json(201, &view(&a))
        }
        Ok(None) => Answer::Problem(err::ERR_INTERNAL, None),
        Err(e) => store_answer(e, refused),
    }
}

/// `PATCH /v1/system/console-administrators/{principal_id}`.
pub(crate) async fn patch(
    target: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Console,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    let Ok(target) = PrincipalId::parse_text(target) else {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    };
    let Some(role) = parse::<PatchRequest>(body).and_then(|r| role_of(&r.role)) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let mut unchanged = None;
    let result = console.store.change_admin(|admins, state| {
        let current = admins
            .iter()
            .find(|a| a.principal_id == target && a.state == CredentialState::Active)
            .ok_or(Refusal::NotFound)?;
        if current.role == role {
            unchanged = Some(current.clone());
            return Ok(None);
        }
        // the last-admin lockout, against the state this batch writes over: another administrator counts only if it
        // can administer now, so an active console.admin still under must_change (refused by `admit`) does not
        let other_admin = admins.iter().any(|a| {
            a.principal_id != target
                && a.state == CredentialState::Active
                && a.role == ConsoleRole::Admin
                && !a.must_change
        });
        if current.role == ConsoleRole::Admin && !other_admin {
            return Err(Refusal::LastAdmin);
        }
        let next = Admin {
            role,
            ..current.clone()
        };
        let record = role_record(state, console, session, target, Some(current.role), role)?;
        Ok(Some((next, vec![record])))
    });
    match result {
        Ok(Some(a)) => {
            tracing::info!(
                f.principal_id = %a.principal_id.to_text(),
                f.role = a.role.name(),
                "console administrator role changed"
            );
            json(200, &view(&a))
        }
        Ok(None) => unchanged.map_or_else(
            || Answer::Problem(err::ERR_INTERNAL, None),
            |a| json(200, &view(&a)),
        ),
        Err(e) => store_answer(e, refused),
    }
}
