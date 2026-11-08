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
//! - Each write is one store batch with its interim `con.admin.role_changed` audit record (action 25; from `none` on a
//!   create): the actor, the target and `from->to`, never the login or the password.

use nv_stx_auth::local::{CredentialState, LoginName, SecretBytes};
use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{con, err};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, PrincipalId};
use serde::{Deserialize, Serialize};

use super::enroll::{json, now_ms, parse, store_answer};
use super::grants::admit;
use super::{Answer, Console, entropy};
use crate::store::{Admin, AuditRecord, CONSOLE_ADMIN_ROLE, CONSOLE_READ_ONLY_ROLE, ConsoleRole};

/// The collection.
pub(crate) const ADMINISTRATORS_PATH: &str = "/v1/system/console-administrators";

/// The audit kind of every role write (nv-stx3: kind 0x000B000E once the C1 path carries it).
pub(crate) const AUDIT_ROLE_CHANGED: &str = "con.admin.role_changed";
/// Its shared audit action code.
pub(crate) const AUDIT_ROLE_CHANGED_ACTION: u16 = 25;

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

fn audit(actor: PrincipalId, target: PrincipalId, from: &str, to: ConsoleRole) -> AuditRecord {
    AuditRecord {
        kind: AUDIT_ROLE_CHANGED.to_owned(),
        at_unix_ms: now_ms(),
        principal: Some(actor.to_text()),
        grant: None,
        device_authorization: None,
        node_id: None,
        outcome: format!("{from}->{}", to.name()),
        target_principal: Some(target.to_text()),
        action: Some(AUDIT_ROLE_CHANGED_ACTION),
    }
}

/// Why a write was refused.
enum Refusal {
    LoginTaken,
    LastAdmin,
    NotFound,
}

fn refused(r: Refusal) -> Answer {
    match r {
        Refusal::LoginTaken => Answer::Problem(con::CON_LOGIN_TAKEN, None),
        Refusal::LastAdmin => Answer::Problem(con::CON_LAST_ADMIN, None),
        Refusal::NotFound => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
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
    let Ok(Ok(verifier)) = tokio::task::spawn_blocking(move || policy.hash(&secret)).await else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let mut e = entropy();
    let (Ok(principal_id), Ok(credential_id)) = (
        PrincipalId::generate(&mut e),
        CredentialId::generate(&mut e),
    ) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let actor = session.principal_id;
    let result = console.store.change_admin(|admins| {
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
        Ok(Some((admin, audit(actor, principal_id, "none", role))))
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
    let actor = session.principal_id;
    let mut unchanged = None;
    let result = console.store.change_admin(|admins| {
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
        let from = current.role.name();
        Ok(Some((next, audit(actor, target, from, role))))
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
