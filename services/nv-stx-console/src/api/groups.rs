//! `/v1/system/device-groups` (WP-D3-29 task 5; SEAM-23 §11 `S/device-groups`, §3.24 `device_group`; nv-stx3's owner
//! rulings D329g-R1..R8 of 8 November 2026): operator-defined device groups, for selection only.
//!
//! - `POST` `{name}` → 201 with the group's view; `GET` → the live groups sorted by name; `GET /{gp}` → one view.
//! - `PATCH /{gp}` `{name}` renames; `DELETE /{gp}` (no body) deletes. Both take `If-Match: "r<revision>"`: missing is
//!   428 `ERR_PRECONDITION_REQUIRED`, any other value 412 `ERR_REVISION_CONFLICT`, with nothing written.
//! - The view carries `revision` and its `etag` (`"r<revision>"`, the value `If-Match` takes).
//! - A name is `^[a-z0-9][a-z0-9._-]{0,62}$`, unique among this console's live groups (compared exactly): a duplicate
//!   is 409 `CON_LOGIN_TAKEN`, the console's one taken-unique-name code (kind `already_exists`); a bad name is
//!   `ERR_MALFORMED_MESSAGE`. At most [`MAX_DEVICE_GROUPS`] live groups: one more is `ERR_LIMIT_EXCEEDED`.
//! - Membership is the registered devices' `groups` (R1), derived at every read. A group a device names cannot be
//!   deleted: 409 `CON_TARGET_INELIGIBLE` with nothing written (R4); the device's PATCH removes it first. A device PATCH
//!   may name only live groups ([`all_exist`], R5).
//! - Writes are `console:devices.admin`, list and get `console:devices.read` (the action gate), and need an
//!   unrestricted session not under `must_change` ([`super::grants::admit`]).
//! - Each write is one store batch with its `con.device_group.changed` C1 audit record (R7).

use std::sync::Arc;

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{ErrorCode, auz, con, err};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_telemetry::audit::proto::{ConDeviceGroupChanged, audit_details::Details};
use nv_stx_types::id::DeviceGroupId;
use serde::{Deserialize, Serialize};

use super::enroll::{Items, json, now_ms, parse, store_answer};
use super::grants::admit;
use super::{Answer, Console, audit, entropy};
use crate::store::groups::DeviceGroup;
use crate::store::{Enrollment, Rec, TxnError};

/// The collection.
pub(crate) const DEVICE_GROUPS_PATH: &str = "/v1/system/device-groups";
/// The audit kind of every group write: `con.device_group.changed` (0x000B0012, the code #1416 reserved), a C1 record
/// in the group's store batch.
pub(crate) use nv_stx_telemetry::audit::kinds::CON_DEVICE_GROUP_CHANGED as AUDIT_DEVICE_GROUP_CHANGED;
/// Its shared audit action code.
pub(crate) const AUDIT_DEVICE_GROUP_CHANGED_ACTION: u32 = 29;
/// The most live groups a console holds (R3).
pub(crate) const MAX_DEVICE_GROUPS: usize = 256;

/// The `{gp}` of an item target, `None` for anything else (an empty or nested segment, a query).
pub(crate) fn item(target: &str) -> Option<&str> {
    target
        .strip_prefix(DEVICE_GROUPS_PATH)?
        .strip_prefix('/')
        .filter(|g| !g.is_empty() && !g.contains('/') && !g.contains('?'))
}

/// A group name: 1-63 bytes of `[a-z0-9._-]`, starting with a letter or digit.
pub(crate) fn name_ok(n: &str) -> bool {
    let b = n.as_bytes();
    (1..=63).contains(&b.len())
        && b.first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

/// R5: every group a device PATCH names is a live group of this console; otherwise the PATCH is refused as a malformed
/// `groups` field (the console's field problem), with nothing written.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` when one is not.
pub(crate) fn all_exist(e: &Enrollment, groups: Option<&[String]>) -> Result<(), ErrorCode> {
    // SEAM-23 INV-CON-26: a device may name only a group this console holds; the group is selection, never authority
    if groups
        .unwrap_or_default()
        .iter()
        .all(|g| e.device_group(g).is_some())
    {
        Ok(())
    } else {
        Err(err::ERR_MALFORMED_MESSAGE)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameRequest {
    name: String,
}

#[derive(Serialize)]
struct GroupView {
    device_group_id: String,
    name: String,
    /// The node IDs whose `groups` name this group, sorted (derived, R1).
    members: Vec<String>,
    revision: u64,
    /// `"r<revision>"`, the value `If-Match` takes.
    etag: String,
    created_at: Option<Rfc3339Millis>,
    /// Only in a delete's answer.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    deleted: bool,
}

fn etag(revision: u64) -> String {
    format!("\"r{revision}\"")
}

fn view(g: &DeviceGroup, e: &Enrollment) -> GroupView {
    GroupView {
        device_group_id: g.id.clone(),
        name: g.name.clone(),
        members: if g.deleted {
            Vec::new()
        } else {
            e.device_group_members(&g.id)
        },
        revision: g.revision,
        etag: etag(g.revision),
        created_at: Rfc3339Millis::from_unix_millis(g.created_unix_ms),
        deleted: g.deleted,
    }
}

/// The C1 record of a write (C1a): the administrator `who` as the actor, group `gp` as the target (system scope,
/// `console_device_group`), action 29 and details `ConDeviceGroupChanged` with `change`; IDs and a code only, never the name.
fn audit(
    e: &Enrollment,
    console_id: [u8; 16],
    now: u64,
    who: audit::Who,
    gp: &str,
    change: Change,
) -> Result<Rec, ErrorCode> {
    let gp = DeviceGroupId::parse_text(gp).map_err(|_| err::ERR_INTERNAL)?;
    audit::record(
        e,
        console_id,
        now,
        &audit::Draft {
            kind: AUDIT_DEVICE_GROUP_CHANGED,
            action: AUDIT_DEVICE_GROUP_CHANGED_ACTION,
            who,
            what: audit::What::DeviceGroup(*gp.as_bytes()),
            refused: None,
            details: Some(Details::ConDeviceGroupChanged(ConDeviceGroupChanged {
                change: change as u32,
            })),
        },
    )
}

/// A write's change: the closed code `ConDeviceGroupChanged.change` carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Change {
    Created = 1,
    Renamed = 2,
    Deleted = 3,
}

/// The audit actor of `session`: the administrator in that session.
fn who(session: &VerifiedSession) -> audit::Who {
    audit::Who::Admin {
        principal: *session.principal_id.as_bytes(),
        session: Some(*session.session_id.as_bytes()),
    }
}

type Done = Result<Result<DeviceGroup, TxnError<ErrorCode>>, tokio::task::JoinError>;

/// The answer of a write: `status` with the group's view as stored now, or the refusal.
fn finish(status: u16, done: Done, what: &'static str, console: &Console) -> Answer {
    match done {
        Ok(Ok(g)) => {
            tracing::info!(
                f.device_group_id = %g.id,
                f.revision = g.revision,
                f.change = what,
                "console: device group changed"
            );
            match console.store.read(|e| view(&g, e)) {
                Ok(v) => json(status, &v),
                Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
            }
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// The new name of a create or rename body, or `None` (malformed).
fn new_name(body: &[u8]) -> Option<String> {
    parse::<NameRequest>(body)
        .map(|r| r.name)
        .filter(|n| name_ok(n))
}

/// `POST /v1/system/device-groups`.
pub(crate) async fn create(
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    let Some(name) = new_name(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let Ok(gp) = DeviceGroupId::generate(&mut entropy()) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let (c, actor, now) = (Arc::clone(console), who(session), now_ms());
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            if e.live_device_groups().count() >= MAX_DEVICE_GROUPS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            if e.live_device_groups().any(|g| g.name == name) {
                return Err(con::CON_LOGIN_TAKEN);
            }
            let g = DeviceGroup {
                id: gp.to_text(),
                name,
                revision: 1,
                created_unix_ms: now,
                deleted: false,
            };
            // SEAM-17 INV-MGT-07: the group and its audit record are one durable batch before the answer
            let a = audit(
                e,
                c.store.console_id_bytes(),
                now,
                actor,
                &g.id,
                Change::Created,
            )?;
            Ok((vec![Rec::Group(g.clone()), a], g))
        })
    })
    .await;
    finish(201, done, "created", console)
}

/// `GET /v1/system/device-groups`: the live groups, sorted by name.
pub(crate) fn list(console: &Console) -> Answer {
    match console.store.read(|e| {
        let mut items: Vec<GroupView> = e.live_device_groups().map(|g| view(g, e)).collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        items
    }) {
        Ok(items) => json(200, &Items { items }),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /v1/system/device-groups/{gp}`; a deleted or unknown group is the concealed 404.
pub(crate) fn get(gp: &str, console: &Console) -> Answer {
    match console
        .store
        .read(|e| e.device_group(gp).map(|g| view(g, e)))
    {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `PATCH /v1/system/device-groups/{gp}` `{name}`: the same name again answers the view and writes nothing.
pub(crate) async fn rename(
    gp: &str,
    if_match: Option<&str>,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    // SEAM-17 INV-MGT-11: a change to an existing resource needs its current revision
    let Some(if_match) = if_match else {
        return Answer::Problem(err::ERR_PRECONDITION_REQUIRED, None);
    };
    let Some(name) = new_name(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (c, gp, if_match) = (Arc::clone(console), gp.to_owned(), if_match.to_owned());
    let (actor, now) = (who(session), now_ms());
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(g) = e.device_group(&gp) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if if_match != etag(g.revision) {
                return Err(err::ERR_REVISION_CONFLICT);
            }
            if g.name == name {
                return Ok((Vec::new(), g.clone()));
            }
            if e.live_device_groups().any(|x| x.name == name) {
                return Err(con::CON_LOGIN_TAKEN);
            }
            let next = DeviceGroup {
                name,
                revision: g.revision.saturating_add(1),
                ..g.clone()
            };
            let a = audit(
                e,
                c.store.console_id_bytes(),
                now,
                actor,
                &next.id,
                Change::Renamed,
            )?;
            Ok((vec![Rec::Group(next.clone()), a], next))
        })
    })
    .await;
    finish(200, done, "renamed", console)
}

/// `DELETE /v1/system/device-groups/{gp}` (no body): refused while a device names the group (R4); otherwise a
/// tombstone at the next revision, answered with the deleted view.
pub(crate) async fn delete(
    gp: &str,
    if_match: Option<&str>,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    let Some(if_match) = if_match else {
        return Answer::Problem(err::ERR_PRECONDITION_REQUIRED, None);
    };
    if !body.is_empty() {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let (c, gp, if_match) = (Arc::clone(console), gp.to_owned(), if_match.to_owned());
    let (actor, now) = (who(session), now_ms());
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(g) = e.device_group(&gp) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if if_match != etag(g.revision) {
                return Err(err::ERR_REVISION_CONFLICT);
            }
            // R4: never deleted out from under a device's `groups`, decided under the same lock as the write
            if !e.device_group_members(&g.id).is_empty() {
                return Err(con::CON_TARGET_INELIGIBLE);
            }
            let next = DeviceGroup {
                revision: g.revision.saturating_add(1),
                deleted: true,
                ..g.clone()
            };
            let a = audit(
                e,
                c.store.console_id_bytes(),
                now,
                actor,
                &next.id,
                Change::Deleted,
            )?;
            Ok((vec![Rec::Group(next.clone()), a], next))
        })
    })
    .await;
    finish(200, done, "deleted", console)
}
