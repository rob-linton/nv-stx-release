//! `/dev/v1/sessions` on the PDK console (SEAM-17 §3.18.5, SEAM-23 §3.20.1; WP-D1-01 T1): the first caller of the
//! `dev_session` store family.
//!
//! - `POST /dev/v1/sessions` (console session): pins the exact cards, the disposable workspace, the permitted
//!   operations and the external test endpoints. Session admission (§3.20.1): every card is registered to this
//!   console and its binding delegates the `dev` group; an unknown card is the concealed 404, a card without `dev` is
//!   `CON_ACTION_NOT_DELEGATED`. The session is durable before the answer and starts `created`.
//! - `GET /dev/v1/sessions`, `GET /dev/v1/sessions/{ds}` (console session).
//! - `POST /dev/v1/sessions/{ds}/os-actions`, `GET …/os-actions` (console session): the SSH/OS actions the tooling
//!   reports in a session (SEAM-23 §3.20.4 `OsActionRecord`): `inspect` or `restart` of a discovered unit on one of the
//!   session's pinned cards (target confinement, §3.20.1: another card is `CON_TARGET_MISMATCH`). A missing or
//!   expired session is the concealed 404. Each record is durable before the 201, numbered 1, 2, … in the session,
//!   and starts unreconciled: reconciliation with the card's recovered host audit waits for the channel.
//!
//! Only the `pdk` role serves `/dev/v1` (SEAM-23 role table; OD-CON-25 (a)); any other role answers the concealed
//! 404. Interim (PR body): no `start`/`stop`/`reset`/`reseed` yet: `start` pins each card's `development_epoch` from
//! its HELLO, and the `nvcc/1` channel is not served yet (so the "observed mode `Development`" half of admission
//! waits for it); no `ssh_recovery` scope, `If-Match`, `Idempotency-Key` or `con.*` audit; expiry reads the system
//! clock.

use std::sync::Arc;

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{auz, con, err};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_types::id::{DevSessionId, NodeId};
use serde::{Deserialize, Serialize};

use super::enroll::{Items, json, now_ms, parse, store_answer, valid_action};
use super::{Answer, Console, entropy};
use crate::store::{
    DevSession, DevSessionState, Enrollment, OsAction, OsActionKind, ROLE_PDK, Rec,
};

/// The session collection.
pub(crate) const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The action group a card's binding must delegate (SEAM-23 §3.20.1 "Session admission").
const DEV_GROUP: &str = "dev";
/// Cards per session.
const MAX_CARDS: usize = 16;
/// Permitted operations per session.
const MAX_OPERATIONS: usize = 64;
/// External test endpoints per session, and the length of one.
const MAX_ENDPOINTS: usize = 16;
const MAX_ENDPOINT_LEN: usize = 256;
/// Sessions that are not `stopped` or `invalidated`, per console.
const MAX_LIVE: usize = 64;
/// Sessions the store keeps (no compaction yet).
const MAX_RETAINED: usize = 4096;
/// The session lifetime: default 8 h, at most 24 h, at least 1 min.
const DEFAULT_TTL_S: u64 = 28_800;
const TTL_S: std::ops::RangeInclusive<u64> = 60..=86_400;
/// The OS-action collection under a session.
pub(crate) const OS_ACTIONS_SUFFIX: &str = "/os-actions";
/// OS actions per session.
const MAX_OS_ACTIONS: usize = 1024;
/// A unit name's length.
const MAX_UNIT_LEN: usize = 256;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    cards: Vec<String>,
    workspace: String,
    permitted_operations: Vec<String>,
    #[serde(default)]
    external_test_endpoints: Vec<String>,
    #[serde(default)]
    ttl_s: Option<u64>,
}

#[derive(Debug, Serialize)]
struct SessionView {
    session_id: String,
    cards: Vec<String>,
    development_epochs: Vec<EpochPin>,
    workspace: String,
    permitted_operations: Vec<String>,
    external_test_endpoints: Vec<String>,
    state: DevSessionState,
    created_at: Option<Rfc3339Millis>,
    expires_at: Option<Rfc3339Millis>,
}

#[derive(Debug, Serialize)]
struct EpochPin {
    node_id: String,
    development_epoch: u64,
}

fn view(x: &DevSession) -> SessionView {
    SessionView {
        session_id: x.id.clone(),
        cards: x.cards.clone(),
        development_epochs: x
            .development_epochs
            .iter()
            .map(|(n, e)| EpochPin {
                node_id: n.clone(),
                development_epoch: *e,
            })
            .collect(),
        workspace: x.workspace.clone(),
        permitted_operations: x.permitted_operations.clone(),
        external_test_endpoints: x.external_test_endpoints.clone(),
        state: x.state,
        created_at: Rfc3339Millis::from_unix_millis(x.created_unix_ms),
        expires_at: Rfc3339Millis::from_unix_millis(x.expires_unix_ms),
    }
}

/// An endpoint: 1-256 bytes of printable ASCII without spaces.
fn valid_endpoint(e: &str) -> bool {
    (1..=MAX_ENDPOINT_LEN).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_graphic())
}

fn live(x: &DevSession, now: u64) -> bool {
    !matches!(
        x.state,
        DevSessionState::Stopped | DevSessionState::Invalidated
    ) && now < x.expires_unix_ms
}

/// `/dev/v1` exists only on a `pdk` console.
fn pdk(console: &Console) -> bool {
    console.store.identity().role == ROLE_PDK
}

/// `POST /dev/v1/sessions`.
pub(crate) async fn create(
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    let Some(req) = parse::<CreateRequest>(body) else {
        return malformed();
    };
    let ttl_s = req.ttl_s.unwrap_or(DEFAULT_TTL_S);
    let mut cards = Vec::with_capacity(req.cards.len());
    for c in &req.cards {
        let Ok(n) = NodeId::parse_text(c) else {
            return malformed();
        };
        cards.push(n.to_text());
    }
    let mut unique = cards.clone();
    unique.sort_unstable();
    unique.dedup();
    if cards.is_empty()
        || cards.len() > MAX_CARDS
        || unique.len() != cards.len()
        || !valid_action(&req.workspace)
        || req.permitted_operations.is_empty()
        || req.permitted_operations.len() > MAX_OPERATIONS
        || !req.permitted_operations.iter().all(|o| valid_action(o))
        || req.external_test_endpoints.len() > MAX_ENDPOINTS
        || !req
            .external_test_endpoints
            .iter()
            .all(|e| valid_endpoint(e))
        || !TTL_S.contains(&ttl_s)
    {
        return malformed();
    }
    let Ok(ds) = DevSessionId::generate(&mut entropy()) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let now = now_ms();
    let Some(expires) = ttl_s.checked_mul(1000).and_then(|t| now.checked_add(t)) else {
        return malformed();
    };
    let rec = DevSession {
        id: ds.to_text(),
        cards,
        development_epochs: Vec::new(),
        workspace: req.workspace,
        permitted_operations: req.permitted_operations,
        external_test_endpoints: req.external_test_endpoints,
        state: DevSessionState::Created,
        created_by: session.principal_id.to_text(),
        created_unix_ms: now,
        expires_unix_ms: expires,
    };
    let c = Arc::clone(console);
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            // session admission (the SEAM-23 §3.20.1 row): registered to this console, `dev` delegated
            for n in &rec.cards {
                let Some(d) = e.device(n) else {
                    return Err(err::ERR_CONCEALED_NOT_FOUND);
                };
                if !d.delegated_actions.iter().any(|a| a == DEV_GROUP) {
                    return Err(con::CON_ACTION_NOT_DELEGATED);
                }
            }
            if e.sessions.len() >= MAX_RETAINED
                || e.sessions.iter().filter(|x| live(x, now)).count() >= MAX_LIVE
            {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let answer = view(&rec);
            Ok((vec![Rec::Session(rec)], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.cards = v.cards.len(),
                f.principal_id = %session.principal_id.to_text(),
                "console: development session created"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions`.
pub(crate) fn list(console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console
        .store
        .read(|e| e.sessions.iter().map(view).collect::<Vec<_>>())
    {
        Ok(items) => json(200, &Items { items }),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}`.
pub(crate) fn get(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| e.session(ds).map(view)) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OsActionRequest {
    card: String,
    action: OsActionKind,
    unit: String,
}

#[derive(Debug, Serialize)]
struct OsActionView {
    session_id: String,
    seq: u32,
    card: String,
    action: OsActionKind,
    unit: String,
    at: Option<Rfc3339Millis>,
    reconciled: bool,
}

fn os_action_view(x: &OsAction) -> OsActionView {
    OsActionView {
        session_id: x.session.clone(),
        seq: x.seq,
        card: x.card.clone(),
        action: x.action,
        unit: x.unit.clone(),
        at: Rfc3339Millis::from_unix_millis(x.at_unix_ms),
        reconciled: x.reconciled,
    }
}

/// A systemd unit name: 1-256 bytes of `[A-Za-z0-9:_.@\\-]`.
fn valid_unit(u: &str) -> bool {
    (1..=MAX_UNIT_LEN).contains(&u.len())
        && u.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'\\' | b'-')
        })
}

/// `POST /dev/v1/sessions/{ds}/os-actions`.
pub(crate) async fn report_os_action(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Some(req) = parse::<OsActionRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let Ok(card) = NodeId::parse_text(&req.card) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    if !valid_unit(&req.unit) {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let (c, ds, card, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        card.to_text(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            // target confinement: only a card the session pinned
            if !x.cards.contains(&card) {
                return Err(con::CON_TARGET_MISMATCH);
            }
            let n = e.os_actions.iter().filter(|a| a.session == ds).count();
            if n >= MAX_OS_ACTIONS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let rec = OsAction {
                session: ds.clone(),
                seq: u32::try_from(n + 1).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
                card,
                action: req.action,
                unit: req.unit,
                reported_by: by,
                at_unix_ms: now,
                reconciled: false,
            };
            let answer = os_action_view(&rec);
            Ok((vec![Rec::OsAction(rec)], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.node_id = %v.card,
                f.principal_id = %session.principal_id.to_text(),
                "console: development session OS action recorded"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/os-actions`.
pub(crate) fn os_actions(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.session(ds).map(|_| {
            e.os_actions
                .iter()
                .filter(|a| a.session == ds)
                .map(os_action_view)
                .collect::<Vec<_>>()
        })
    }) {
        Ok(Some(items)) => json(200, &Items { items }),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}
