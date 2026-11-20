//! The console's C1 audit records (WP-D1-01 C1a; SEAM-18 §3.7 path C1, "console store commit"; nv-stx3's rulings of 8
//! November 2026 as SEAM-18 and SEAM-23 owner). Each is one canonical SEAM-18 `AuditEvent`, journalled as a `0xC00C`
//! v2 [`C1Record`] in the same store batch as the change it records, before the answer; a failed draw, encode or
//! append writes nothing and answers no 2xx.
//!
//! - **Stream and producer.** Stream C1 with a system scope and no partition; the source is the console itself
//!   (`LiveSource.console_id` = this console's `ConsoleId`, `service` "console", no `node_id`).
//! - **Actor.** The console administrator (`PrincipalActor`, realm "console", its session), or `anonymous` when nothing
//!   was verified: a refused sign-in, and a card's redeem (the card is not authenticated to the console there).
//! - **Target.** A console session (system scope, `console_session`, its `CredentialId`); an enrollment grant (system
//!   scope, or the redeeming card's node when one is known, `enrollment_grant`, its ID); a registered card (its node's
//!   scope, `registered_device`, the binding ID the console learned, empty when it never learned one); a device group
//!   (system scope, `console_device_group`, its ID); a console administrator (system scope, `console_administrator`,
//!   its `PrincipalId`).
//! - **Action.** SEAM-17 audit codes: 8 `auth.sessions.create`, 9 `auth.sessions.delete_current`, 19
//!   `auth.sessions.expire` (actor system: the console itself), 13
//!   `system.console_bindings.revoke`, 14 `system.console_bindings.delete`, 15 `console.enrollment_grants.create`, 16
//!   `console.enrollment_grants.revoke`, 17 `console.enrollment_grants.redeem`, 25 (a console administrator's create
//!   or role change), 29 (a device group's create, rename or delete), 56-69 (the device-authorization ceremony, the
//!   registered-device PATCH, the deployment-job create and the `/dev/v1` session writes) and 70
//!   `console.store.recover` (actor system), by nv-stx3's ruling of 9 November 2026.
//! - **Event ID.** `AuditEventId` 0x00A3 from the OS CSPRNG through the kind's generate path (nv-stx's SEAM-01 grant
//!   of 8 November 2026), one per record, never derived from another ID.
//!
//! Never a password, token, cookie, grant bytes, device code or key: the records carry IDs, codes and counts only.

use std::collections::HashMap;

use nv_stx_errors::{ErrorCode, auz, err, registry};
use nv_stx_telemetry::audit::kinds::{
    CON_DEV_SESSION_FAULT, CON_DEV_SESSION_OPERATION, CON_STORE_RECOVERED, KindName,
    MGT_CREDENTIAL_ROTATED, MGT_SESSION_CREATED, MGT_SESSION_EXPIRED, MGT_SESSION_LOGIN_FAILED,
    MGT_SESSION_LOGIN_THROTTLED, MGT_SESSION_REVOKED, TEL_AUDIT_REFUSAL_CEILING_REACHED,
};
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_details::Details,
    audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{SCHEMA_VERSION, decode, encode};
use nv_stx_types::id::{AuditEventId, RequestId};
use serde::Serialize;

use super::enroll::json;
use super::{Answer, Console, entropy};
use crate::store::{C1Record, Enrollment, Rec};

/// `GET /v1/system/audit?request_id=rq_…` (SEAM-23 §11 `S/audit`, `console:audit.read`, a read): the `request_id`
/// subset of the C1 stream, so a client holding `reconcile: {kind: request, id}` (SEAM-20 owner ruling, 8 November
/// 2026) can learn whether that request's C1 record exists.
pub(crate) const AUDIT_PATH: &str = "/v1/system/audit";

/// One C1 record of the looked-up request: its kind's registry name (`unknown(<code>)` for a code this build does not
/// know, SEAM-18 §3.5), its event time and its C1 index. Nothing else: never `details`, an actor, a target or bytes.
#[derive(Debug, Serialize)]
struct LookupRecord {
    kind: String,
    time_ms: u64,
    index: u64,
}

#[derive(Debug, Serialize)]
struct Lookup {
    request_id: String,
    found: bool,
    records: Vec<LookupRecord>,
}

/// The lookup's answer for `query` (the target's text after `?`, empty when it has none). `query` must be exactly one
/// `request_id=<canonical RequestId text>`; a missing, repeated or non-canonical one, or any other parameter, is
/// `ERR_MALFORMED_MESSAGE` (400). 200 with every C1 record whose SEAM-18 field 12 `request_id` is that ID, in chain
/// order; none is `found: false`, never a 404. A failed store read, or one while a batch's outcome is still unknown
/// ([`crate::store::ConsoleStore::read_settled`]), is `AUZ_DEPENDENCY_UNAVAILABLE` (503). Writes no
/// audit record (a read: SEAM-17 `audit_code: null`, like `system.audit.list`).
pub(crate) fn lookup(query: &str, console: &Console) -> Answer {
    let mut params = query.split('&');
    let rq = match (params.next().and_then(|p| p.split_once('=')), params.next()) {
        (Some(("request_id", v)), None) => match RequestId::parse_text(v) {
            Ok(rq) => rq,
            Err(_) => return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None),
        },
        _ => return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None),
    };
    // read_settled: while a batch's outcome is unknown (until the next open's replay) its record may be durable yet
    // absent here, so a `found: false` would be a guess; that is the dependency's 503 instead
    let found = console.store.read_settled(|e| {
        let mut out = Vec::new();
        for r in &e.c1 {
            // every stored C1 record decoded when it was read in (C1Record::from_payload); one that no longer does
            // is an internal fault, never a silent `found: false`
            let d = decode(&r.event).map_err(|_| err::ERR_INTERNAL)?;
            let ev = d.event();
            if ev.request_id.as_slice() == rq.as_bytes() {
                out.push(LookupRecord {
                    kind: KindName(ev.kind_code).to_string(),
                    time_ms: u64::try_from(ev.occurred_unix_ns / 1_000_000)
                        .map_err(|_| err::ERR_INTERNAL)?,
                    index: r.index,
                });
            }
        }
        Ok::<_, ErrorCode>(out)
    });
    match found {
        Ok(Ok(records)) => json(
            200,
            &Lookup {
                request_id: rq.to_text(),
                found: !records.is_empty(),
                records,
            },
        ),
        Ok(Err(code)) => Answer::Problem(code, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// The request a console HTTP exchange answers (SEAM-20 owner ruling, 8 November 2026): its `RequestId`, minted once
/// when the request is read, is the problem document's `request_id` and the `request_id` (SEAM-18 field 12) of every
/// C1 record its handler builds; and whether a batch whose outcome is unknown carried such a record, which alone makes
/// `reconcile: {kind: request}` legal (the record's presence is exactly the batch's durability).
#[derive(Debug)]
pub(crate) struct RequestScope {
    request_id: RequestId,
    audited_unknown: std::sync::atomic::AtomicBool,
}

impl RequestScope {
    pub(crate) fn new(request_id: RequestId) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            request_id,
            audited_unknown: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub(crate) const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Whether a batch of this request whose write or `fdatasync` failed carried a C1 record holding its ID.
    pub(crate) fn audited_unknown(&self) -> bool {
        self.audited_unknown
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

tokio::task_local! {
    /// The request scope of the async handler being polled.
    static TASK_SCOPE: std::sync::Arc<RequestScope>;
}

thread_local! {
    /// The request scope of the blocking closure running on this thread ([`blocking`]).
    static THREAD_SCOPE: std::cell::RefCell<Option<std::sync::Arc<RequestScope>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs `f` (a request's routing and handler) in `scope`.
pub(crate) async fn scoped<F: std::future::Future>(
    scope: std::sync::Arc<RequestScope>,
    f: F,
) -> F::Output {
    TASK_SCOPE.scope(scope, f).await
}

/// The scope of the request being answered on this thread or task, if any.
pub(crate) fn current() -> Option<std::sync::Arc<RequestScope>> {
    THREAD_SCOPE
        .with(|c| c.borrow().clone())
        .or_else(|| TASK_SCOPE.try_with(std::sync::Arc::clone).ok())
}

/// `tokio::task::spawn_blocking` carrying the caller's request scope into `f`; the scope ends with `f`, also when it
/// unwinds.
pub(crate) fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let scope = current();
    tokio::task::spawn_blocking(move || {
        struct Restore(Option<std::sync::Arc<RequestScope>>);
        impl Drop for Restore {
            fn drop(&mut self) {
                THREAD_SCOPE.with(|c| *c.borrow_mut() = self.0.take());
            }
        }
        let _restore = Restore(THREAD_SCOPE.with(|c| c.replace(scope)));
        f()
    })
}

/// The store's report of a batch whose write or `fdatasync` failed: marks the current request when the batch carries
/// a C1 record holding its ID (decoded from the record's bytes, not from how it was built).
pub(crate) fn note_unknown(recs: &[Rec]) {
    let Some(scope) = current() else {
        return;
    };
    let rq = scope.request_id.as_bytes();
    let holds = recs.iter().any(|r| {
        matches!(r, Rec::C1(c) if nv_stx_telemetry::audit::decode(&c.event)
            .is_ok_and(|d| d.event().request_id.as_slice() == rq.as_slice()))
    });
    if holds {
        scope
            .audited_unknown
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// SEAM-17 audit code 8, `auth.sessions.create`: a console sign-in, issued or refused.
pub(crate) const ACTION_SESSION_CREATE: u32 = 8;
/// SEAM-17 audit code 9, `auth.sessions.delete_current`: a console sign-out.
pub(crate) const ACTION_SESSION_DELETE_CURRENT: u32 = 9;
/// SEAM-17 audit code 19, `auth.sessions.expire`: a session's idle or absolute deadline passed (nv-stx3's ruling).
pub(crate) const ACTION_SESSION_EXPIRE: u32 = 19;
/// SEAM-17 audit code 20, `me.login_credentials.change`: the caller's own password change (nv-stx3's ruling).
pub(crate) const ACTION_LOGIN_CREDENTIALS_CHANGE: u32 = 20;
/// SEAM-17 audit code 21, `system.registered_devices.desired_state.update` (nv-stx3's ruling, 8 November 2026).
pub(crate) const ACTION_DESIRED_STATE_UPDATE: u32 = 21;
/// SEAM-17 audit code 23, `dev.sessions.start` (nv-stx3's ruling, 8 November 2026; 22 is the agent's core enable).
pub(crate) const ACTION_DEV_SESSIONS_START: u32 = 23;
/// SEAM-17 audit code 24, `dev.sessions.invalidate`: the console fenced a session on a card's HELLO.
pub(crate) const ACTION_DEV_SESSIONS_INVALIDATE: u32 = 24;
/// SEAM-17 audit code 25: a console administrator's create with a role, or its role change (WP-D1-01 T3).
pub(crate) const ACTION_ADMINISTRATORS_ROLE_CHANGE: u32 = 25;
/// SEAM-17 audit code 13, `system.console_bindings.revoke`.
pub(crate) const ACTION_BINDINGS_REVOKE: u32 = 13;
/// SEAM-17 audit code 14, `system.console_bindings.delete`.
pub(crate) const ACTION_BINDINGS_DELETE: u32 = 14;
/// SEAM-17 audit code 15, `console.enrollment_grants.create`.
pub(crate) const ACTION_GRANTS_CREATE: u32 = 15;
/// SEAM-17 audit code 16, `console.enrollment_grants.revoke`.
pub(crate) const ACTION_GRANTS_REVOKE: u32 = 16;
/// SEAM-17 audit code 17, `console.enrollment_grants.redeem` (consumed and mismatch).
pub(crate) const ACTION_GRANTS_REDEEM: u32 = 17;
/// SEAM-17 audit code 56, `system.device_authorizations.create`: a card's device-authorization create the
/// pre-authentication budget admitted (nv-stx3's ruling, 9 November 2026; codes 56-70 renumbered from 40-54 on
/// 10 November 2026: 39/40 are `system.accounts.create`/`.disable` and 55 is held for `recovery.sessions.create`).
pub(crate) const ACTION_DEVICE_AUTHORIZATIONS_CREATE: u32 = 56;
/// SEAM-17 audit code 57, `system.device_authorizations.approve` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEVICE_AUTHORIZATIONS_APPROVE: u32 = 57;
/// SEAM-17 audit code 58, `system.device_authorizations.deny` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEVICE_AUTHORIZATIONS_DENY: u32 = 58;
/// SEAM-17 audit code 59, `system.device_authorizations.redeem` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEVICE_AUTHORIZATIONS_REDEEM: u32 = 59;
/// SEAM-17 audit code 60, `system.registered_devices.update` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_REGISTERED_DEVICES_UPDATE: u32 = 60;
/// SEAM-17 audit code 61, `system.deployment_jobs.create` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEPLOYMENT_JOBS_CREATE: u32 = 61;
/// SEAM-17 audit code 62, `dev.sessions.create` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEV_SESSIONS_CREATE: u32 = 62;
/// SEAM-17 audit code 63, `dev.sessions.stop` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEV_SESSIONS_STOP: u32 = 63;
/// SEAM-17 audit code 64, `dev.sessions.os_actions.create` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEV_OS_ACTIONS_CREATE: u32 = 64;
/// SEAM-17 audit code 65, `dev.sessions.builds.create` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEV_BUILDS_CREATE: u32 = 65;
/// SEAM-17 audit code 66, `dev.sessions.builds.cancel` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEV_BUILDS_CANCEL: u32 = 66;
/// SEAM-17 audit code 67, `dev.sessions.artifacts.create` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEV_ARTIFACTS_CREATE: u32 = 67;
/// SEAM-17 audit code 68, `dev.sessions.bundles.create` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEV_BUNDLES_CREATE: u32 = 68;
/// SEAM-17 audit code 145, `dev.sessions.bundles.capture`: route none, the settle of a `D/bundles` create (S2.13; XO
/// ruling (A), 20 November 2026); a second `con.dev_session.operation` (op 6) in the settle's transaction.
pub(crate) const ACTION_DEV_BUNDLES_CAPTURE: u32 = 145;
/// SEAM-17 audit code 69, `dev.sessions.core_bootstraps.create` (nv-stx3's ruling, 9 November 2026).
pub(crate) const ACTION_DEV_CORE_BOOTSTRAPS_CREATE: u32 = 69;
/// SEAM-17 audit code 70, `console.store.recover`: route none, system-originated, like 19 and 22 (nv-stx3's ruling, 9
/// November 2026); the action of the `con.store.recovered` record.
pub(crate) const ACTION_STORE_RECOVER: u32 = 70;
/// SEAM-17 audit code 71, `dev.sessions.runs.create`: a PDK run submit (nv-stx3's ruling, 10 November 2026).
pub(crate) const ACTION_DEV_RUNS_CREATE: u32 = 71;
/// SEAM-17 audit code 72, `dev.sessions.runs.cancel`: a PDK run cancel (nv-stx3's ruling, 10 November 2026).
pub(crate) const ACTION_DEV_RUNS_CANCEL: u32 = 72;
/// SEAM-17 audit code 89, `dev.sessions.reset`: a session's workspace reset recorded (XO and the SEAM-17 owner, 12
/// November 2026).
pub(crate) const ACTION_DEV_SESSIONS_RESET: u32 = 89;
/// SEAM-17 audit code 90, `dev.sessions.reseed`: a session's workspace reseed recorded (as 89).
pub(crate) const ACTION_DEV_SESSIONS_RESEED: u32 = 90;
/// SEAM-17 audit code 91, `dev.sessions.faults.create`: a PDK fault arm relayed to the card (S2.13 WP-D1-13; the
/// code's register row is owed to the daily docs PR).
pub(crate) const ACTION_DEV_FAULTS_CREATE: u32 = 91;
/// SEAM-17 audit code 92, `dev.sessions.faults.remove`: a PDK fault disarm relayed to the card (as 91).
pub(crate) const ACTION_DEV_FAULTS_REMOVE: u32 = 92;

/// Every console audit code with the operation it names (SEAM-17 §3.2: a code names one operation, so a code the
/// card's route registry also holds must name the same operation there). Names from §3.2's register or the owner's
/// rulings; 25, 28, 29, 34 and 36 carry the console's own names until §3.2 lists them (owed docs rows).
#[cfg(test)]
pub(crate) fn action_operations() -> [(u32, &'static str); 39] {
    use super::{cache_evict, groups, sources, trust};
    [
        (ACTION_SESSION_CREATE, "auth.sessions.create"),
        (
            ACTION_SESSION_DELETE_CURRENT,
            "auth.sessions.delete_current",
        ),
        (ACTION_SESSION_EXPIRE, "auth.sessions.expire"),
        (
            ACTION_LOGIN_CREDENTIALS_CHANGE,
            "me.login_credentials.change",
        ),
        (
            ACTION_DESIRED_STATE_UPDATE,
            "system.registered_devices.desired_state.update",
        ),
        (ACTION_DEV_SESSIONS_START, "dev.sessions.start"),
        (ACTION_DEV_SESSIONS_INVALIDATE, "dev.sessions.invalidate"),
        (
            ACTION_ADMINISTRATORS_ROLE_CHANGE,
            "console.administrators.role_change",
        ),
        (ACTION_BINDINGS_REVOKE, "system.console_bindings.revoke"),
        (ACTION_BINDINGS_DELETE, "system.console_bindings.delete"),
        (ACTION_GRANTS_CREATE, "console.enrollment_grants.create"),
        (ACTION_GRANTS_REVOKE, "console.enrollment_grants.revoke"),
        (ACTION_GRANTS_REDEEM, "console.enrollment_grants.redeem"),
        (
            ACTION_DEVICE_AUTHORIZATIONS_CREATE,
            "system.device_authorizations.create",
        ),
        (
            ACTION_DEVICE_AUTHORIZATIONS_APPROVE,
            "system.device_authorizations.approve",
        ),
        (
            ACTION_DEVICE_AUTHORIZATIONS_DENY,
            "system.device_authorizations.deny",
        ),
        (
            ACTION_DEVICE_AUTHORIZATIONS_REDEEM,
            "system.device_authorizations.redeem",
        ),
        (
            ACTION_REGISTERED_DEVICES_UPDATE,
            "system.registered_devices.update",
        ),
        (
            ACTION_DEPLOYMENT_JOBS_CREATE,
            "system.deployment_jobs.create",
        ),
        (ACTION_DEV_SESSIONS_CREATE, "dev.sessions.create"),
        (ACTION_DEV_SESSIONS_STOP, "dev.sessions.stop"),
        (
            ACTION_DEV_OS_ACTIONS_CREATE,
            "dev.sessions.os_actions.create",
        ),
        (ACTION_DEV_BUILDS_CREATE, "dev.sessions.builds.create"),
        (ACTION_DEV_BUILDS_CANCEL, "dev.sessions.builds.cancel"),
        (ACTION_DEV_ARTIFACTS_CREATE, "dev.sessions.artifacts.create"),
        (ACTION_DEV_BUNDLES_CREATE, "dev.sessions.bundles.create"),
        (ACTION_DEV_BUNDLES_CAPTURE, "dev.sessions.bundles.capture"),
        (
            ACTION_DEV_CORE_BOOTSTRAPS_CREATE,
            "dev.sessions.core_bootstraps.create",
        ),
        (ACTION_STORE_RECOVER, "console.store.recover"),
        (ACTION_DEV_RUNS_CREATE, "dev.sessions.runs.create"),
        (ACTION_DEV_RUNS_CANCEL, "dev.sessions.runs.cancel"),
        (ACTION_DEV_SESSIONS_RESET, "dev.sessions.reset"),
        (ACTION_DEV_SESSIONS_RESEED, "dev.sessions.reseed"),
        (ACTION_DEV_FAULTS_CREATE, "dev.sessions.faults.create"),
        (ACTION_DEV_FAULTS_REMOVE, "dev.sessions.faults.remove"),
        (
            trust::AUDIT_TRUST_CHANGED_ACTION.into(),
            "console.trust.update",
        ),
        (
            groups::AUDIT_DEVICE_GROUP_CHANGED_ACTION,
            "console.device_groups.change",
        ),
        (
            sources::AUDIT_SOURCE_CHANGED_ACTION,
            "console.package_sources.change",
        ),
        (
            cache_evict::AUDIT_PACKAGE_EVICTED_ACTION.into(),
            "console.package_cache.evict",
        ),
    ]
}
/// SEAM-18 §3.7 refusal folding: one record per key per window ...
pub(crate) const FOLD_WINDOW_MS: u64 = 60_000;
/// ... and at most this many source keys with records of their own, then one overflow key: per kind at most
/// `FOLD_KEYS + 1` refused sign-in records per window, however many sources an unauthenticated caller rotates through
/// (the XO's cap on #1254 review M1, 8 November 2026).
pub(crate) const FOLD_KEYS: usize = 32;
/// The global ceiling: once the store holds this many refused sign-in records (`mgt.session.login_failed` and
/// `_login_throttled`), no more are written (each skipped one is logged with its count), so refusals cannot grow the
/// store past it. Sign-in answers, the throttle and every other record are unaffected.
///
/// Past it (the XO's ruling on #1259): no per-source records, but each kind's one overflow record per window is still
/// written with the folded count, so at most two records a minute and the audit never goes blind; the first time it
/// trips, one durable `tel.audit.refusal_ceiling_reached` record says so.
pub(crate) const REFUSAL_CEILING: u64 = 10_000;
/// The source's `service`.
const SERVICE: &str = "console";
/// The administrator's realm name in the actor.
const REALM: &str = "console";

/// Who acted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Who {
    /// The console administrator `principal` in `session`.
    Admin {
        principal: [u8; 16],
        session: Option<[u8; 16]>,
    },
    /// Nothing verified.
    Anonymous,
    /// The console itself (a session's expiry).
    System,
}

/// What the event concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum What {
    /// A console session.
    Session([u8; 16]),
    /// An enrollment grant (none when the presented grant is unknown), and the card it concerns when one is known.
    Grant {
        grant: Option<[u8; 16]>,
        node: Option<[u8; 16]>,
    },
    /// A registered card and the binding the console learned from its HELLO, if any.
    Device {
        node: [u8; 16],
        binding: Option<[u8; 16]>,
    },
    /// A device group (its `DeviceGroupId`).
    DeviceGroup([u8; 16]),
    /// A package source (its `PackageSourceId`; WP-D3-29 task 2).
    PackageSource([u8; 16]),
    /// The console itself (a refused sign-in names no account).
    Console,
    /// A console administrator's password credential (its `CredentialId`).
    Credential([u8; 16]),
    /// A PDK development session (its `DevSessionId`; WP-D1-01 T6b).
    DevSession([u8; 16]),
    /// A console administrator (its `PrincipalId`; WP-D1-01 T3).
    Administrator([u8; 16]),
}

/// One event to record.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Draft {
    pub(crate) kind: u32,
    pub(crate) action: u32,
    pub(crate) who: Who,
    pub(crate) what: What,
    /// `None` succeeded; `Some(code)` denied with that registered code.
    pub(crate) refused: Option<ErrorCode>,
    pub(crate) details: Option<Details>,
}

/// One `AuditEventId`: the kind's generate path over the OS CSPRNG (the one place the console draws it).
fn draw_event_id() -> Option<[u8; 16]> {
    AuditEventId::generate(&mut entropy())
        .ok()
        .map(|id| *id.as_bytes())
}

fn system() -> TelemetryScope {
    TelemetryScope {
        kind: proto::ScopeKind::System as i32,
        ..Default::default()
    }
}

fn node_scope(node: [u8; 16]) -> TelemetryScope {
    TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    }
}

/// The event `d` by console `console_id` at `occurred_unix_ns`, unencoded.
pub(crate) fn event(
    event_id: [u8; 16],
    console_id: [u8; 16],
    occurred_unix_ns: i64,
    d: &Draft,
) -> Option<AuditEvent> {
    let actor = match d.who {
        Who::Admin { principal, session } => ActorForm::Principal(proto::PrincipalActor {
            principal_id: principal.to_vec(),
            realm: REALM.into(),
            session_id: session.map(|s| s.to_vec()).unwrap_or_default(),
            ..Default::default()
        }),
        Who::Anonymous => ActorForm::Anonymous(proto::AnonymousActor {}),
        Who::System => ActorForm::System(proto::SystemActor {
            service: SERVICE.into(),
        }),
    };
    let target = match d.what {
        What::Session(s) => proto::AuditTarget {
            scope: Some(system()),
            resource_kind: "console_session".into(),
            resource_id: s.to_vec(),
        },
        What::Grant { grant, node } => proto::AuditTarget {
            scope: Some(node.map_or_else(system, node_scope)),
            resource_kind: "enrollment_grant".into(),
            resource_id: grant.map(|g| g.to_vec()).unwrap_or_default(),
        },
        What::Device { node, binding } => proto::AuditTarget {
            scope: Some(node_scope(node)),
            resource_kind: "registered_device".into(),
            resource_id: binding.map(|b| b.to_vec()).unwrap_or_default(),
        },
        What::DeviceGroup(gp) => proto::AuditTarget {
            scope: Some(system()),
            resource_kind: "console_device_group".into(),
            resource_id: gp.to_vec(),
        },
        What::PackageSource(po) => proto::AuditTarget {
            scope: Some(system()),
            resource_kind: "package_source".into(),
            resource_id: po.to_vec(),
        },
        What::Credential(c) => proto::AuditTarget {
            scope: Some(system()),
            resource_kind: "console_credential".into(),
            resource_id: c.to_vec(),
        },
        What::Administrator(p) => proto::AuditTarget {
            scope: Some(system()),
            resource_kind: "console_administrator".into(),
            resource_id: p.to_vec(),
        },
        What::DevSession(ds) => proto::AuditTarget {
            scope: Some(system()),
            resource_kind: "development_session".into(),
            resource_id: ds.to_vec(),
        },
        What::Console => proto::AuditTarget {
            scope: Some(system()),
            ..Default::default()
        },
    };
    let outcome = match d.refused {
        None => Outcome::Succeeded(proto::Succeeded {}),
        Some(code) => Outcome::Denied(proto::Denied {
            reason: registry::lookup(code)?.name().into(),
        }),
    };
    Some(AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: d.kind,
        stream: Some(proto::AuditStreamRef {
            scope: Some(system()),
            stream_kind: proto::StreamKind::C1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: Vec::new(),
                service: SERVICE.into(),
                boot_epoch: 0,
                console_id: console_id.to_vec(),
            })),
        }),
        actor: Some(proto::Actor { actor: Some(actor) }),
        target: Some(target),
        action: d.action,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: d
            .details
            .clone()
            .map(|x| proto::AuditDetails { details: Some(x) }),
        // SEAM-20 INV-ERR-13: the request this batch answers, so an unknown outcome reconciles by request ID
        request_id: current()
            .map(|s| s.request_id.as_bytes().to_vec())
            .unwrap_or_default(),
        ..Default::default()
    })
}

/// The C1 record of `d`, next in `e`'s chain: a fresh event ID, the encoded (checked) event, the next index and link.
/// `ERR_INTERNAL` when the draw or the encode fails: the caller writes nothing.
pub(crate) fn record(
    e: &Enrollment,
    console_id: [u8; 16],
    now_ms: u64,
    d: &Draft,
) -> Result<Rec, ErrorCode> {
    records(e, console_id, now_ms, std::slice::from_ref(d))?
        .pop()
        .ok_or(err::ERR_INTERNAL)
}

/// The C1 records of `drafts` for one batch, chained after `e`'s last record and to each other (each a fresh event ID).
/// `ERR_INTERNAL` when any draw or encode fails: the caller writes none of them.
pub(crate) fn records(
    e: &Enrollment,
    console_id: [u8; 16],
    now_ms: u64,
    drafts: &[Draft],
) -> Result<Vec<Rec>, ErrorCode> {
    chain(e, console_id, now_ms, drafts, None)
}

/// The C1 record of `d` (as [`record`]) for an operation that ran and failed with `code`: outcome `Failed` with that
/// registered code's name, never `Succeeded` (S2.13: a bundle settled `failed`).
pub(crate) fn record_failed(
    e: &Enrollment,
    console_id: [u8; 16],
    now_ms: u64,
    d: &Draft,
    code: ErrorCode,
) -> Result<Rec, ErrorCode> {
    chain(e, console_id, now_ms, std::slice::from_ref(d), Some(code))?
        .pop()
        .ok_or(err::ERR_INTERNAL)
}

/// [`records`], each event's outcome `Failed` with `failed`'s name when given.
fn chain(
    e: &Enrollment,
    console_id: [u8; 16],
    now_ms: u64,
    drafts: &[Draft],
    failed: Option<ErrorCode>,
) -> Result<Vec<Rec>, ErrorCode> {
    let occurred =
        i64::try_from(now_ms.saturating_mul(1_000_000)).map_err(|_| err::ERR_INTERNAL)?;
    let (mut index, mut prev) = e.c1_next();
    let mut out = Vec::with_capacity(drafts.len());
    for d in drafts {
        let event_id = draw_event_id().ok_or(err::ERR_INTERNAL)?;
        let mut ev = event(event_id, console_id, occurred.max(1), d).ok_or(err::ERR_INTERNAL)?;
        if let Some(code) = failed {
            let name = registry::lookup(code).ok_or(err::ERR_INTERNAL)?.name();
            ev.outcome = Some(proto::AuditOutcome {
                outcome: Some(Outcome::Failed(proto::Failed {
                    error_code: name.into(),
                })),
            });
        }
        let r = C1Record {
            index,
            prev,
            event: encode(&ev).map_err(|_| err::ERR_INTERNAL)?,
        };
        prev = r.digest();
        index = index.checked_add(1).ok_or(err::ERR_INTERNAL)?;
        out.push(Rec::C1(r));
    }
    Ok(out)
}

/// The `mgt.session.created` draft of console session `session` issued to `principal` (action 8).
pub(crate) fn session_created(principal: [u8; 16], session: [u8; 16]) -> Draft {
    Draft {
        kind: MGT_SESSION_CREATED,
        action: ACTION_SESSION_CREATE,
        who: Who::Admin {
            principal,
            session: Some(session),
        },
        what: What::Session(session),
        refused: None,
        details: None,
    }
}

/// The `mgt.session.revoked` draft of `principal`'s sign-out of its console session `session` (action 9).
pub(crate) fn session_revoked(principal: [u8; 16], session: [u8; 16]) -> Draft {
    Draft {
        kind: MGT_SESSION_REVOKED,
        action: ACTION_SESSION_DELETE_CURRENT,
        ..session_created(principal, session)
    }
}

/// The `mgt.credential.rotated` draft of `principal`'s own password change in `session` of its credential `credential`
/// (action 20; never the password, its hash or the PHC string: no details).
pub(crate) fn credential_rotated(
    principal: [u8; 16],
    session: [u8; 16],
    credential: [u8; 16],
) -> Draft {
    Draft {
        kind: MGT_CREDENTIAL_ROTATED,
        action: ACTION_LOGIN_CREDENTIALS_CHANGE,
        who: Who::Admin {
            principal,
            session: Some(session),
        },
        what: What::Credential(credential),
        refused: None,
        details: None,
    }
}

/// The `mgt.session.expired` draft of console session `session`: by the console itself (actor system), action 19.
pub(crate) fn session_expired(session: [u8; 16]) -> Draft {
    Draft {
        kind: MGT_SESSION_EXPIRED,
        action: ACTION_SESSION_EXPIRE,
        who: Who::System,
        what: What::Session(session),
        refused: None,
        details: None,
    }
}

/// The `tel.audit.refusal_ceiling_reached` draft of `ceiling`: by the console itself, on the sign-in operation (action
/// 8), details the ceiling in force (nv-stx3's ruling).
pub(crate) fn refusal_ceiling_reached(ceiling: u64) -> Draft {
    Draft {
        kind: TEL_AUDIT_REFUSAL_CEILING_REACHED,
        action: ACTION_SESSION_CREATE,
        who: Who::System,
        what: What::Console,
        refused: None,
        details: Some(Details::TelAuditRefusalCeilingReached(
            proto::TelAuditRefusalCeilingReached { ceiling },
        )),
    }
}

/// The actor of a request made in the console administrator's `session`.
pub(crate) fn admin(session: &nv_stx_auth::session::VerifiedSession) -> Who {
    Who::Admin {
        principal: *session.principal_id.as_bytes(),
        session: Some(*session.session_id.as_bytes()),
    }
}

/// The `con.dev_session.operation` draft (one kind for SEAM-17 audit codes 63-69, 71, 72, 89, 90 and 145) of development
/// session `ds` by `who`: `action` the route's audit code, `op` its operation (1 stop, 2 os_action, 3 build, 4
/// build_cancel, 5 artifact, 6 bundle, 7 core_bootstrap, 8 run, 9 run_cancel, 10 workspace_reset, 11
/// workspace_reseed), the record's `seq` when it has one and the artifact digest it names, if any. Target the session;
/// never a unit name, package, label, path or payload.
pub(crate) fn dev_operation(
    who: Who,
    ds: [u8; 16],
    action: u32,
    op: u32,
    seq: Option<u32>,
    digest: Option<[u8; 32]>,
) -> Draft {
    Draft {
        kind: CON_DEV_SESSION_OPERATION,
        action,
        who,
        what: What::DevSession(ds),
        refused: None,
        details: Some(Details::ConDevSessionOperation(
            proto::ConDevSessionOperation {
                session_id: ds.to_vec(),
                op,
                seq: seq.map(u64::from),
                digest: digest.map(|d| d.to_vec()).unwrap_or_default(),
            },
        )),
    }
}

/// The `con.dev_session.fault` draft (S2.13 WP-D1-13, condition (4)) of development session `ds` by `who`: op 1 an arm
/// relayed to the card (`action` 91), op 2 a disarm (92), the fault's `seq`, its failpoint name and the target card.
/// Never the action, trigger or any payload. Written in the batch that records the request, before the relay.
pub(crate) fn dev_fault(
    who: Who,
    ds: [u8; 16],
    op: u32,
    seq: u32,
    failpoint: &str,
    node: [u8; 16],
) -> Draft {
    Draft {
        kind: CON_DEV_SESSION_FAULT,
        action: if op == 1 {
            ACTION_DEV_FAULTS_CREATE
        } else {
            ACTION_DEV_FAULTS_REMOVE
        },
        who,
        what: What::DevSession(ds),
        refused: None,
        details: Some(Details::ConDevSessionFault(proto::ConDevSessionFault {
            session_id: ds.to_vec(),
            op,
            seq: u64::from(seq),
            failpoint: failpoint.to_owned(),
            node_id: node.to_vec(),
        })),
    }
}

/// The `con.store.recovered` draft (action 70, by the console itself, target the console): the store replayed under
/// the poison marker of boot `poisoned` in boot `current`, the last C1 index replayed `chain_index` (0 when none).
pub(crate) fn store_recovered(poisoned: [u8; 16], current: [u8; 16], chain_index: u64) -> Draft {
    Draft {
        kind: CON_STORE_RECOVERED,
        action: ACTION_STORE_RECOVER,
        who: Who::System,
        what: What::Console,
        refused: None,
        details: Some(Details::ConStoreRecovered(proto::ConStoreRecovered {
            poisoned_boot_id: poisoned.to_vec(),
            current_boot_id: current.to_vec(),
            chain_index,
        })),
    }
}

/// Why a sign-in was refused: the kind it records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginRefusal {
    /// `AUZ_LOGIN_FAILED`: an unknown name or a wrong password, never told apart.
    Failed,
    /// `AUZ_RATE_LIMITED`: the login-attempt throttle (SEAM-14 §3.5.1).
    Throttled,
}

/// Which password verification was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verifying {
    /// A sign-in (`POST /v1/auth/sessions`, action 8): nothing verified, so the actor is anonymous.
    SignIn,
    /// The current password of an own password change (`POST /v1/me/login-credentials`, action 20; C1c follow-up,
    /// the XO's order of 8 November 2026): a credential-guessing signal from a live session, which is the actor.
    CredentialChange {
        principal: [u8; 16],
        session: [u8; 16],
    },
}

/// The refused verification draft `r` of `what` from `source_key`, carrying `suppressed` folded refusals: the
/// `mgt.session.login_failed` / `_login_throttled` kinds (the check is a login verification through the same throttle),
/// target the console (system scope), denied with the code, details `MgtLoginRefused` naming the operation, origin
/// `http_console`. Never the login name or a secret.
pub(crate) fn refused(
    r: LoginRefusal,
    what: Verifying,
    source_key: &[u8],
    suppressed: u32,
) -> Draft {
    let (operation, action, who) = match what {
        Verifying::SignIn => (
            "auth.sessions.create",
            ACTION_SESSION_CREATE,
            Who::Anonymous,
        ),
        Verifying::CredentialChange { principal, session } => (
            "me.login_credentials.change",
            ACTION_LOGIN_CREDENTIALS_CHANGE,
            Who::Admin {
                principal,
                session: Some(session),
            },
        ),
    };
    let m = proto::MgtLoginRefused {
        common: Some(proto::MgtCommon {
            origin: proto::MgtOrigin::HttpConsole as i32,
            operation_name: operation.into(),
            route_registry_version: 1,
            accepted_async: false,
        }),
        source_key: source_key.to_vec(),
        suppressed,
        // the console's own api, not an agent listener: no authority (S1.18 names agent.mgmt and agent.mgmt.cluster)
        authority: None,
    };
    let (kind, code, details) = match r {
        LoginRefusal::Failed => (
            MGT_SESSION_LOGIN_FAILED,
            auz::AUZ_LOGIN_FAILED,
            Details::MgtSessionLoginFailed(m),
        ),
        LoginRefusal::Throttled => (
            MGT_SESSION_LOGIN_THROTTLED,
            auz::AUZ_RATE_LIMITED,
            Details::MgtSessionLoginThrottled(m),
        ),
    };
    Draft {
        kind,
        action,
        who,
        what: What::Console,
        refused: Some(code),
        details: Some(details),
    }
}

/// One key's window: its start and the refusals folded after the first.
#[derive(Debug, Clone, Copy)]
struct Window {
    start_ms: u64,
    folded: u32,
}

/// A refused sign-in fold (SEAM-18 §3.7, as the agent's `RefusalFold`): per source key at most one record per
/// [`FOLD_WINDOW_MS`]; at most [`FOLD_KEYS`] keys, then one overflow key, so a guesser buys at most `FOLD_KEYS + 1`
/// appends per kind per window. The console has one realm, so the key is the source.
#[derive(Debug, Default)]
pub(crate) struct RefusalFold {
    keys: HashMap<Vec<u8>, Window>,
    spill: Option<Window>,
}

impl RefusalFold {
    /// Notes a refusal from `source` at `now_ms` (monotonic): `Some((suppressed, overflow))` when it opens a window, so
    /// a record is written carrying the earlier window's folded count (`overflow` when that window is the overflow
    /// key's); `None` when it folds into the open window. `overflow_only` (past the ceiling) folds every source into
    /// the overflow key.
    pub(crate) fn note(
        &mut self,
        source: &[u8],
        now_ms: u64,
        overflow_only: bool,
    ) -> Option<(u32, bool)> {
        let fresh = Window {
            start_ms: now_ms,
            folded: 0,
        };
        if overflow_only {
            let Some(w) = self.spill.as_mut() else {
                self.spill = Some(fresh);
                return Some((0, true));
            };
            return Self::open_or_fold(w, fresh, now_ms).map(|s| (s, true));
        }
        if !self.keys.contains_key(source) && self.keys.len() >= FOLD_KEYS {
            // a closed window with nothing folded holds nothing to lose: its place is free
            self.keys
                .retain(|_, w| w.folded > 0 || now_ms.saturating_sub(w.start_ms) < FOLD_WINDOW_MS);
        }
        let (w, overflow) = if let Some(w) = self.keys.get_mut(source) {
            (w, false)
        } else if self.keys.len() < FOLD_KEYS {
            self.keys.insert(source.to_vec(), fresh);
            return Some((0, false));
        } else if let Some(w) = self.spill.as_mut() {
            (w, true)
        } else {
            self.spill = Some(fresh);
            return Some((0, true));
        };
        Self::open_or_fold(w, fresh, now_ms).map(|s| (s, overflow))
    }

    /// `w` at `now_ms`: a closed window reopens (its folded count returned), an open one folds this refusal.
    fn open_or_fold(w: &mut Window, fresh: Window, now_ms: u64) -> Option<u32> {
        if now_ms.saturating_sub(w.start_ms) >= FOLD_WINDOW_MS {
            let suppressed = w.folded;
            *w = fresh;
            Some(suppressed)
        } else {
            w.folded = w.folded.saturating_add(1);
            None
        }
    }

    /// A record that opened `source`'s window (the overflow key's when `overflow`) was not written: its count (and
    /// itself) carry into the next record.
    pub(crate) fn unwritten(&mut self, source: &[u8], suppressed: u32, overflow: bool) {
        let w = if overflow {
            self.spill.as_mut()
        } else {
            self.keys.get_mut(source)
        };
        if let Some(w) = w {
            w.folded = w.folded.saturating_add(suppressed).saturating_add(1);
        }
    }
}
