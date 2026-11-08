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
//! - `POST /dev/v1/sessions/{ds}/builds`, `GET …/builds`, `GET …/builds/{seq}`, `POST …/builds/{seq}/cancel`
//!   (console session): SEAM-17 §3.18.5's `D/builds` create/list/detail/cancel. A build is keyed by (`ds`, `seq`)
//!   and carries its produced `artifact_digest` once it has one (SEAM-23 names artifacts by digest only). The create
//!   records a `requested` build of one package and profile, durable before the 201; the off-card runner (WP-D1-05,
//!   `cargo xtask dist`) moves it on. Cancel turns `requested` or `running` into `cancelled` (a repeat answers the
//!   same record); a succeeded or failed build is `ERR_OPERATION_NOT_CANCELLABLE`.
//! - `POST /dev/v1/sessions/{ds}/artifacts`, `GET …/artifacts`, `GET …/artifacts/{artifact_digest}` (console session):
//!   `D/artifacts`, keyed by the package digest (`sha256:<hex>`, the `ArtifactDigest` text form), with the source, target, ABI and symbol identities (WP-D1-05 task 4).
//!   A record naming a `build_seq` fills that build's empty `artifact_digest` in the same batch (another digest there
//!   is `ERR_REVISION_CONFLICT`); a repeated digest answers the first record (200, nothing written).
//!
//! - `POST /dev/v1/sessions/{ds}/bundles`, `GET …/bundles`, `GET …/bundles/{seq}` (console session): `D/bundles`
//!   create/list/detail (SEAM-17 §3.18.5-§3.18.6). A bundle names a subset of the session's cards (default all) and
//!   of its recorded artifacts, is labelled `crash_consistent` (no real quiescing yet, so never `consistent`) and stays
//!   `requested` until the channel's `dev.bundles.capture` exists; restore and export come with the capture.
//! - `POST /dev/v1/sessions/{ds}/core-bootstraps`, `GET …/core-bootstraps`, `GET …/core-bootstraps/{seq}` (console
//!   session): the `nv-stx-plugin core bootstrap` records of SEAM-23 §3.20 ("Bootstrap record"): the target's SSH host
//!   key fingerprint, the account, the installed core package (one of the session's recorded artifacts), how it was
//!   verified and the trust anchors used, keyed by (`ds`, `seq`), durable before the 201 and never replaced. A record
//!   is SSH activity in the session only: it never creates or changes a binding or a registered device and is never
//!   enrollment, and it never holds an SSH credential (the request takes only these fields, so a key, password or
//!   token field is refused before anything is written). Needs the session's `core_bootstraps` operation. The
//!   readiness projection's "core installed" state is a later slice.
//! - `POST /dev/v1/sessions/{ds}/runs`, `GET …/runs`, `GET …/runs/{seq}`, `POST …/runs/{seq}/cancel` (console
//!   session): SEAM-17 §3.18.5's `D/runs` submit/list/detail/cancel (WP-D1-09). A run is keyed by (`ds`, `seq`) as a
//!   build is. The submit records a `requested` run of one `<code>/<scenario>` with its seed, its cards (a subset of
//!   the session's, default all; another card is `CON_TARGET_MISMATCH`), its heartbeat source and timeout (WP-D1-09
//!   task 8; default 15 s, at most 1800 s) and its run cap (default 600 s, at most 1800 s: D2, no run over 30 minutes
//!   on fsp01), durable before the 201 and with no outcome. Nothing runs here: the runner (`nv-stx-scenarios`) is a
//!   later slice, and no route sets an outcome. Cancel turns `requested` or `running` into `cancelled` (a repeat
//!   answers the same record); a finished run is `ERR_OPERATION_NOT_CANCELLABLE`. Needs the session's `runs`
//!   operation.
//! - `POST /dev/v1/sessions/{ds}/faults`, `GET …/faults`, `GET …/faults/{seq}`, `DELETE …/faults/{seq}` (console
//!   session): per SEAM-17 §3.18.5 `D/faults` create/list/detail/remove, with the fault fields of §3.18.6 (WP-D1-11).
//!   A fault is keyed by (`ds`, `seq`) as a run is. The create records a `requested` fault: its failpoint (the form
//!   only, see [`valid_failpoint`]), its target (a card the session pinned, else `CON_TARGET_MISMATCH`, a service and
//!   an optional instance), its action, trigger, lifetime (at most 1 h) and cleanup (default `auto`), durable before
//!   the 201. Nothing is armed and no route reaches the card: arming (`dev.faults.arm` over the channel) is a later
//!   slice. Remove turns `requested` into `removed` (a repeat answers the same record and writes nothing). Needs the
//!   session's `faults` operation. These are PDK console routes only, outside production administration (per
//!   SEAM-17 §3.18.6).
//!
//! Operations (SEAM-17 §3.18.5 "permitted_operations"): creating a build needs `builds`, recording an artifact needs
//! `artifacts`, submitting a run needs `runs` and creating a fault needs `faults` in the session's list (else
//! `CON_ACTION_NOT_DELEGATED`); every write needs a live session.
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
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{DevSessionId, NodeId};
use serde::{Deserialize, Serialize};

use super::enroll::{Items, json, now_ms, parse, store_answer, valid_action};
use super::{Answer, Console, entropy};
use crate::store::{
    BootstrapVerification, BuildProfile, BuildState, BundleState, CoreBootstrap, DevArtifact,
    DevBuild, DevBundle, DevFault, DevRun, DevSession, DevSessionState, Enrollment, FaultAction,
    FaultAfter, FaultBudget, FaultCleanup, FaultDelay, FaultError, FaultLifetime, FaultNth,
    FaultProbability, FaultReorder, FaultState, FaultTarget, FaultTrigger, HeartbeatSource,
    OsAction, OsActionKind, ROLE_PDK, Rec, RunHeartbeat, RunOutcome, RunState,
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
/// The permitted-operation names of `D/builds` and `D/artifacts` (interim names, the SEAM-17 §3.18.5 family rows).
const OP_BUILDS: &str = "builds";
const OP_ARTIFACTS: &str = "artifacts";
const OP_BUNDLES: &str = "bundles";
const OP_CORE_BOOTSTRAPS: &str = "core_bootstraps";
const OP_RUNS: &str = "runs";
/// Runs per session.
const MAX_RUNS: usize = 256;
/// A run's heartbeat timeout (WP-D1-09 task 8: M0's 15 s default) and run cap (D2: a 10-minute default), and the
/// bound both share (D2: no run over 30 minutes on fsp01), in seconds.
const DEFAULT_HEARTBEAT_TIMEOUT_S: u32 = 15;
const DEFAULT_RUN_CAP_S: u32 = 600;
const RUN_SECONDS: std::ops::RangeInclusive<u32> = 1..=1800;
/// A scenario path's length.
const MAX_SCENARIO_LEN: usize = 128;
const OP_FAULTS: &str = "faults";
/// Faults per session.
const MAX_FAULTS: usize = 256;
/// A failpoint name's length, and the length of each of its three parts.
const MAX_FAILPOINT_LEN: usize = 128;
const MAX_FAILPOINT_PART_LEN: usize = 64;
/// The length of a target's `service` and `instance`, an `error` code and an `exhaust_budget` resource.
const MAX_FAULT_NAME_LEN: usize = 64;
/// A fault's bounds: `delay` ms, `reorder` window, `nth` n, `after` ms, `lifetime.max_hits` and `lifetime.expires_ms`
/// (per SEAM-17 §3.18.6, a lifetime is "≤ 1 h").
const FAULT_DELAY_MS: std::ops::RangeInclusive<u32> = 1..=60_000;
const FAULT_REORDER_WINDOW: std::ops::RangeInclusive<u32> = 1..=1024;
const FAULT_NTH: std::ops::RangeInclusive<u32> = 1..=1_000_000;
const FAULT_AFTER_MS: std::ops::RangeInclusive<u32> = 1..=3_600_000;
const FAULT_MAX_HITS: std::ops::RangeInclusive<u32> = 1..=1_000_000;
const FAULT_EXPIRES_MS: std::ops::RangeInclusive<u32> = 1..=3_600_000;
/// The most fraction digits a `probability` `p` may carry.
const MAX_P_FRACTION_DIGITS: usize = 6;
/// Core bootstrap records per session, and trust anchors per record.
const MAX_CORE_BOOTSTRAPS: usize = 256;
const MAX_TRUST_ANCHORS: usize = 8;
/// Bundles per session.
const MAX_BUNDLES: usize = 64;
/// Artifacts per session.
const MAX_ARTIFACTS: usize = 256;
/// Builds per session.
const MAX_BUILDS: usize = 256;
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

/// Whether the session's `permitted_operations` lists `op`.
fn permits(x: &DevSession, op: &str) -> bool {
    x.permitted_operations.iter().any(|o| o == op)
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
                if !d.delegates(DEV_GROUP) {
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

/// The session a `/dev/v1/sessions/{ds}…` target names (the segment after the collection, up to the next `/` or
/// `?`), or `None` for the collection itself and anything else.
pub(crate) fn session_of(target: &str) -> Option<&str> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    rest.get(..rest.find(['/', '?']).unwrap_or(rest.len()))
}

/// The owner rule of every `D/…` route (WP-D1-04; XO, 8 November 2026; nv-stx3's T6b ruling for `D/start`): whether
/// the session `ds` exists and `caller` created it. The router answers anything else with the concealed 404 before
/// any handler runs, so another principal's session is indistinguishable from none and nothing is written.
///
/// # Errors
/// The store's lock is poisoned.
pub(crate) fn owned_by(
    console: &Console,
    ds: &str,
    caller: &VerifiedSession,
) -> Result<bool, nv_stx_auth::local::StoreError> {
    let caller = caller.principal_id.to_text();
    console
        .store
        .read(|e| e.session(ds).is_some_and(|x| x.created_by == caller))
}

/// `GET /dev/v1/sessions`: the caller's own sessions only.
pub(crate) fn list(session: &VerifiedSession, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let caller = session.principal_id.to_text();
    match console.store.read(|e| {
        e.sessions
            .iter()
            .filter(|x| x.created_by == caller)
            .map(view)
            .collect::<Vec<_>>()
    }) {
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

/// The `D/stop` suffix.
pub(crate) const STOP_SUFFIX: &str = "/stop";

/// `POST /dev/v1/sessions/{ds}/stop` (WP-D1-04 task 2; SEAM-17 §3.18.5 session lifecycle): the session's creator ends
/// it. `created`, `active` or `stopping` becomes `stopped`, the session's `requested` or `running` builds and runs
/// are cancelled and its `requested` faults removed in the same store batch; a stopped or invalidated session is
/// answered unchanged with nothing written.
/// Another principal's session, or none, is the concealed 404 (the owner rule of `D/start`, nv-stx3's T6b ruling). A
/// stopped session takes no new work: every `D/…` write already requires a live session.
pub(crate) async fn stop(ds: &str, session: &VerifiedSession, console: &Arc<Console>) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let (c, ds, now) = (Arc::clone(console), ds.to_owned(), now_ms());
    let caller = session.principal_id.to_text();
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| x.created_by == caller) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            match x.state {
                DevSessionState::Stopped | DevSessionState::Invalidated => {
                    Ok((Vec::new(), (view(x), 0, 0, 0)))
                }
                DevSessionState::Created | DevSessionState::Active | DevSessionState::Stopping => {
                    let stopped = DevSession {
                        state: DevSessionState::Stopped,
                        ..x.clone()
                    };
                    let mut recs: Vec<Rec> = e
                        .builds
                        .iter()
                        .filter(|b| {
                            b.session == ds
                                && matches!(b.state, BuildState::Requested | BuildState::Running)
                        })
                        .map(|b| {
                            Rec::Build(DevBuild {
                                state: BuildState::Cancelled,
                                finished_unix_ms: Some(now),
                                ..b.clone()
                            })
                        })
                        .collect();
                    let cancelled = recs.len();
                    // WP-D1-09: its pending runs end with it, in the same batch
                    recs.extend(
                        e.runs
                            .iter()
                            .filter(|r| {
                                r.session == ds
                                    && matches!(r.state, RunState::Requested | RunState::Running)
                            })
                            .map(|r| {
                                Rec::Run(DevRun {
                                    state: RunState::Cancelled,
                                    finished_unix_ms: Some(now),
                                    ..r.clone()
                                })
                            }),
                    );
                    let cancelled_runs = recs.len() - cancelled;
                    // WP-D1-11: its requested faults are removed with it, in the same batch (per SEAM-17 §3.18.6,
                    // "disarmed on session stop", whatever their `cleanup`)
                    recs.extend(
                        e.faults
                            .iter()
                            .filter(|f| f.session == ds && f.state == FaultState::Requested)
                            .map(|f| {
                                Rec::Fault(DevFault {
                                    state: FaultState::Removed,
                                    removed_unix_ms: Some(now),
                                    ..f.clone()
                                })
                            }),
                    );
                    let removed_faults = recs.len() - cancelled - cancelled_runs;
                    let answer = (view(&stopped), cancelled, cancelled_runs, removed_faults);
                    recs.insert(0, Rec::Session(stopped));
                    Ok((recs, answer))
                }
            }
        })
    })
    .await;
    match done {
        Ok(Ok((v, cancelled, cancelled_runs, removed_faults))) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.cancelled_builds = cancelled,
                f.cancelled_runs = cancelled_runs,
                f.removed_faults = removed_faults,
                f.principal_id = %session.principal_id.to_text(),
                "console: development session stopped"
            );
            json(200, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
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

/// A `D/builds` path under `/dev/v1/sessions/{ds}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BuildPath<'a> {
    /// `…/builds`.
    Collection(&'a str),
    /// `…/builds/{seq}`.
    Item(&'a str, u32),
    /// `…/builds/{seq}/cancel`.
    Cancel(&'a str, u32),
}

/// `seq`: 1-10 ASCII digits without a leading zero.
fn seq(s: &str) -> Option<u32> {
    (!s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0'))
        .then(|| s.parse().ok())
        .flatten()
}

/// Parses a `D/builds` target, or `None`.
pub(crate) fn build_path(target: &str) -> Option<BuildPath<'_>> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/builds")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some(BuildPath::Collection(ds)),
        r => {
            let r = r.strip_prefix('/')?;
            match r.split_once('/') {
                None => seq(r).map(|n| BuildPath::Item(ds, n)),
                Some((n, "cancel")) => seq(n).map(|n| BuildPath::Cancel(ds, n)),
                Some(_) => None,
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildRequest {
    package: String,
    profile: BuildProfile,
}

#[derive(Debug, Serialize)]
struct BuildView {
    session_id: String,
    seq: u32,
    package: String,
    profile: BuildProfile,
    state: BuildState,
    artifact_digest: Option<String>,
    created_at: Option<Rfc3339Millis>,
    finished_at: Option<Rfc3339Millis>,
}

fn build_view(x: &DevBuild) -> BuildView {
    BuildView {
        session_id: x.session.clone(),
        seq: x.seq,
        package: x.package.clone(),
        profile: x.profile,
        state: x.state,
        artifact_digest: x.artifact_digest.clone(),
        created_at: Rfc3339Millis::from_unix_millis(x.created_unix_ms),
        finished_at: x.finished_unix_ms.and_then(Rfc3339Millis::from_unix_millis),
    }
}

/// A Cargo package name: 1-64 bytes of `[A-Za-z0-9_-]`, starting with a letter.
fn valid_package(p: &str) -> bool {
    (1..=64).contains(&p.len())
        && p.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// `POST /dev/v1/sessions/{ds}/builds`.
pub(crate) async fn create_build(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Some(req) = parse::<BuildRequest>(body).filter(|r| valid_package(&r.package)) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_BUILDS) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            let n = e.builds.iter().filter(|b| b.session == ds).count();
            if n >= MAX_BUILDS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let rec = DevBuild {
                session: ds.clone(),
                seq: u32::try_from(n + 1).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
                package: req.package,
                profile: req.profile,
                state: BuildState::Requested,
                artifact_digest: None,
                requested_by: by,
                created_unix_ms: now,
                finished_unix_ms: None,
            };
            let answer = build_view(&rec);
            Ok((vec![Rec::Build(rec)], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.principal_id = %session.principal_id.to_text(),
                "console: development build requested"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/builds`.
pub(crate) fn builds(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.session(ds).map(|_| {
            e.builds
                .iter()
                .filter(|b| b.session == ds)
                .map(build_view)
                .collect::<Vec<_>>()
        })
    }) {
        Ok(Some(items)) => json(200, &Items { items }),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/builds/{seq}`.
pub(crate) fn build(ds: &str, n: u32, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.builds
            .iter()
            .find(|b| b.session == ds && b.seq == n)
            .map(build_view)
    }) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `POST /dev/v1/sessions/{ds}/builds/{seq}/cancel`.
pub(crate) async fn cancel_build(
    ds: &str,
    n: u32,
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let (c, ds, now) = (Arc::clone(console), ds.to_owned(), now_ms());
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            if e.session(&ds).filter(|x| live(x, now)).is_none() {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            let Some(b) = e.builds.iter().find(|b| b.session == ds && b.seq == n) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            match b.state {
                BuildState::Cancelled => Ok((Vec::new(), build_view(b))),
                BuildState::Succeeded | BuildState::Failed => {
                    Err(err::ERR_OPERATION_NOT_CANCELLABLE)
                }
                BuildState::Requested | BuildState::Running => {
                    let rec = DevBuild {
                        state: BuildState::Cancelled,
                        finished_unix_ms: Some(now),
                        ..b.clone()
                    };
                    let answer = build_view(&rec);
                    Ok((vec![Rec::Build(rec)], answer))
                }
            }
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.principal_id = %session.principal_id.to_text(),
                "console: development build cancelled"
            );
            json(200, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// A `D/runs` path under `/dev/v1/sessions/{ds}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RunPath<'a> {
    /// `…/runs`.
    Collection(&'a str),
    /// `…/runs/{seq}`.
    Item(&'a str, u32),
    /// `…/runs/{seq}/cancel`.
    Cancel(&'a str, u32),
}

/// Parses a `D/runs` target, or `None`.
pub(crate) fn run_path(target: &str) -> Option<RunPath<'_>> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/runs")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some(RunPath::Collection(ds)),
        r => {
            let r = r.strip_prefix('/')?;
            match r.split_once('/') {
                None => seq(r).map(|n| RunPath::Item(ds, n)),
                Some((n, "cancel")) => seq(n).map(|n| RunPath::Cancel(ds, n)),
                Some(_) => None,
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeartbeatRequest {
    source: HeartbeatSource,
    #[serde(default)]
    timeout_s: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunRequest {
    scenario: String,
    seed: u64,
    #[serde(default)]
    cards: Option<Vec<String>>,
    heartbeat: HeartbeatRequest,
    #[serde(default)]
    run_cap_s: Option<u32>,
}

#[derive(Debug, Serialize)]
struct RunView {
    session_id: String,
    seq: u32,
    scenario: String,
    seed: u64,
    cards: Vec<String>,
    heartbeat: RunHeartbeat,
    run_cap_s: u32,
    state: RunState,
    /// Absent until the runner reports one.
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<RunOutcome>,
    submitted_at: Option<Rfc3339Millis>,
    finished_at: Option<Rfc3339Millis>,
}

fn run_view(x: &DevRun) -> RunView {
    RunView {
        session_id: x.session.clone(),
        seq: x.seq,
        scenario: x.scenario.clone(),
        seed: x.seed,
        cards: x.cards.clone(),
        heartbeat: x.heartbeat,
        run_cap_s: x.run_cap_s,
        state: x.state,
        outcome: x.outcome,
        submitted_at: Rfc3339Millis::from_unix_millis(x.submitted_unix_ms),
        finished_at: x.finished_unix_ms.and_then(Rfc3339Millis::from_unix_millis),
    }
}

/// A scenario path, `<code>/<scenario>`: 1-128 bytes of `[a-z0-9._/-]` with exactly one `/`, and neither part empty
/// nor starting with `-` or `.` (so the whole path never starts with `-`, `.` or `/`, and no part is `.` or `..`).
pub(crate) fn valid_scenario(s: &str) -> bool {
    let part = |p: &str| {
        p.bytes().next().is_some_and(|b| !matches!(b, b'-' | b'.'))
            && p.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    };
    (1..=MAX_SCENARIO_LEN).contains(&s.len())
        && s.split_once('/')
            .is_some_and(|(code, name)| part(code) && part(name))
}

impl RunRequest {
    /// The run definition this request names, the defaults filled, or `None` for a value out of its bounds. The
    /// cards are checked against the session in the store transaction.
    fn definition(&self) -> Option<(RunHeartbeat, u32, Option<Vec<String>>)> {
        let timeout_s = self
            .heartbeat
            .timeout_s
            .unwrap_or(DEFAULT_HEARTBEAT_TIMEOUT_S);
        let run_cap_s = self.run_cap_s.unwrap_or(DEFAULT_RUN_CAP_S);
        if !valid_scenario(&self.scenario)
            || !RUN_SECONDS.contains(&timeout_s)
            || !RUN_SECONDS.contains(&run_cap_s)
        {
            return None;
        }
        let cards = match &self.cards {
            None => None,
            Some(cs) => {
                if cs.is_empty() || cs.len() > MAX_CARDS {
                    return None;
                }
                let mut out: Vec<String> = Vec::with_capacity(cs.len());
                for c in cs {
                    let n = NodeId::parse_text(c).ok()?.to_text();
                    if out.contains(&n) {
                        return None;
                    }
                    out.push(n);
                }
                Some(out)
            }
        };
        Some((
            RunHeartbeat {
                source: self.heartbeat.source,
                timeout_s,
            },
            run_cap_s,
            cards,
        ))
    }
}

/// `POST /dev/v1/sessions/{ds}/runs`: records a `requested` run; nothing runs here.
pub(crate) async fn submit_run(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Some(req) = parse::<RunRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let Some((heartbeat, run_cap_s, cards)) = req.definition() else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_RUNS) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            let cards = cards.unwrap_or_else(|| x.cards.clone());
            // target confinement: only the session's cards
            if !cards.iter().all(|n| x.cards.contains(n)) {
                return Err(con::CON_TARGET_MISMATCH);
            }
            let n = e.runs.iter().filter(|r| r.session == ds).count();
            if n >= MAX_RUNS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let rec = DevRun {
                session: ds.clone(),
                seq: u32::try_from(n + 1).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
                scenario: req.scenario,
                seed: req.seed,
                cards,
                heartbeat,
                run_cap_s,
                state: RunState::Requested,
                outcome: None,
                requested_by: by,
                submitted_unix_ms: now,
                finished_unix_ms: None,
            };
            let answer = run_view(&rec);
            Ok((vec![Rec::Run(rec)], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.principal_id = %session.principal_id.to_text(),
                "console: development run requested"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/runs`.
pub(crate) fn runs(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.session(ds).map(|_| {
            e.runs
                .iter()
                .filter(|r| r.session == ds)
                .map(run_view)
                .collect::<Vec<_>>()
        })
    }) {
        Ok(Some(items)) => json(200, &Items { items }),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/runs/{seq}`.
pub(crate) fn run(ds: &str, n: u32, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.runs
            .iter()
            .find(|r| r.session == ds && r.seq == n)
            .map(run_view)
    }) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `POST /dev/v1/sessions/{ds}/runs/{seq}/cancel`.
pub(crate) async fn cancel_run(
    ds: &str,
    n: u32,
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let (c, ds, now) = (Arc::clone(console), ds.to_owned(), now_ms());
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            if e.session(&ds).filter(|x| live(x, now)).is_none() {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            let Some(r) = e.runs.iter().find(|r| r.session == ds && r.seq == n) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            match r.state {
                RunState::Cancelled => Ok((Vec::new(), run_view(r))),
                RunState::Finished => Err(err::ERR_OPERATION_NOT_CANCELLABLE),
                RunState::Requested | RunState::Running => {
                    let rec = DevRun {
                        state: RunState::Cancelled,
                        finished_unix_ms: Some(now),
                        ..r.clone()
                    };
                    let answer = run_view(&rec);
                    Ok((vec![Rec::Run(rec)], answer))
                }
            }
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.principal_id = %session.principal_id.to_text(),
                "console: development run cancelled"
            );
            json(200, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// A `D/faults` path under `/dev/v1/sessions/{ds}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FaultPath<'a> {
    /// `…/faults`.
    Collection(&'a str),
    /// `…/faults/{seq}`.
    Item(&'a str, u32),
}

/// Parses a `D/faults` target, or `None`.
pub(crate) fn fault_path(target: &str) -> Option<FaultPath<'_>> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/faults")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some(FaultPath::Collection(ds)),
        r => seq(r.strip_prefix('/')?).map(|n| FaultPath::Item(ds, n)),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FaultRequest {
    failpoint: String,
    target: FaultTarget,
    action: FaultAction,
    trigger: FaultTrigger,
    lifetime: FaultLifetime,
    #[serde(default)]
    cleanup: FaultCleanup,
}

#[derive(Debug, Serialize)]
struct FaultView {
    session_id: String,
    seq: u32,
    failpoint: String,
    target: FaultTarget,
    action: FaultAction,
    trigger: FaultTrigger,
    lifetime: FaultLifetime,
    cleanup: FaultCleanup,
    state: FaultState,
    created_at: Option<Rfc3339Millis>,
    removed_at: Option<Rfc3339Millis>,
}

fn fault_view(x: &DevFault) -> FaultView {
    FaultView {
        session_id: x.session.clone(),
        seq: x.seq,
        failpoint: x.failpoint.clone(),
        target: x.target.clone(),
        action: x.action.clone(),
        trigger: x.trigger.clone(),
        lifetime: x.lifetime,
        cleanup: x.cleanup,
        state: x.state,
        created_at: Rfc3339Millis::from_unix_millis(x.created_unix_ms),
        removed_at: x.removed_unix_ms.and_then(Rfc3339Millis::from_unix_millis),
    }
}

/// Whether `s` is 1-[`MAX_FAULT_NAME_LEN`] bytes, its first byte passes `first` and every byte passes `rest`.
fn fault_name(s: &str, first: impl Fn(u8) -> bool, rest: impl Fn(u8) -> bool) -> bool {
    (1..=MAX_FAULT_NAME_LEN).contains(&s.len())
        && s.bytes().next().is_some_and(first)
        && s.bytes().all(rest)
}

/// `[a-z0-9._-]`.
fn name_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
}

/// A failpoint name, `<domain>.<step>.<point>` (per SEAM-17 §3.18.6): three dot-separated parts, each 1-64 bytes of
/// `[a-z0-9_]` starting with a letter, 1-128 bytes in all.
///
/// The console checks the form only. Per SEAM-17 §3.18.6 a failpoint "must exist in the registry for the loaded build
/// digest", but that registry (`schemas/records/mgmt/failpoints.v1.json`) does not exist on main yet, and the loaded
/// build digest is the card's: registry membership is the card's check when `dev.faults.arm` arms the fault (a later
/// slice), so a well-formed name the build does not register is recorded here and refused there.
pub(crate) fn valid_failpoint(s: &str) -> bool {
    let part = |p: &str| {
        (1..=MAX_FAILPOINT_PART_LEN).contains(&p.len())
            && p.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let mut parts = s.split('.');
    (1..=MAX_FAILPOINT_LEN).contains(&s.len())
        && matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), Some(c), None) if part(a) && part(b) && part(c)
        )
}

/// A target's `service`: 1-64 bytes of `[a-z0-9._@-]` starting with a letter.
pub(crate) fn valid_service(s: &str) -> bool {
    fault_name(s, |b| b.is_ascii_lowercase(), |b| name_byte(b) || b == b'@')
}

/// A target's `instance`, an `exhaust_budget` resource: 1-64 bytes of `[a-z0-9._-]`.
pub(crate) fn valid_instance(s: &str) -> bool {
    fault_name(s, name_byte, name_byte)
}

/// An `error` action's code, in the form of a SEAM-20 code name: `[A-Z][A-Z0-9_]{0,63}`. The form only: whether the
/// card's build registers the code is the card's check at arming.
pub(crate) fn valid_error_code(s: &str) -> bool {
    fault_name(
        s,
        |b| b.is_ascii_uppercase(),
        |b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_',
    )
}

/// A `probability` trigger's `p`, an exact decimal string, never a float: `^(0(\.[0-9]{1,6})?|1(\.0{1,6})?)$` and
/// strictly above 0 (so `0`, `0.0` … `0.000000` are refused; `1` and `1.0` … `1.000000` are accepted).
pub(crate) fn valid_probability(p: &str) -> bool {
    let (int, frac) = match p.split_once('.') {
        None => (p, None),
        Some((i, f)) => (i, Some(f)),
    };
    let digits = |f: &str| {
        (1..=MAX_P_FRACTION_DIGITS).contains(&f.len()) && f.bytes().all(|b| b.is_ascii_digit())
    };
    match (int, frac) {
        ("0", Some(f)) => digits(f) && f.bytes().any(|b| b != b'0'),
        ("1", None) => true,
        ("1", Some(f)) => digits(f) && f.bytes().all(|b| b == b'0'),
        _ => false,
    }
}

impl FaultRequest {
    /// Whether every member is within its bounds (per SEAM-17 §3.18.6). The target card is checked against the
    /// session in the store transaction; this returns its canonical text form, or `None` for a refused request.
    fn check(&self) -> Option<String> {
        let action = match &self.action {
            FaultAction::Delay(FaultDelay { ms }) => FAULT_DELAY_MS.contains(ms),
            FaultAction::Error(FaultError { code }) => valid_error_code(code),
            FaultAction::ExhaustBudget(FaultBudget { resource }) => valid_instance(resource),
            FaultAction::Reorder(FaultReorder { window }) => FAULT_REORDER_WINDOW.contains(window),
            FaultAction::KillProcess
            | FaultAction::DropConnection
            | FaultAction::WithholdDestination
            | FaultAction::Crash => true,
        };
        let trigger = match &self.trigger {
            FaultTrigger::Always => true,
            FaultTrigger::Nth(FaultNth { n }) => FAULT_NTH.contains(n),
            FaultTrigger::Probability(FaultProbability { p, seed: _ }) => valid_probability(p),
            FaultTrigger::After(FaultAfter { ms }) => FAULT_AFTER_MS.contains(ms),
        };
        let FaultLifetime {
            max_hits,
            expires_ms,
        } = self.lifetime;
        let ok = action
            && trigger
            && valid_failpoint(&self.failpoint)
            && valid_service(&self.target.service)
            && self.target.instance.as_deref().is_none_or(valid_instance)
            && FAULT_MAX_HITS.contains(&max_hits)
            && FAULT_EXPIRES_MS.contains(&expires_ms);
        ok.then(|| NodeId::parse_text(&self.target.node_id).ok())
            .flatten()
            .map(|n| n.to_text())
    }
}

/// `POST /dev/v1/sessions/{ds}/faults`: records a `requested` fault; nothing is armed and nothing reaches the card.
pub(crate) async fn create_fault(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Some(req) = parse::<FaultRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let Some(node_id) = req.check() else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_FAULTS) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            // per SEAM-17 §3.18.6 the target "must be owned by the session": only a card it pinned
            if !x.cards.contains(&node_id) {
                return Err(con::CON_TARGET_MISMATCH);
            }
            let n = e.faults.iter().filter(|f| f.session == ds).count();
            if n >= MAX_FAULTS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let rec = DevFault {
                session: ds.clone(),
                seq: u32::try_from(n + 1).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
                failpoint: req.failpoint,
                target: FaultTarget {
                    node_id,
                    ..req.target
                },
                action: req.action,
                trigger: req.trigger,
                lifetime: req.lifetime,
                cleanup: req.cleanup,
                state: FaultState::Requested,
                requested_by: by,
                created_unix_ms: now,
                removed_unix_ms: None,
            };
            let answer = fault_view(&rec);
            Ok((vec![Rec::Fault(rec)], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.failpoint = %v.failpoint,
                f.principal_id = %session.principal_id.to_text(),
                "console: development fault recorded"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/faults`.
pub(crate) fn faults(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.session(ds).map(|_| {
            e.faults
                .iter()
                .filter(|f| f.session == ds)
                .map(fault_view)
                .collect::<Vec<_>>()
        })
    }) {
        Ok(Some(items)) => json(200, &Items { items }),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/faults/{seq}`.
pub(crate) fn fault(ds: &str, n: u32, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.faults
            .iter()
            .find(|f| f.session == ds && f.seq == n)
            .map(fault_view)
    }) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `DELETE /dev/v1/sessions/{ds}/faults/{seq}`: a `requested` fault becomes `removed`; a repeat answers the removed
/// record unchanged and writes nothing. The request has no body (a body is malformed).
pub(crate) async fn remove_fault(
    ds: &str,
    n: u32,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    if !body.is_empty() {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let (c, ds, now) = (Arc::clone(console), ds.to_owned(), now_ms());
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            if e.session(&ds).filter(|x| live(x, now)).is_none() {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            let Some(f) = e.faults.iter().find(|f| f.session == ds && f.seq == n) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            match f.state {
                FaultState::Removed => Ok((Vec::new(), (fault_view(f), false))),
                FaultState::Requested => {
                    let rec = DevFault {
                        state: FaultState::Removed,
                        removed_unix_ms: Some(now),
                        ..f.clone()
                    };
                    let answer = fault_view(&rec);
                    Ok((vec![Rec::Fault(rec)], (answer, true)))
                }
            }
        })
    })
    .await;
    match done {
        Ok(Ok((v, removed))) => {
            if removed {
                tracing::info!(
                    f.dev_session_id = %v.session_id,
                    f.seq = v.seq,
                    f.principal_id = %session.principal_id.to_text(),
                    "console: development fault removed"
                );
            }
            json(200, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// A `D/artifacts` path under `/dev/v1/sessions/{ds}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ArtifactPath<'a> {
    /// `…/artifacts`.
    Collection(&'a str),
    /// `…/artifacts/{artifact_digest}`.
    Item(&'a str, &'a str),
}

/// Parses a `D/artifacts` target, or `None`.
pub(crate) fn artifact_path(target: &str) -> Option<ArtifactPath<'_>> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/artifacts")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some(ArtifactPath::Collection(ds)),
        r => r
            .strip_prefix('/')
            .filter(|d| canonical_artifact_digest(d))
            .map(|d| ArtifactPath::Item(ds, d)),
    }
}

/// An artifact digest in its one canonical text form, `sha256:` plus 64 lowercase hex (SEAM-02 §3.16, SEAM-19
/// §3.14: `ArtifactDigest`'s `FromStr`, which `nv-stx-package` and the runner's serde form produce).
fn canonical_artifact_digest(d: &str) -> bool {
    d.parse::<ArtifactDigest>().is_ok()
}

/// A SHA-256 in lowercase hex (the source and symbol digests).
fn valid_digest(d: &str) -> bool {
    d.len() == 64
        && d.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactRequest {
    artifact_digest: String,
    package: String,
    #[serde(default)]
    source_digest: Option<String>,
    target: String,
    abi: String,
    #[serde(default)]
    symbol_digest: Option<String>,
    #[serde(default)]
    build_seq: Option<u32>,
}

#[derive(Debug, Serialize)]
struct ArtifactView {
    session_id: String,
    artifact_digest: String,
    package: String,
    source_digest: Option<String>,
    target: String,
    abi: String,
    symbol_digest: Option<String>,
    build_seq: Option<u32>,
    /// Always `not_required_development` (SEAM-23 §3.20.1).
    signature_status: &'static str,
    /// Always `unverified` (SEAM-23 §3.20.1).
    provenance_status: &'static str,
    created_at: Option<Rfc3339Millis>,
}

fn artifact_view(x: &DevArtifact) -> ArtifactView {
    ArtifactView {
        session_id: x.session.clone(),
        artifact_digest: x.artifact_digest.clone(),
        package: x.package.clone(),
        source_digest: x.source_digest.clone(),
        target: x.target.clone(),
        abi: x.abi.clone(),
        symbol_digest: x.symbol_digest.clone(),
        build_seq: x.build_seq,
        signature_status: "not_required_development",
        provenance_status: "unverified",
        created_at: Rfc3339Millis::from_unix_millis(x.created_unix_ms),
    }
}

/// `POST /dev/v1/sessions/{ds}/artifacts`.
pub(crate) async fn create_artifact(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Some(req) = parse::<ArtifactRequest>(body).filter(|r| {
        canonical_artifact_digest(&r.artifact_digest)
            && valid_package(&r.package)
            && r.source_digest.as_deref().is_none_or(valid_digest)
            && r.symbol_digest.as_deref().is_none_or(valid_digest)
            && valid_action(&r.target)
            && valid_action(&r.abi)
    }) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_ARTIFACTS) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            // a repeated digest answers the first record
            if let Some(a) = e
                .artifacts
                .iter()
                .find(|a| a.session == ds && a.artifact_digest == req.artifact_digest)
            {
                return Ok((Vec::new(), (200, artifact_view(a))));
            }
            if e.artifacts.iter().filter(|a| a.session == ds).count() >= MAX_ARTIFACTS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let mut recs = Vec::with_capacity(2);
            if let Some(n) = req.build_seq {
                let Some(b) = e.builds.iter().find(|b| b.session == ds && b.seq == n) else {
                    return Err(err::ERR_CONCEALED_NOT_FOUND);
                };
                match &b.artifact_digest {
                    Some(d) if *d != req.artifact_digest => return Err(err::ERR_REVISION_CONFLICT),
                    Some(_) => {}
                    None => recs.push(Rec::Build(DevBuild {
                        artifact_digest: Some(req.artifact_digest.clone()),
                        ..b.clone()
                    })),
                }
            }
            let rec = DevArtifact {
                session: ds.clone(),
                artifact_digest: req.artifact_digest,
                package: req.package,
                source_digest: req.source_digest,
                target: req.target,
                abi: req.abi,
                symbol_digest: req.symbol_digest,
                build_seq: req.build_seq,
                recorded_by: by,
                created_unix_ms: now,
            };
            let answer = artifact_view(&rec);
            recs.push(Rec::Artifact(rec));
            Ok((recs, (201, answer)))
        })
    })
    .await;
    match done {
        Ok(Ok((status, v))) => {
            if status == 201 {
                tracing::info!(
                    f.dev_session_id = %v.session_id,
                    f.artifact_digest = %v.artifact_digest,
                    f.principal_id = %session.principal_id.to_text(),
                    "console: development artifact recorded"
                );
            }
            json(status, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/artifacts`.
pub(crate) fn artifacts(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.session(ds).map(|_| {
            e.artifacts
                .iter()
                .filter(|a| a.session == ds)
                .map(artifact_view)
                .collect::<Vec<_>>()
        })
    }) {
        Ok(Some(items)) => json(200, &Items { items }),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/artifacts/{artifact_digest}`.
pub(crate) fn artifact(ds: &str, digest: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.artifacts
            .iter()
            .find(|a| a.session == ds && a.artifact_digest == digest)
            .map(artifact_view)
    }) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// Parses a `D/bundles` target: `(ds, None)` for the collection, `(ds, Some(seq))` for one bundle.
pub(crate) fn bundle_path(target: &str) -> Option<(&str, Option<u32>)> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/bundles")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some((ds, None)),
        r => r.strip_prefix('/').and_then(seq).map(|n| (ds, Some(n))),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleRequest {
    label: String,
    #[serde(default)]
    cards: Option<Vec<String>>,
    #[serde(default)]
    artifact_digests: Vec<String>,
}

#[derive(Debug, Serialize)]
struct BundleView {
    session_id: String,
    seq: u32,
    label: String,
    cards: Vec<String>,
    artifact_digests: Vec<String>,
    /// Always `crash_consistent` until real quiescing exists (SEAM-17 §3.18.6).
    consistency: &'static str,
    state: BundleState,
    bundle_digest: Option<String>,
    created_at: Option<Rfc3339Millis>,
}

fn bundle_view(x: &DevBundle) -> BundleView {
    BundleView {
        session_id: x.session.clone(),
        seq: x.seq,
        label: x.label.clone(),
        cards: x.cards.clone(),
        artifact_digests: x.artifact_digests.clone(),
        consistency: "crash_consistent",
        state: x.state,
        bundle_digest: x.bundle_digest.clone(),
        created_at: Rfc3339Millis::from_unix_millis(x.created_unix_ms),
    }
}

/// `POST /dev/v1/sessions/{ds}/bundles`.
pub(crate) async fn create_bundle(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    let Some(req) = parse::<BundleRequest>(body) else {
        return malformed();
    };
    let cards = match &req.cards {
        None => None,
        Some(cs) => {
            let mut out = Vec::with_capacity(cs.len());
            for c in cs {
                let Ok(n) = NodeId::parse_text(c) else {
                    return malformed();
                };
                if out.contains(&n.to_text()) {
                    return malformed();
                }
                out.push(n.to_text());
            }
            Some(out)
        }
    };
    let mut digests = req.artifact_digests.clone();
    digests.sort_unstable();
    digests.dedup();
    if !valid_action(&req.label)
        || cards
            .as_ref()
            .is_some_and(|c| c.is_empty() || c.len() > MAX_CARDS)
        || digests.len() != req.artifact_digests.len()
        || req.artifact_digests.len() > MAX_ARTIFACTS
        || !req
            .artifact_digests
            .iter()
            .all(|d| canonical_artifact_digest(d))
    {
        return malformed();
    }
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_BUNDLES) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            let cards = cards.unwrap_or_else(|| x.cards.clone());
            // target confinement: only the session's cards and its recorded artifacts
            if !cards.iter().all(|n| x.cards.contains(n)) {
                return Err(con::CON_TARGET_MISMATCH);
            }
            if !req.artifact_digests.iter().all(|d| {
                e.artifacts
                    .iter()
                    .any(|a| a.session == ds && a.artifact_digest == *d)
            }) {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            let n = e.bundles.iter().filter(|b| b.session == ds).count();
            if n >= MAX_BUNDLES {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let rec = DevBundle {
                session: ds.clone(),
                seq: u32::try_from(n + 1).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
                label: req.label,
                cards,
                artifact_digests: req.artifact_digests,
                state: BundleState::Requested,
                bundle_digest: None,
                requested_by: by,
                created_unix_ms: now,
            };
            let answer = bundle_view(&rec);
            Ok((vec![Rec::Bundle(rec)], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.principal_id = %session.principal_id.to_text(),
                "console: development bundle requested"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/bundles` and `…/bundles/{seq}`.
pub(crate) fn bundles(ds: &str, one: Option<u32>, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let read = console.store.read(|e| {
        let of = e.bundles.iter().filter(|b| b.session == ds);
        match one {
            Some(n) => e
                .bundles
                .iter()
                .find(|b| b.session == ds && b.seq == n)
                .map(|b| json(200, &bundle_view(b))),
            None => e.session(ds).map(|_| {
                json(
                    200,
                    &Items {
                        items: of.map(bundle_view).collect::<Vec<_>>(),
                    },
                )
            }),
        }
    });
    match read {
        Ok(Some(a)) => a,
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// Parses a `D/core-bootstraps` target: `(ds, None)` for the collection, `(ds, Some(seq))` for one record.
pub(crate) fn core_bootstrap_path(target: &str) -> Option<(&str, Option<u32>)> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/core-bootstraps")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some((ds, None)),
        r => r.strip_prefix('/').and_then(seq).map(|n| (ds, Some(n))),
    }
}

/// A `core bootstrap` report. Only these fields: no SSH key, password, token or any other credential can reach the
/// store (`deny_unknown_fields`, SEAM-23 §3.20 "never stores SSH credentials").
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CoreBootstrapRequest {
    host_key_fingerprint: String,
    account: String,
    artifact_digest: String,
    verification: BootstrapVerification,
    #[serde(default)]
    trust_anchors: Vec<String>,
}

/// OpenSSH's SHA-256 host key fingerprint: `SHA256:` and 43 unpadded base64 characters.
fn valid_host_key_fingerprint(f: &str) -> bool {
    f.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// A login name: 1-32 of `[a-z0-9_-]`, starting with a letter or `_` (no room for a credential).
fn valid_account(a: &str) -> bool {
    (1..=32).contains(&a.len())
        && a.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && a.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl CoreBootstrapRequest {
    /// The field rules: a canonical digest, a signed core names 1..=8 distinct trust anchors and a development core
    /// none.
    fn valid(&self) -> bool {
        let mut anchors = self.trust_anchors.clone();
        anchors.sort_unstable();
        anchors.dedup();
        let anchors_ok = match self.verification {
            BootstrapVerification::Verified => {
                (1..=MAX_TRUST_ANCHORS).contains(&self.trust_anchors.len())
                    && anchors.len() == self.trust_anchors.len()
                    && self.trust_anchors.iter().all(|k| valid_action(k))
            }
            BootstrapVerification::NotRequiredDevelopment => self.trust_anchors.is_empty(),
        };
        valid_host_key_fingerprint(&self.host_key_fingerprint)
            && valid_account(&self.account)
            && canonical_artifact_digest(&self.artifact_digest)
            && anchors_ok
    }
}

#[derive(Debug, Serialize)]
struct CoreBootstrapView {
    session_id: String,
    seq: u32,
    host_key_fingerprint: String,
    account: String,
    artifact_digest: String,
    verification: BootstrapVerification,
    trust_anchors: Vec<String>,
    actor: String,
    installed_at: Option<Rfc3339Millis>,
}

fn core_bootstrap_view(x: &CoreBootstrap) -> CoreBootstrapView {
    CoreBootstrapView {
        session_id: x.session.clone(),
        seq: x.seq,
        host_key_fingerprint: x.host_key_fingerprint.clone(),
        account: x.account.clone(),
        artifact_digest: x.artifact_digest.clone(),
        verification: x.verification,
        trust_anchors: x.trust_anchors.clone(),
        actor: x.actor.clone(),
        installed_at: Rfc3339Millis::from_unix_millis(x.installed_unix_ms),
    }
}

/// `POST /dev/v1/sessions/{ds}/core-bootstraps`.
pub(crate) async fn create_core_bootstrap(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    // the bootstrap record stores no SSH credential (SEAM-23 §3.20): a body with any field besides the record's (a
    // key, a password, a token) is refused here, before the store is touched
    let Some(req) = parse::<CoreBootstrapRequest>(body).filter(CoreBootstrapRequest::valid) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_CORE_BOOTSTRAPS) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            // the installed core is one of this session's recorded artifacts
            if !e
                .artifacts
                .iter()
                .any(|a| a.session == ds && a.artifact_digest == req.artifact_digest)
            {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            let n = e.core_bootstraps.iter().filter(|b| b.session == ds).count();
            if n >= MAX_CORE_BOOTSTRAPS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let rec = CoreBootstrap {
                session: ds.clone(),
                seq: u32::try_from(n + 1).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
                host_key_fingerprint: req.host_key_fingerprint,
                account: req.account,
                artifact_digest: req.artifact_digest,
                verification: req.verification,
                trust_anchors: req.trust_anchors,
                actor: by,
                installed_unix_ms: now,
            };
            let answer = core_bootstrap_view(&rec);
            // the batch holds this record only: no binding, registered device or authorization is written
            Ok((vec![Rec::CoreBootstrap(rec)], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.principal_id = %session.principal_id.to_text(),
                "console: core bootstrap recorded"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/core-bootstraps` and `…/core-bootstraps/{seq}`.
pub(crate) fn core_bootstraps(ds: &str, one: Option<u32>, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let read = console.store.read(|e| {
        let mut of = e.core_bootstraps.iter().filter(|b| b.session == ds);
        match one {
            Some(n) => of
                .find(|b| b.seq == n)
                .map(|b| json(200, &core_bootstrap_view(b))),
            None => e.session(ds).map(|_| {
                json(
                    200,
                    &Items {
                        items: of.map(core_bootstrap_view).collect::<Vec<_>>(),
                    },
                )
            }),
        }
    });
    match read {
        Ok(Some(a)) => a,
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}
