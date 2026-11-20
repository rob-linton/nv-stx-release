//! S1.10 slice 2 (WP-D0-10 task 8): the console half of a native-dependency service upgrade through a job (SEAM-23
//! §3.19; the card half is S1.10 slice 1, `nv-stx-agent` `mgmt::package::service_upgrades`, channel-delegable in group
//! `core_upgrade`). After [`super`] has staged the artifact on the card (`artifact_kind = native-dependency`, group
//! `packages`, through the same upload routes every staging job uses; a digest the card already holds staged resolves to
//! its recorded staged artifact, the card's own reuse), this module drives the card's `S/service-upgrades` routes as the
//! binding's console delegate. It is [`super::upgrade`]'s plan, start and read without the drain, the restart and the
//! reconnect: a native-dependency upgrade is `InstallRelease` only, its end `installed`, never activated.
//!
//! OQ-D0-17 (DEV-0 plan §10; WP-D1-02 follow-up, S2.2 anchor): a `data-service` takes the same path, the card's other
//! served kind (storage admission, #2816). Its end is `activated`, the card's own record once the release is installed
//! and the role's `RoleActivation` names it (SEAM-19 INV-DEP-21), and only that record makes the card `active`.
//! OQ-D0-17 (B) slice 4: a `third-party-runtime` (one TiKV or PD member roll, which the card serves on
//! `S/service-upgrades` from slice 3) takes the same path and ends `activated` like a data-service; the card's own
//! quorum gate refuses an unsafe roll at plan (`DEP_ROLL_QUORUM_UNSAFE`, every plan on a 1+1 card). Any other kind
//! (`kms-service`, `management-service`, `profile`) is refused at create, because the card does not serve it there.
//!
//! 1. **Revalidate** (INV-CON-24) before the plan and before the start ([`refusal`]): the job's frozen fields (its action,
//!    its one card, its served kind and digest), then the creator still holds `console:jobs.run`, the card
//!    is registered and not revoked, and its binding still delegates `core_upgrade` ([`target_refusal_groups`]). A
//!    refusal is `failed` with its code, and nothing is sent.
//! 2. **Plan**: `POST S/service-upgrades` with exactly the card's strict `ServiceUpgradePlanRequest`,
//!    `{"artifact_kind": <the job's kind>, "staged_artifact_digest": <the job's digest>}`, under the derived
//!    `Idempotency-Key` `service-upgrade-create`. The card's `201` `ServiceUpgradeView` is checked
//!    ([`ServiceUpgradeView::check`], the target digest) and its `upgrade_id` (`op_…`) recorded, with the codes of any
//!    `warnings` the answer carries (INV-CON-50: copied, never acknowledged).
//! 3. **Start**: `POST S/service-upgrades/{upgrade_id}/start`, bodiless, under the key `service-upgrade-start`. The
//!    `202` is never success on its own: the card is `installing` until its record says otherwise.
//! 4. **Read**: `GET S/service-upgrades/{upgrade_id}` once a pass: `installed` (native-dependency) or `activated`
//!    (data-service, third-party-runtime) → `active` (the card's own record, the
//!    one way to `active`); `failed` → `failed` with the card's `detail_code` (a registered name, else
//!    `ERR_UNKNOWN_CODE`); `installing` keeps the card `installing`; `planned` after a start was sent (the start never
//!    reached the card) replays the start under its same key.
//! 5. **Unknown outcomes**, as [`super::install`] handles them (SEAM-20 INV-ERR-13): a call handed over whose answer
//!    never came is `waiting`/`channel_unavailable` with `ERR_OUTCOME_UNKNOWN`, and the next pass replays it under its
//!    same key (the card answers its first record); a refusal of such a replay, a refused read or an answer that is not
//!    this job's view is `waiting` with `ERR_OUTCOME_UNKNOWN`, read again every [`UNCERTAIN_RECHECK_MS`], never
//!    `failed` and never `active`.
//!
//! Nothing is rolled back automatically (INV-CON-28): a `failed` card stays failed. Every move is one durable batch
//! ([`super::transition`]), so a console restart resumes from the store.

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::envelope::{ChannelResponse, HttpMethod, RequestHeader};
use nv_stx_errors::{ErrorCode, con, err};
use nv_stx_mgmt_api::service_upgrade::{
    SERVICE_UPGRADES_PATH, ServiceUpgradePlanRequest, ServiceUpgradeState, ServiceUpgradeView,
};
use nv_stx_types::{ArtifactDigest, ArtifactKind};

use super::super::Console;
use super::super::channel::HttpOp;
use super::super::enroll::now_ms;
use super::super::jobs::target_refusal_groups;
use super::{
    Call, CardLink, Move, RolloutState, Snapshot, WaitReason, body, call, card_code, code_name,
    failed, key, outcome_unknown, snapshot, transition,
};

/// The job action (SEAM-23 §3.18.1 `JobAction`, snake case).
pub(crate) const ACTION: &str = "service_upgrade";
/// The artifact kinds a `service_upgrade` job takes: the ones the card serves on `S/service-upgrades` (SEAM-17 §3.12,
/// the agent's `kind_refusal`). A `native-dependency` ends `installed`, a `data-service` and a `third-party-runtime`
/// `activated` (SEAM-19 INV-DEP-21). OQ-D0-17 (DEV-0 plan §10), closed for `data-service`: a console job applies it,
/// not only stages it; OQ-D0-17 (B) slice 4 does the same for `third-party-runtime` (one TiKV or PD member roll).
/// `kms-service`, `management-service` and `profile` are still refused at create.
pub(crate) const KINDS: [ArtifactKind; 3] = [
    ArtifactKind::NativeDependency,
    ArtifactKind::DataService,
    ArtifactKind::ThirdPartyRuntime,
];

/// The job's frozen kind when it is one of [`KINDS`], else `None` (not this rollout's job).
fn kind_of(s: &Snapshot) -> Option<ArtifactKind> {
    KINDS
        .into_iter()
        .find(|k| k.as_str() == s.job.artifact_kind)
}
/// How often a connected card whose service-upgrade outcome is unknown is read again.
pub(crate) const UNCERTAIN_RECHECK_MS: u64 = 30_000;

/// The plan's and the start's derived `Idempotency-Key` steps ([`super::key`]).
const CREATE_STEP: &str = "service-upgrade-create";
const START_STEP: &str = "service-upgrade-start";

/// One call to the card's service-upgrade routes (group `core_upgrade`).
fn op(method: HttpMethod, path: String, key: Option<String>, body: Vec<u8>) -> HttpOp {
    let headers = if body.is_empty() {
        Vec::new()
    } else {
        vec![(RequestHeader::ContentType, "application/json".to_owned())]
    };
    HttpOp {
        method,
        path,
        group: ActionGroup::CoreUpgrade,
        operation_key: key,
        expected_revision: None,
        headers,
        body,
    }
}

/// Runs one pass of `node`'s service upgrade in job `s.job`, from rollout state `state` (`staged` or later).
pub(super) async fn drive(
    c: &Console,
    link: &dyn CardLink,
    s: &Snapshot,
    node: &str,
    state: RolloutState,
) {
    match state {
        RolloutState::Staged => {
            // the card is reached for the plan only over a live session; until then the artifact stays staged
            if !link.is_live(node) {
                return;
            }
            if let Some(code) = refusal(c, s, node) {
                return refused(c, s, node, code);
            }
            if transition(
                c,
                &s.job.id,
                node,
                RolloutState::Installing,
                Move::default(),
            ) && let Some(s) = snapshot(c, &s.job.id, node)
            {
                installing(c, link, &s, node).await;
            }
        }
        RolloutState::Installing => installing(c, link, s, node).await,
        RolloutState::Waiting => waiting(c, link, s, node).await,
        _ => {}
    }
}

/// The job's frozen target digest.
fn target(s: &Snapshot) -> Option<ArtifactDigest> {
    s.job.artifact.parse().ok()
}

/// The revalidation before the plan and before the start (module doc, step 1), or `None`.
fn refusal(c: &Console, s: &Snapshot, node: &str) -> Option<ErrorCode> {
    let job = &s.job;
    // SEAM-23 INV-CON-24: the frozen action, kind, digest and card are the job's; anything else is not this job
    if job.action != ACTION || kind_of(s).is_none() {
        return Some(con::CON_ARTIFACT_UNVERIFIED);
    }
    if job.targets != [node] {
        return Some(con::CON_TARGET_INELIGIBLE);
    }
    if target(s).is_none() {
        return Some(err::ERR_MALFORMED_MESSAGE);
    }
    // SEAM-23 INV-CON-24: the creator's right, the card and the core_upgrade group are re-read before each mutation
    target_refusal_groups(c, &job.created_by, node, &[ActionGroup::CoreUpgrade])
}

/// A revalidation refusal: `failed` with its code, nothing sent.
fn refused(c: &Console, s: &Snapshot, node: &str, code: ErrorCode) {
    tracing::warn!(
        f.deployment_job_id = %s.job.id,
        f.node_id = %node,
        f.upgrade_id = s.rollout.upgrade_id.as_deref().unwrap_or(""),
        f.code = %code_name(code),
        "console: service upgrade refused before the card's call; nothing sent to the card"
    );
    transition(
        c,
        &s.job.id,
        node,
        RolloutState::Failed,
        failed(code_name(code)),
    );
}

/// `waiting`: a cleared reason resumes the plan, the start (each replayed under its key) or the read; an unknown
/// outcome read while connected is read again only every [`UNCERTAIN_RECHECK_MS`].
async fn waiting(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str) {
    let r = &s.rollout;
    let resumes = r
        .wait_reason
        .as_deref()
        .and_then(WaitReason::from_name)
        .is_some_and(WaitReason::resumes);
    if !resumes || !link.is_live(node) {
        return;
    }
    let unknown = r.error_code == outcome_unknown();
    if unknown
        && r.disconnected_unix_ms.is_none()
        && now_ms().saturating_sub(r.updated_unix_ms) < UNCERTAIN_RECHECK_MS
    {
        return;
    }
    // the unknown outcome stays on the record until a read settles it, so a refused replay is never read as a failure
    if transition(
        c,
        &s.job.id,
        node,
        RolloutState::Installing,
        Move {
            code: unknown.then(outcome_unknown).flatten(),
            disconnected: Some(None),
            ..Move::default()
        },
    ) && let Some(s) = snapshot(c, &s.job.id, node)
    {
        installing(c, link, &s, node).await;
    }
}

/// `installing`, live: the plan, then the start, then the reads.
async fn installing(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str) {
    if !link.is_live(node) {
        lost(c, s, node, None, None);
        return;
    }
    let id = match &s.rollout.upgrade_id {
        Some(id) => id.clone(),
        None => match plan(c, link, s, node).await {
            Some(id) => id,
            None => return,
        },
    };
    let Some(s) = snapshot(c, &s.job.id, node) else {
        return;
    };
    if s.rollout.upgrade_started {
        read(c, link, &s, node, &id).await;
    } else {
        start(c, link, &s, node, &id).await;
    }
}

/// The card's channel went away, or a call's session was lost: `waiting`/`channel_unavailable`, with `code` when a
/// call's outcome is unknown (an unknown outcome already recorded stays), and `started` when the start was sent.
fn lost(c: &Console, s: &Snapshot, node: &str, started: Option<bool>, code: Option<String>) {
    let code = code.or_else(|| {
        s.rollout
            .error_code
            .clone()
            .filter(|e| Some(e) == outcome_unknown().as_ref())
    });
    transition(
        c,
        &s.job.id,
        node,
        RolloutState::Waiting,
        Move {
            wait: Some(WaitReason::ChannelUnavailable),
            code,
            upgrade_started: started,
            disconnected: Some(Some(now_ms())),
            ..Move::default()
        },
    );
}

/// The outcome cannot be established from what the card said: `waiting` with `ERR_OUTCOME_UNKNOWN` (never `active`,
/// never `failed`), read again after [`UNCERTAIN_RECHECK_MS`]; `started` when the start was sent.
fn uncertain(c: &Console, s: &Snapshot, node: &str, started: Option<bool>, why: &str) {
    tracing::warn!(
        f.deployment_job_id = %s.job.id,
        f.node_id = %node,
        f.upgrade_id = s.rollout.upgrade_id.as_deref().unwrap_or(""),
        f.reason = why,
        "console: service upgrade outcome unknown; reconciled again later"
    );
    transition(
        c,
        &s.job.id,
        node,
        RolloutState::Waiting,
        Move {
            wait: Some(WaitReason::ChannelUnavailable),
            code: outcome_unknown(),
            upgrade_started: started,
            disconnected: Some(None),
            ..Move::default()
        },
    );
}

/// A mutation (the plan or the start) that did not come back 2xx (install.rs's rule): wait with the outcome when it may
/// have reached the card, an unknown outcome when the card refused the replay of a call whose outcome was unknown,
/// else `failed` with the card's code (never re-sent). `started` when the call was the start.
fn settle(c: &Console, s: &Snapshot, node: &str, started: bool, outcome: Call) {
    // a replay after an unknown outcome: the first call may have been applied
    let replay = s.rollout.error_code == outcome_unknown();
    let sent = started.then_some(true);
    match outcome {
        Call::Ok(_) => {}
        // handed over, no answer: the start may be running already, so it is recorded sent
        Call::Wait(WaitReason::ChannelUnavailable, Some(code)) => {
            lost(c, s, node, sent, Some(code_name(code)));
        }
        Call::Wait(WaitReason::ChannelUnavailable, None) => lost(c, s, node, None, None),
        Call::Wait(reason, code) => {
            transition(
                c,
                &s.job.id,
                node,
                RolloutState::Waiting,
                Move {
                    wait: Some(reason),
                    code: code
                        .map(code_name)
                        .or_else(|| replay.then(outcome_unknown).flatten()),
                    ..Move::default()
                },
            );
        }
        Call::Refused(code) if replay => uncertain(
            c,
            s,
            node,
            None,
            &format!(
                "the card refused the replay of a call whose outcome is unknown ({})",
                code_name(code)
            ),
        ),
        Call::Refused(code) => {
            tracing::warn!(
                f.deployment_job_id = %s.job.id,
                f.node_id = %node,
                f.upgrade_id = s.rollout.upgrade_id.as_deref().unwrap_or(""),
                f.started = started,
                f.code = %code_name(code),
                "console: the card refused the service upgrade"
            );
            transition(
                c,
                &s.job.id,
                node,
                RolloutState::Failed,
                failed(code_name(code)),
            );
        }
    }
}

/// The card's answer as the service-upgrade view of operation `id` (any operation when `None`) for `target`, with its
/// warning codes: SEAM-17's rules ([`ServiceUpgradeView::check`]), the operation and the target digest. `None` for
/// anything else (the card's answer is untrusted). The warnings are not judged: the card owns their text (SEAM-17
/// INV-MGT-21), and their codes are copied as received, in order, never acknowledged (SEAM-23 INV-CON-50), so a
/// different or a second warning never stalls the rollout.
fn answer_view(
    r: &ChannelResponse,
    id: Option<&str>,
    target: ArtifactDigest,
    kind: Option<ArtifactKind>,
) -> Option<(ServiceUpgradeView, Vec<String>)> {
    let v: ServiceUpgradeView = serde_json::from_slice(body(r)).ok()?;
    // the view's `check` admits every served kind, each with its own end (`installed` only for a native-dependency,
    // `activated` only for a data-service or a third-party-runtime); a view of a kind other than the job's frozen one
    // is not this job's answer
    (v.check().is_ok()
        && Some(v.request.artifact_kind) == kind
        && id.is_none_or(|id| v.upgrade_id.to_text() == id)
        && v.request.staged_artifact_digest == target)
        .then(|| {
            let codes = v.warnings.iter().map(|w| w.code.clone()).collect();
            (v, codes)
        })
}

/// Step 2: the plan. The operation's ID once the card created it (recorded), else `None` with the rollout settled.
async fn plan(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str) -> Option<String> {
    let job = &s.job;
    if let Some(code) = refusal(c, s, node) {
        refused(c, s, node, code);
        return None;
    }
    let target = target(s)?;
    let request = ServiceUpgradePlanRequest {
        artifact_kind: kind_of(s)?,
        staged_artifact_digest: target,
    };
    let create = op(
        HttpMethod::Post,
        SERVICE_UPGRADES_PATH.to_owned(),
        Some(key(&job.id, node, s.rollout.attempt.max(1), CREATE_STEP)),
        serde_json::to_vec(&request).ok()?,
    );
    let r = match call(link, node, create).await {
        Call::Ok(r) => r,
        other => {
            settle(c, s, node, false, other);
            return None;
        }
    };
    let Some((v, warnings)) = answer_view(&r, None, target, kind_of(s)) else {
        uncertain(
            c,
            s,
            node,
            None,
            "the card's plan answer is not this job's ServiceUpgradeView",
        );
        return None;
    };
    let id = v.upgrade_id.to_text();
    tracing::info!(
        f.deployment_job_id = %job.id,
        f.node_id = %node,
        f.upgrade_id = %id,
        f.state = v.state.as_str(),
        f.warnings = %warnings.join(","),
        "console: the card planned the service upgrade"
    );
    transition(
        c,
        &job.id,
        node,
        RolloutState::Installing,
        Move {
            upgrade_id: Some(id.clone()),
            warnings: Some(warnings),
            ..Move::default()
        },
    )
    .then_some(id)
}

/// Step 3: the start. Never success on its own: the card's record decides.
async fn start(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str, id: &str) {
    let job = &s.job;
    if let Some(code) = refusal(c, s, node) {
        return refused(c, s, node, code);
    }
    let Some(target) = target(s) else {
        return;
    };
    let post = op(
        HttpMethod::Post,
        format!("{SERVICE_UPGRADES_PATH}/{id}/start"),
        Some(key(&job.id, node, s.rollout.attempt.max(1), START_STEP)),
        Vec::new(),
    );
    let r = match call(link, node, post).await {
        Call::Ok(r) => r,
        other => return settle(c, s, node, true, other),
    };
    // a 2xx start whose answer breaks SEAM-17's rules may still have started the card: recorded sent, outcome unknown
    let Some((v, warnings)) = answer_view(&r, Some(id), target, kind_of(s)) else {
        return uncertain(
            c,
            s,
            node,
            Some(true),
            "the card's start answer is not this upgrade's ServiceUpgradeView",
        );
    };
    tracing::info!(
        f.deployment_job_id = %job.id,
        f.node_id = %node,
        f.upgrade_id = %id,
        f.state = v.state.as_str(),
        "console: the card accepted the service upgrade's start; reading its record"
    );
    if transition(
        c,
        &job.id,
        node,
        RolloutState::Installing,
        Move {
            upgrade_started: Some(true),
            // the start's warnings, when it has any; else the plan's stay
            warnings: (!warnings.is_empty()).then_some(warnings),
            ..Move::default()
        },
    ) && let Some(s) = snapshot(c, &job.id, node)
        && !apply(c, &s, node, &v)
    {
        uncertain(
            c,
            &s,
            node,
            None,
            "the card's start answer is still planned",
        );
    }
}

/// Step 4: reads the card's record `id` and applies it (module doc). The card's channel is live.
async fn read(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str, id: &str) {
    let Some(target) = target(s) else {
        return;
    };
    let get = op(
        HttpMethod::Get,
        format!("{SERVICE_UPGRADES_PATH}/{id}"),
        None,
        Vec::new(),
    );
    let r = match call(link, node, get).await {
        Call::Ok(r) => r,
        Call::Wait(WaitReason::ChannelUnavailable, _) => return lost(c, s, node, None, None),
        // busy, or the card asked to back off: read again next pass
        Call::Wait(..) => return,
        Call::Refused(code) => {
            return uncertain(
                c,
                s,
                node,
                None,
                &format!("the card refused the read ({})", code_name(code)),
            );
        }
    };
    let Some((v, _)) = answer_view(&r, Some(id), target, kind_of(s)) else {
        return uncertain(c, s, node, None, "the card's view breaks SEAM-17's rules");
    };
    if !apply(c, s, node, &v) {
        // planned after the start was sent: the start never reached the card, so it is replayed under its same key
        start(c, link, s, node, id).await;
    }
}

/// The card's record `v` applied to the `installing` rollout; `false` (nothing moved) for a record still `planned`.
fn apply(c: &Console, s: &Snapshot, node: &str, v: &ServiceUpgradeView) -> bool {
    let job = &s.job;
    let id = v.upgrade_id.to_text();
    match v.state {
        ServiceUpgradeState::Planned => return false,
        ServiceUpgradeState::Installing => {
            // the card's work in progress; a read that settles an unknown outcome clears it
            if s.rollout.state != RolloutState::Installing.name() || s.rollout.error_code.is_some()
            {
                transition(c, &job.id, node, RolloutState::Installing, Move::default());
            }
        }
        ServiceUpgradeState::Installed => {
            // SEAM-23 INV-CON-22: active only from the card's own `installed` record, never from the accepted start;
            // the release is installed, never activated (SEAM-19 §3.19 joint ruling of 12 November 2026)
            tracing::info!(
                f.deployment_job_id = %job.id,
                f.node_id = %node,
                f.upgrade_id = %id,
                f.installed_path = v.installed_path.as_deref().unwrap_or(""),
                "console: the card installed the native dependency; the service upgrade is done"
            );
            transition(
                c,
                &job.id,
                node,
                RolloutState::Active,
                Move {
                    disconnected: Some(None),
                    ..Move::default()
                },
            );
        }
        ServiceUpgradeState::Activated => {
            // SEAM-23 INV-CON-22: a data-service or a third-party-runtime is active only from the card's own
            // `activated` record (its release installed and the role's `RoleActivation` naming it; for a
            // third-party-runtime, the member rolled, healthy and resumed). `answer_view` admits only the job's frozen
            // kind, and the view's `check` refuses `activated` for a native-dependency
            tracing::info!(
                f.deployment_job_id = %job.id,
                f.node_id = %node,
                f.upgrade_id = %id,
                f.artifact_kind = %job.artifact_kind,
                "console: the card activated the service release; the service upgrade is done"
            );
            transition(
                c,
                &job.id,
                node,
                RolloutState::Active,
                Move {
                    disconnected: Some(None),
                    ..Move::default()
                },
            );
        }
        ServiceUpgradeState::Failed => {
            let code = card_code(v.failure.as_ref().and_then(|p| p.detail_code.as_deref()));
            tracing::warn!(
                f.deployment_job_id = %job.id,
                f.node_id = %node,
                f.upgrade_id = %id,
                f.code = %code,
                "console: the card reports the service upgrade failed"
            );
            // SEAM-23 INV-CON-28: nothing is rolled back automatically
            transition(c, &job.id, node, RolloutState::Failed, failed(code));
        }
    }
    true
}
