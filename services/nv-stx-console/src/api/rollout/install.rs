//! WP-D1-02 task 5: the console half of a plugin installation through a job (SEAM-23 §3.18.1 `JobAction::Install`,
//! `Update`, `SetState`). After [`super`] has staged the release on the card (`install`, `update`; `set_state` delivers
//! nothing), this module drives the card's own `S/plugin-installations` routes as the binding's console delegate
//! (channel group `installations`), and reads the outcome from the card's `plugin_installation` operation:
//!
//! 1. **Revalidate** (INV-CON-24): before the card's call, the creator still holds `console:jobs.run`, the card is
//!    registered and not revoked, and its binding still delegates `installations` ([`target_refusal_groups`]); a
//!    refusal is `failed` with its code and nothing is sent.
//! 2. **The call**, under the derived `Idempotency-Key` `installation` (the channel's `operation_key`):
//!    - `install` and `update`: `POST S/plugin-installations` with the card's v1 `InstallationCreate`, exactly
//!      `{release: {artifact_digest}, target_instance, expected_generation, desired_state: "active"}` (SEAM-17 owner
//!      ruling of 10 November 2026; the card refuses every other member), without `target_instance` for a plugin
//!      release (the card's plugin form, S2.7 3e B1; the job froze which form at create). `expected_generation` is the
//!      job's frozen
//!      `n` (`0` for an install, `≥ 1` for an update); the card's activation writes `n + 1`. The card refuses a stale
//!      `n` `DEP_GENERATION_CONFLICT` (retry class `refresh`, nothing changed): the card is `failed` with that code
//!      and the call is never re-sent with another `n` (the job's `n` is frozen).
//!    - `set_state`: `PATCH S/plugin-installations/{installation_id}` with `{desired_state}` (`enabled` or `disabled`)
//!      and the job's frozen revision as request key 10 (`If-Match`, SEAM-17 §3.14.3, INV-MGT-11). A stale revision is
//!      the card's refusal (`ERR_REVISION_CONFLICT`), recorded `failed`, never re-sent.
//!
//!    The answer is the card's 202 `InstallationAccepted`: the installation, its `plugin_installation` operation and
//!    the plugin-change warning, whose code is copied to the rollout (INV-CON-50; nothing is acknowledged). An answer
//!    that is not that shape, for another installation, is an unknown outcome.
//! 3. **Outcome**: `GET /v1/operations/{operation_id}` (group `observe`). `succeeded` means only that the card's call
//!    settled (a plugin create's `InstallRelease` answered), not that anything was activated, so the card's own
//!    installation is read next, `GET S/plugin-installations/{installation_id}` (group `observe`), and its effective
//!    `state` decides: `active` → `active`; `installed` (a plugin release staged and never activated, S2.7 3e B1) →
//!    `installed`; both with the delivered digest as `loaded_digest` and `n + 1` as `effective_generation` (`install`,
//!    `update`). Any other state (`activating`, `failed`, `revoked`, …), an `installed` whose create the card still
//!    calls `install_pending`, a view of another installation or a refused read → `waiting` with
//!    `ERR_OUTCOME_UNKNOWN`, never `active`. Nothing of the answer is persisted: the rollout stays `installing` with its
//!    operation until the view settles it, so a restart reads the operation and the view again. `failed` → `failed`
//!    with the card's `detail_code` (a registered name, else `ERR_UNKNOWN_CODE`); `cancelled` → `failed`
//!    `ERR_CANCELLED`; `queued`, `running` and `cancelling` keep the card `installing`; `awaiting_reconciliation`, an
//!    operation that is not this installation's, or a refused read → `waiting` with `ERR_OUTCOME_UNKNOWN`, read again
//!    every [`UNCERTAIN_RECHECK_MS`]. The accepted call alone is never `active` (PDE §4 L91).
//! 4. **Lost answers** (SEAM-20 INV-ERR-13): a call handed over whose answer never came is `waiting`/
//!    `channel_unavailable` with `ERR_OUTCOME_UNKNOWN`. The next pass replays the same call under its same key (the card
//!    answers its first record); a refusal of such a replay never proves a failure (the first call may have been
//!    applied), so it is an unknown outcome too, never `failed`.
//!
//! Every move is one durable batch ([`super::transition`]): a console restart resumes from the store.

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::envelope::{ChannelResponse, HttpMethod, RequestHeader};
use nv_stx_errors::err;
use nv_stx_mgmt_api::config::DesiredGeneration;
use nv_stx_mgmt_api::installation::{
    DESIRED_ACTIVE, INSTALLATIONS_PATH, InstallationAccepted, InstallationCreate,
    InstallationRelease, InstallationView, STATE_INSTALLED, STATE_REASON_INSTALL_PENDING,
};
use nv_stx_mgmt_api::operation::{Operation, OperationKind, OperationState};

use super::super::Console;
use super::super::channel::HttpOp;
use super::super::enroll::now_ms;
use super::super::jobs::target_refusal_groups;
use super::{
    Call, CardLink, Move, RolloutState, Snapshot, WaitReason, body, call, card_code, code_name,
    failed, key, outcome_unknown, snapshot, transition,
};

/// The plugin-installation job actions (SEAM-23 §3.18.1 `JobAction`, snake case).
pub(crate) const INSTALL: &str = "install";
pub(crate) const UPDATE: &str = "update";
pub(crate) const SET_STATE: &str = "set_state";
/// The `desired_state` values a `set_state` job sends (SEAM-17 §3.14.3 `DesiredState`).
pub(crate) const DESIRED_STATES: [&str; 2] = ["enabled", "disabled"];
/// The node's operations (SEAM-17 §3.7), read for the installation's outcome.
pub(crate) const OPERATIONS_PATH: &str = "/v1/operations";
/// The card's effective installation state that is activation (SEAM-17 §3.14.3 `InstallationView::state`).
pub(crate) const STATE_ACTIVE: &str = "active";
/// How often a connected card whose installation outcome is unknown is read again.
pub(crate) const UNCERTAIN_RECHECK_MS: u64 = 30_000;

/// Whether `action` is a plugin-installation action.
pub(crate) fn is_action(action: &str) -> bool {
    matches!(action, INSTALL | UPDATE | SET_STATE)
}

/// Whether a job of `action` delivers (stages) its artifact before the card's installation call.
pub(crate) fn stages(action: &str) -> bool {
    matches!(action, INSTALL | UPDATE)
}

/// The card's installation call of job `s.job` for `node`: the frozen request, never rebuilt from the card's state.
fn mutation(s: &Snapshot, node: &str) -> Option<HttpOp> {
    let job = &s.job;
    let operation_key = Some(key(&job.id, node, s.rollout.attempt.max(1), "installation"));
    let json = vec![(RequestHeader::ContentType, "application/json".to_owned())];
    if job.action == SET_STATE {
        let id = job.installation_id.as_deref()?;
        let body = serde_json::to_vec(
            &serde_json::json!({"desired_state": job.desired_state.as_deref()?}),
        )
        .ok()?;
        return Some(HttpOp {
            method: HttpMethod::Patch,
            path: format!("{INSTALLATIONS_PATH}/{id}"),
            group: ActionGroup::Installations,
            operation_key,
            expected_revision: Some(job.expected_revision.clone()?),
            headers: json,
            body,
        });
    }
    let create = InstallationCreate {
        release: InstallationRelease {
            artifact_digest: job.artifact.parse().ok()?,
            package_id: None,
            release_id: None,
        },
        // the job's frozen form (jobs::plugin_spec): a provider's hosted instance, or none for a plugin release
        target_instance: job.target_instance.clone(),
        expected_generation: DesiredGeneration::new(job.expected_generation?),
        desired_state: DESIRED_ACTIVE.to_owned(),
        initial_config: None,
        resources: None,
    };
    Some(HttpOp {
        method: HttpMethod::Post,
        path: INSTALLATIONS_PATH.to_owned(),
        group: ActionGroup::Installations,
        operation_key,
        expected_revision: None,
        headers: json,
        body: serde_json::to_vec(&create).ok()?,
    })
}

/// Runs one pass of `node`'s installation in job `s.job`, from rollout state `state` (`staged` or later; `desired` and
/// `waiting` too for `set_state`).
pub(super) async fn drive(
    c: &Console,
    link: &dyn CardLink,
    s: &Snapshot,
    node: &str,
    state: RolloutState,
) {
    match state {
        RolloutState::Staged | RolloutState::Desired => {
            // the card is reached only over a live session; until then the release stays staged (set_state: waits)
            if !link.is_live(node) {
                if state == RolloutState::Desired {
                    transition(
                        c,
                        &s.job.id,
                        node,
                        RolloutState::Waiting,
                        Move {
                            wait: Some(WaitReason::ChannelUnavailable),
                            ..Move::default()
                        },
                    );
                }
                return;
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

/// `waiting`: a cleared reason resumes the call (replayed under its key) or the outcome read; an unknown outcome read
/// while connected is read again only every [`UNCERTAIN_RECHECK_MS`].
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

/// `installing`, live: the call once, then the outcome reads.
async fn installing(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str) {
    if !link.is_live(node) {
        lost(c, s, node, None);
        return;
    }
    match s.rollout.operation_id.clone() {
        Some(op) => read(c, link, s, node, &op).await,
        None => send(c, link, s, node).await,
    }
}

/// The card's channel went away, or a call's session was lost: `waiting`/`channel_unavailable`, with `code` when a
/// call's outcome is unknown (an unknown outcome already recorded stays).
fn lost(c: &Console, s: &Snapshot, node: &str, code: Option<String>) {
    let r = &s.rollout;
    let code = code.or_else(|| {
        r.error_code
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
            disconnected: Some(Some(now_ms())),
            ..Move::default()
        },
    );
}

/// The outcome cannot be established from what the card said: `waiting` with `ERR_OUTCOME_UNKNOWN` (never `active`,
/// never `failed`), read again after [`UNCERTAIN_RECHECK_MS`].
fn uncertain(c: &Console, s: &Snapshot, node: &str, why: &str) {
    tracing::warn!(
        f.deployment_job_id = %s.job.id,
        f.node_id = %node,
        f.installation_id = s.rollout.installation_id.as_deref().unwrap_or(""),
        f.operation_id = s.rollout.operation_id.as_deref().unwrap_or(""),
        f.reason = why,
        "console: plugin installation outcome unknown; reconciled again later"
    );
    transition(
        c,
        &s.job.id,
        node,
        RolloutState::Waiting,
        Move {
            wait: Some(WaitReason::ChannelUnavailable),
            code: outcome_unknown(),
            disconnected: Some(None),
            ..Move::default()
        },
    );
}

/// Step 1 and 2: the revalidation, then the card's installation call.
async fn send(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str) {
    let job = &s.job;
    // SEAM-23 INV-CON-24: the creator's right and the installations group are re-read before the card's call
    if let Some(code) =
        target_refusal_groups(c, &job.created_by, node, &[ActionGroup::Installations])
    {
        tracing::warn!(
            f.deployment_job_id = %job.id,
            f.node_id = %node,
            f.code = %code_name(code),
            "console: plugin installation refused before the card's call; nothing sent to the card"
        );
        transition(
            c,
            &job.id,
            node,
            RolloutState::Failed,
            failed(code_name(code)),
        );
        return;
    }
    let Some(op) = mutation(s, node) else {
        transition(
            c,
            &job.id,
            node,
            RolloutState::Failed,
            failed(code_name(err::ERR_MALFORMED_MESSAGE)),
        );
        return;
    };
    // a replay after an unknown outcome: the first call may have been applied
    let replay = s.rollout.error_code == outcome_unknown();
    match call(link, node, op).await {
        Call::Ok(r) => accepted(c, link, s, node, &r).await,
        Call::Wait(WaitReason::ChannelUnavailable, code) => {
            lost(c, s, node, code.map(code_name));
        }
        Call::Wait(reason, code) => {
            transition(
                c,
                &job.id,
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
            &format!(
                "the card refused the replay of a call whose outcome is unknown ({})",
                code_name(code)
            ),
        ),
        Call::Refused(code) => {
            // a stale generation or revision is the card's precondition refusal: recorded, never re-sent with another
            tracing::warn!(
                f.deployment_job_id = %job.id,
                f.node_id = %node,
                f.action = %job.action,
                f.code = %code_name(code),
                "console: the card refused the plugin installation"
            );
            transition(
                c,
                &job.id,
                node,
                RolloutState::Failed,
                failed(code_name(code)),
            );
        }
    }
}

/// Whether `op` is the `plugin_installation` operation of installation `id`.
fn is_operation_of(op: &Operation, id: &str) -> bool {
    op.kind == OperationKind::PluginInstallation
        && op.target.href == format!("{INSTALLATIONS_PATH}/{id}")
}

/// Step 2's answer: the card's `InstallationAccepted`, checked and recorded, then its operation applied.
async fn accepted(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str, r: &ChannelResponse) {
    let job = &s.job;
    // the card's answer is untrusted: only its strict shape, for this job's installation, is recorded
    let Some(a) = serde_json::from_slice::<InstallationAccepted>(body(r))
        .ok()
        .filter(|a| {
            let id = a.installation_id.to_text();
            is_operation_of(&a.operation, &id)
                && (job.action != SET_STATE || job.installation_id.as_deref() == Some(id.as_str()))
        })
    else {
        return uncertain(
            c,
            s,
            node,
            "the card's answer is not this job's InstallationAccepted",
        );
    };
    let installation_id = a.installation_id.to_text();
    let operation_id = a.operation.id.to_text();
    let warnings: Vec<String> = a.warnings.iter().map(|w| w.code.clone()).collect();
    tracing::info!(
        f.deployment_job_id = %job.id,
        f.node_id = %node,
        f.installation_id = %installation_id,
        f.operation_id = %operation_id,
        f.warnings = %warnings.join(","),
        f.state = a.state.as_deref().unwrap_or(""),
        "console: the card accepted the plugin installation; reading its operation"
    );
    if transition(
        c,
        &job.id,
        node,
        RolloutState::Installing,
        Move {
            installation_id: Some(installation_id),
            operation_id: Some(operation_id),
            warnings: Some(warnings),
            ..Move::default()
        },
    ) && let Some(s) = snapshot(c, &job.id, node)
    {
        apply(c, link, &s, node, &a.operation).await;
    }
}

/// Step 3: reads the card's operation `id` and applies it.
async fn read(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str, id: &str) {
    let get = HttpOp {
        method: HttpMethod::Get,
        path: format!("{OPERATIONS_PATH}/{id}"),
        group: ActionGroup::Observe,
        operation_key: None,
        expected_revision: None,
        headers: Vec::new(),
        body: Vec::new(),
    };
    let r = match call(link, node, get).await {
        Call::Ok(r) => r,
        Call::Wait(WaitReason::ChannelUnavailable, _) => return lost(c, s, node, None),
        // busy, or the card asked to back off: read again next pass
        Call::Wait(..) => return,
        Call::Refused(code) => {
            return uncertain(
                c,
                s,
                node,
                &format!("the card refused the operation read ({})", code_name(code)),
            );
        }
    };
    let installation = s.rollout.installation_id.as_deref().unwrap_or_default();
    match serde_json::from_slice::<Operation>(body(&r)) {
        Ok(op) if op.id.to_text() == id && is_operation_of(&op, installation) => {
            apply(c, link, s, node, &op).await;
        }
        _ => uncertain(
            c,
            s,
            node,
            "the card's operation is not this installation's",
        ),
    }
}

/// The card's operation `op` applied to the `installing` rollout (module doc, step 3).
async fn apply(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str, op: &Operation) {
    let job = &s.job;
    match op.state {
        OperationState::Queued | OperationState::Running | OperationState::Cancelling => {
            // the card's work in progress; a read that settles an unknown outcome clears it
            if s.rollout.state != RolloutState::Installing.name() || s.rollout.error_code.is_some()
            {
                transition(c, &job.id, node, RolloutState::Installing, Move::default());
            }
        }
        OperationState::Succeeded => settled(c, link, s, node, op).await,
        OperationState::Failed => {
            let code = card_code(op.error.as_ref().map(|e| e.detail_code.as_str()));
            tracing::warn!(
                f.deployment_job_id = %job.id,
                f.node_id = %node,
                f.operation_id = %op.id.to_text(),
                f.code = %code,
                "console: the card reports the plugin installation failed"
            );
            transition(c, &job.id, node, RolloutState::Failed, failed(code));
        }
        OperationState::Cancelled => {
            transition(
                c,
                &job.id,
                node,
                RolloutState::Failed,
                failed(code_name(err::ERR_CANCELLED)),
            );
        }
        OperationState::AwaitingReconciliation => {
            uncertain(c, s, node, "the card's operation awaits reconciliation")
        }
    }
}

/// Step 3 after a `succeeded` operation `op`: the card's own installation view decides (module doc). The operation
/// says only that the card's call settled; `active` and `installed` come from the card's effective state alone.
async fn settled(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str, op: &Operation) {
    let job = &s.job;
    let installation = s.rollout.installation_id.as_deref().unwrap_or_default();
    let get = HttpOp {
        method: HttpMethod::Get,
        path: format!("{INSTALLATIONS_PATH}/{installation}"),
        group: ActionGroup::Observe,
        operation_key: None,
        expected_revision: None,
        headers: Vec::new(),
        body: Vec::new(),
    };
    let r = match call(link, node, get).await {
        Call::Ok(r) => r,
        Call::Wait(WaitReason::ChannelUnavailable, _) => return lost(c, s, node, None),
        // busy, or the card asked to back off: the operation and the view are read again next pass
        Call::Wait(..) => return,
        Call::Refused(code) => {
            return uncertain(
                c,
                s,
                node,
                &format!(
                    "the card's operation succeeded but its installation read was refused ({})",
                    code_name(code)
                ),
            );
        }
    };
    // the card's answer is untrusted: only its strict view of this rollout's installation is read
    let Some(view) = serde_json::from_slice::<InstallationView>(body(&r))
        .ok()
        .filter(|v| v.installation_id.to_text() == installation)
    else {
        return uncertain(
            c,
            s,
            node,
            "the card's installation view is not this installation's",
        );
    };
    // SEAM-23 INV-CON-22: active only from the card's own installation saying active, never from the accepted call
    // or the succeeded operation alone; installed is a plugin release the card staged and never activated
    let to = match (view.state.as_str(), view.state_reason.as_deref()) {
        (STATE_ACTIVE, _) => RolloutState::Active,
        (STATE_INSTALLED, reason) if reason != Some(STATE_REASON_INSTALL_PENDING) => {
            RolloutState::Installed
        }
        (state, reason) => {
            return uncertain(
                c,
                s,
                node,
                &format!(
                    "the card's operation succeeded but its installation is {state} ({})",
                    reason.unwrap_or("no reason")
                ),
            );
        }
    };
    // install and update delivered a release: the card holds its digest at generation n + 1
    let delivered = stages(&job.action);
    let generation = delivered
        .then(|| job.expected_generation.and_then(|n| n.checked_add(1)))
        .flatten();
    tracing::info!(
        f.deployment_job_id = %job.id,
        f.node_id = %node,
        f.installation_id = %installation,
        f.operation_id = %op.id.to_text(),
        f.state = %view.state,
        f.desired_state = %view.desired_state,
        f.effective_generation = generation.unwrap_or(0),
        "console: the card's plugin installation operation succeeded; the rollout takes the card's installation state"
    );
    transition(
        c,
        &job.id,
        node,
        to,
        Move {
            loaded_digest: delivered.then(|| job.artifact.clone()),
            effective_generation: generation,
            ..Move::default()
        },
    );
}
