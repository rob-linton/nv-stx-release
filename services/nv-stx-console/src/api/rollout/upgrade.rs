//! WP-D1-02 task 6: the console half of a core upgrade through a job (SEAM-23 §3.19 `JobAction::CoreUpgrade`,
//! INV-CON-31; DEV-1 WP-D1-02 task 6). After [`super`] has staged the core on the card (`artifact_kind = core`, channel
//! group `core_upgrade`), this module drives the card's own node routes (SEAM-17 §3.15), never the CP-023 cluster
//! rollout:
//!
//! 1. **Revalidate** (INV-CON-24): before each mutation (the plan, the start) the creator still holds
//!    `console:jobs.run`, the card is registered and not revoked, and its binding still delegates `core_upgrade`
//!    ([`target_refusal`]); a refusal before the start is `failed` with its code and nothing is sent.
//! 2. **Plan**: `GET S/config` for the node's `ConfigGeneration`, then `POST S/upgrades` with the
//!    [`UpgradePlanRequest`] (`artifact_kind = core`, the staged digest, the expected core generation and development
//!    epoch from the live session's HELLO keys 16 and 13, the expected config generation, the job's drain) under the
//!    derived `Idempotency-Key` `upgrade-create`. The card's `UpgradeView` is checked (SEAM-17 `UpgradeView::check`,
//!    the operation ID, the target digest) and its `upgrade_id` (`op_…`) recorded. `expected_config_generation` is
//!    always present (XO ruling on SEAM-17, 9 November 2026): a node that reports no applied config (generation
//!    `"0"`) is planned with the explicit `"0"`, which the card matches only while it still has no config; a generation
//!    that is neither `"0"` nor canonical is `ERR_MALFORMED_MESSAGE`, nothing created.
//! 3. **Start**: `POST S/upgrades/{id}/start` under the key `upgrade-start`. An accepted start is never success: the
//!    card is still `installing`. A start whose answer is lost is recorded started with `ERR_OUTCOME_UNKNOWN`.
//! 4. **Expected disconnect**: the core restarts, the session goes away and the card's rollout is
//!    `waiting`/`channel_unavailable` with the time it went (`disconnected_unix_ms`).
//! 5. **Reconnect**: once the card has a live session again, `GET S/upgrades/{id}`:
//!    - `completed` whose `loaded_digest_after_restart` is the target, with the new HELLO's `loaded_core` the target
//!      and the operation absent from its `pending_operations` → `active` (the one way to `active`);
//!    - `failed_before_boundary`, `failed_after_boundary` or `reverted_uncommitted` → `failed` with the card's
//!      `detail_code` (a registered name, else `ERR_UNKNOWN_CODE`); `cancelled` → `failed` `ERR_CANCELLED`;
//!    - `activation_uncertain`, a `completed` that the HELLO contradicts, a view that breaks SEAM-17's rules, or a
//!      refused read → `waiting` with `ERR_OUTCOME_UNKNOWN`, re-read every [`UNCERTAIN_RECHECK_MS`];
//!    - `planned` (the start never reached the card) → the start is replayed under its same key;
//!    - every other state is the card's work in progress: the rollout stays (or returns to) `installing`.
//! 6. **Timeout**: no reconnect within `core_upgrade.reconnect_timeout_s` (default 600 s, 60-3 600 s, SEAM-23 §3.26)
//!    after the disconnect leaves the card `waiting`/`channel_unavailable` with `ERR_OUTCOME_UNKNOWN`, never `active`;
//!    a later reconnect is still reconciled by the operation.
//!
//! Every move is one durable batch ([`super::transition`]), so a console restart resumes from the store: the keys are
//! derived from the job, the card, the attempt and the step, so a replay is answered from the card's own record
//! (reconcile by operation key before any resend).
//!
//! `EVENT` `CoreRestartImminent` (§3.13) is best effort and not read here: the console refuses `EVENT` frames today
//! (R-C3), and the disconnect alone moves the card to `waiting`.

use std::sync::atomic::Ordering;

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::envelope::HttpMethod;
use nv_stx_errors::{ErrorCode, err};
use nv_stx_mgmt_api::config::CONFIG_PATH;
use nv_stx_mgmt_api::upgrade::{CoreUpgradeState, DrainPolicy, UpgradePlanRequest, UpgradeView};
use nv_stx_types::generation::{ConfigGeneration, DevelopmentEpoch};
use nv_stx_types::{ArtifactDigest, ArtifactKind};

use super::super::Console;
use super::super::channel::HttpOp;
use super::super::enroll::now_ms;
use super::super::jobs::target_refusal;
use super::{
    Call, CardLink, Move, RolloutState, Snapshot, WaitReason, call, card_code, code_name, failed,
    key, snapshot, transition, view,
};

/// The job action (SEAM-23 §3.18.1 `JobAction::CoreUpgrade`, snake case).
pub(crate) const ACTION: &str = "core_upgrade";
/// The node's core upgrades (SEAM-17 §3.15 `S/upgrades`).
pub(crate) const UPGRADES_PATH: &str = "/v1/system/upgrades";
/// `core_upgrade.reconnect_timeout_s` (SEAM-23 §3.26): its default and range, in seconds.
pub(crate) const RECONNECT_TIMEOUT_DEFAULT_S: u64 = 600;
pub(crate) const RECONNECT_TIMEOUT_MIN_S: u64 = 60;
pub(crate) const RECONNECT_TIMEOUT_MAX_S: u64 = 3_600;
/// A required drain's deadline in the plan (SEAM-17 §3.15 `drain.deadline_s`): `job.group_health_gate_s`'s default.
pub(crate) const DRAIN_DEADLINE_S: u32 = 300;
/// How often a connected card whose upgrade outcome is unknown is read again.
pub(crate) const UNCERTAIN_RECHECK_MS: u64 = 30_000;

/// `s` when it is a valid `core_upgrade.reconnect_timeout_s` (60-3 600), else `None`: refused, never clamped.
pub(crate) const fn reconnect_timeout_s(s: u64) -> Option<u64> {
    if s >= RECONNECT_TIMEOUT_MIN_S && s <= RECONNECT_TIMEOUT_MAX_S {
        Some(s)
    } else {
        None
    }
}

impl Console {
    /// Sets `core_upgrade.reconnect_timeout_s`; `false` (and nothing changed) outside 60-3 600.
    pub(crate) fn set_reconnect_timeout_s(&self, s: u64) -> bool {
        reconnect_timeout_s(s).is_some_and(|s| {
            self.reconnect_timeout_s.store(s, Ordering::SeqCst);
            true
        })
    }

    fn reconnect_timeout_ms(&self) -> u64 {
        self.reconnect_timeout_s
            .load(Ordering::SeqCst)
            .saturating_mul(1_000)
    }
}

fn outcome_unknown() -> Option<String> {
    Some(code_name(err::ERR_OUTCOME_UNKNOWN))
}

fn op(method: HttpMethod, path: String, group: ActionGroup, key: Option<String>) -> HttpOp {
    HttpOp {
        method,
        path,
        group,
        operation_key: key,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

/// Runs one pass of `node`'s core upgrade in job `s.job`, from rollout state `state` (`staged` or later).
pub(super) async fn drive(
    c: &Console,
    link: &dyn CardLink,
    s: &Snapshot,
    node: &str,
    state: RolloutState,
) {
    match state {
        RolloutState::Staged => {
            // the card is reached for the plan only over a live session; until then the core stays staged
            if !link.is_live(node) {
                return;
            }
            if let Some(code) = target_refusal(c, &s.job.created_by, node, "core") {
                refused_before_start(c, s, node, code);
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

/// A revalidation refusal before the start: `failed` with its code, nothing sent (the card's operation, if planned,
/// never starts).
fn refused_before_start(c: &Console, s: &Snapshot, node: &str, code: ErrorCode) {
    tracing::warn!(
        f.deployment_job_id = %s.job.id,
        f.node_id = %node,
        f.code = %code_name(code),
        "console: core upgrade refused before the start; nothing sent to the card"
    );
    transition(
        c,
        &s.job.id,
        node,
        RolloutState::Failed,
        failed(code_name(code)),
    );
}

/// `waiting` after the card staged the core: resumes the plan or the start, reconciles by the operation on a
/// reconnect, or records the timeout.
async fn waiting(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str) {
    let r = &s.rollout;
    let resumes = r
        .wait_reason
        .as_deref()
        .and_then(WaitReason::from_name)
        .is_some_and(WaitReason::resumes);
    if !resumes {
        return;
    }
    if !link.is_live(node) {
        if r.upgrade_started {
            timeout(c, s, node);
        }
        return;
    }
    if !r.upgrade_started || r.upgrade_id.is_none() {
        // the plan or the start is still to be sent (or replayed under its key)
        if to_installing(c, s, node)
            && let Some(s) = snapshot(c, &s.job.id, node)
        {
            installing(c, link, &s, node).await;
        }
        return;
    }
    // reconciled earlier as unknown while connected: read again only every UNCERTAIN_RECHECK_MS
    let uncertain = r.error_code == outcome_unknown() && r.disconnected_unix_ms.is_none();
    if uncertain && now_ms().saturating_sub(r.updated_unix_ms) < UNCERTAIN_RECHECK_MS {
        return;
    }
    if let Some(id) = r.upgrade_id.clone() {
        reconcile(c, link, s, node, &id).await;
    }
}

/// The disconnected card's timeout (step 6): once `core_upgrade.reconnect_timeout_s` has passed since the disconnect,
/// `ERR_OUTCOME_UNKNOWN` is attached (once); the card stays `waiting`, never `active`.
fn timeout(c: &Console, s: &Snapshot, node: &str) {
    let r = &s.rollout;
    let now = c.wall_ms();
    let Some(since) = r.disconnected_unix_ms else {
        // the card went away while a reconciled outcome was pending: the timeout runs from now
        transition(
            c,
            &s.job.id,
            node,
            RolloutState::Waiting,
            Move {
                wait: Some(WaitReason::ChannelUnavailable),
                code: r.error_code.clone(),
                disconnected: Some(Some(now)),
                ..Move::default()
            },
        );
        return;
    };
    if r.error_code == outcome_unknown() || now.saturating_sub(since) < c.reconnect_timeout_ms() {
        return;
    }
    tracing::warn!(
        f.deployment_job_id = %s.job.id,
        f.node_id = %node,
        f.upgrade_id = r.upgrade_id.as_deref().unwrap_or(""),
        f.waited_ms = now.saturating_sub(since),
        f.reconnect_timeout_ms = c.reconnect_timeout_ms(),
        "console: no reconnect after the core upgrade's restart within core_upgrade.reconnect_timeout_s; the \
         outcome is unknown (never active)"
    );
    transition(
        c,
        &s.job.id,
        node,
        RolloutState::Waiting,
        Move {
            wait: Some(WaitReason::ChannelUnavailable),
            code: outcome_unknown(),
            ..Move::default()
        },
    );
}

/// `waiting` → `installing` on a reconnect (the reason cleared); the disconnect is cleared.
fn to_installing(c: &Console, s: &Snapshot, node: &str) -> bool {
    s.rollout.state == RolloutState::Installing.name()
        || transition(
            c,
            &s.job.id,
            node,
            RolloutState::Installing,
            Move {
                disconnected: Some(None),
                ..Move::default()
            },
        )
}

/// The card's channel went away (no live session, or a call's session was lost): `waiting`/`channel_unavailable`,
/// with `code` when a call's outcome is unknown, and the disconnect's time once the start was sent.
fn lost(c: &Console, s: &Snapshot, node: &str, started: bool, code: Option<String>) {
    let r = &s.rollout;
    let disconnected = if started {
        Some(r.disconnected_unix_ms.unwrap_or_else(|| c.wall_ms()))
    } else {
        None
    };
    let code = code.or_else(|| {
        // an unknown outcome stays attached until a read settles it
        r.error_code
            .clone()
            .filter(|e| Some(e) == outcome_unknown().as_ref())
    });
    if r.state == RolloutState::Waiting.name()
        && r.wait_reason.as_deref() == Some(WaitReason::ChannelUnavailable.name())
        && r.error_code == code
        && r.disconnected_unix_ms == disconnected
    {
        return;
    }
    transition(
        c,
        &s.job.id,
        node,
        RolloutState::Waiting,
        Move {
            wait: Some(WaitReason::ChannelUnavailable),
            code,
            upgrade_started: Some(started),
            disconnected: Some(disconnected),
            ..Move::default()
        },
    );
}

/// What a non-2xx end of a call does to the rollout: wait (with the outcome when unknown) or fail with the card's
/// code. Used before the start; after it nothing fails on a call alone.
fn settle_before_start(c: &Console, s: &Snapshot, node: &str, outcome: Call) {
    match outcome {
        Call::Ok(_) => {}
        Call::Wait(WaitReason::ChannelUnavailable, code) => {
            lost(c, s, node, false, code.map(code_name));
        }
        Call::Wait(reason, code) => {
            transition(
                c,
                &s.job.id,
                node,
                RolloutState::Waiting,
                Move {
                    wait: Some(reason),
                    code: code.map(code_name),
                    ..Move::default()
                },
            );
        }
        Call::Refused(code) => {
            tracing::warn!(
                f.deployment_job_id = %s.job.id,
                f.node_id = %node,
                f.code = %code_name(code),
                "console: the card refused the core upgrade before its start"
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

/// `installing`, live: the plan, then the start, then the reconcile reads.
async fn installing(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str) {
    if !link.is_live(node) {
        lost(c, s, node, s.rollout.upgrade_started, None);
        return;
    }
    let id = match &s.rollout.upgrade_id {
        Some(id) => id.clone(),
        None => match plan(c, link, s, node).await {
            Some(id) => id,
            None => return,
        },
    };
    if s.rollout.upgrade_started {
        reconcile(c, link, s, node, &id).await;
    } else if let Some(s) = snapshot(c, &s.job.id, node) {
        start(c, link, &s, node, &id).await;
    }
}

/// The target digest of the job (its frozen artifact).
fn target(s: &Snapshot) -> Option<ArtifactDigest> {
    s.job.artifact.parse().ok()
}

/// The node's `ConfigGeneration` from `GET S/config`'s `generation` (SEAM-17 §3.22, `NodeConfigView` v1), or how the
/// read ended. `Ok(None)`: the node reports no applied config (exactly `"0"`). Any other generation that is not
/// canonical is the untrusted card's malformed answer: `Refused(ERR_MALFORMED_MESSAGE)`, never read as `"0"`.
async fn config_generation(
    link: &dyn CardLink,
    node: &str,
) -> Result<Option<ConfigGeneration>, Call> {
    match call(
        link,
        node,
        op(
            HttpMethod::Get,
            CONFIG_PATH.to_owned(),
            ActionGroup::Observe,
            None,
        ),
    )
    .await
    {
        Call::Ok(r) => match view(&r)["generation"].as_str() {
            Some("0") => Ok(None),
            Some(g) => g
                .parse::<ConfigGeneration>()
                .map(Some)
                .map_err(|_| Call::Refused(err::ERR_MALFORMED_MESSAGE)),
            None => Err(Call::Refused(err::ERR_MALFORMED_MESSAGE)),
        },
        other => Err(other),
    }
}

/// The `POST S/upgrades` body: `request` as SEAM-17's [`UpgradePlanRequest`] serializes it, except that a node with no
/// applied config (`config` `None`) gets `expected_config_generation` as the explicit `"0"`, in the same canonical
/// decimal-string encoding as the other generations (XO ruling on SEAM-17, 9 November 2026: the field is always
/// present, and 0 means "no config applied yet"). `ConfigGeneration` cannot hold 0 and the mgmt-api type is the card
/// half's (T6a), so for that case the console writes this one field itself over the request's stand-in value.
fn plan_body(request: &UpgradePlanRequest, config: Option<ConfigGeneration>) -> Option<Vec<u8>> {
    if config.is_some() {
        return serde_json::to_vec(request).ok();
    }
    let mut v = serde_json::to_value(request).ok()?;
    *v.get_mut("expected_config_generation")? = serde_json::Value::String("0".to_owned());
    serde_json::to_vec(&v).ok()
}

/// The card's answer as a core-upgrade view of operation `id` (or any operation when `None`) for `target`: the
/// SEAM-17 rules ([`UpgradeView::check`]), the operation, the staged and target digests. `None` for anything else.
fn upgrade_view(
    r: &nv_stx_console_proto::envelope::ChannelResponse,
    id: Option<&str>,
    target: ArtifactDigest,
) -> Option<UpgradeView> {
    let body = match &r.body {
        nv_stx_console_proto::envelope::BodyDescriptor::Inline(b) => b,
        nv_stx_console_proto::envelope::BodyDescriptor::Empty => return None,
    };
    let mut raw: serde_json::Value = serde_json::from_slice(body).ok()?;
    // the view echoes the plan in `request`, so a plan made with the explicit "0" (plan_body) comes back with it;
    // `ConfigGeneration` cannot hold 0, so the strict view is read with the same stand-in there (the console reads only
    // the request's staged digest)
    if let Some(g) = raw.pointer_mut("/request/expected_config_generation")
        && g.as_str() == Some("0")
    {
        *g = serde_json::Value::String(ConfigGeneration::FIRST.to_string());
    }
    let v: UpgradeView = serde_json::from_value(raw).ok()?;
    (v.check().is_ok()
        && id.is_none_or(|id| v.upgrade_id.to_text() == id)
        && v.to_digest == target
        && v.request.staged_artifact_digest == target)
        .then_some(v)
}

/// Step 2: the plan. The operation's ID once the card created it (recorded), else `None` with the rollout settled.
async fn plan(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str) -> Option<String> {
    let (job, attempt) = (&s.job, s.rollout.attempt.max(1));
    if let Some(code) = target_refusal(c, &job.created_by, node, "core") {
        refused_before_start(c, s, node, code);
        return None;
    }
    let Some(target) = target(s) else {
        refused_before_start(c, s, node, err::ERR_MALFORMED_MESSAGE);
        return None;
    };
    let Some(o) = link.observed(node) else {
        lost(c, s, node, false, None);
        return None;
    };
    let config = match config_generation(link, node).await {
        Ok(g) => g,
        Err(other) => {
            settle_before_start(c, s, node, other);
            return None;
        }
    };
    let Some(epoch) = DevelopmentEpoch::new(o.epoch) else {
        refused_before_start(c, s, node, err::ERR_MALFORMED_MESSAGE);
        return None;
    };
    let request = UpgradePlanRequest {
        artifact_kind: ArtifactKind::Core,
        staged_artifact_digest: target,
        expected_core_generation: o.core_generation,
        // a stand-in for "0", which plan_body replaces before anything is sent
        expected_config_generation: config.unwrap_or(ConfigGeneration::FIRST),
        expected_development_epoch: epoch,
        drain: if job.drain.unwrap_or(true) {
            DrainPolicy::Required {
                deadline_s: DRAIN_DEADLINE_S,
            }
        } else {
            DrainPolicy::NotRequired {}
        },
    };
    let body = plan_body(&request, config)?;
    let create = HttpOp {
        body,
        ..op(
            HttpMethod::Post,
            UPGRADES_PATH.to_owned(),
            ActionGroup::CoreUpgrade,
            Some(key(&job.id, node, attempt, "upgrade-create")),
        )
    };
    let r = match call(link, node, create).await {
        Call::Ok(r) => r,
        other => {
            settle_before_start(c, s, node, other);
            return None;
        }
    };
    // the card's answer is untrusted: only a view SEAM-17 allows, for this target, gives an ID that is recorded
    let Some(v) = upgrade_view(&r, None, target) else {
        settle_before_start(c, s, node, Call::Refused(err::ERR_MALFORMED_MESSAGE));
        return None;
    };
    let id = v.upgrade_id.to_text();
    tracing::info!(
        f.deployment_job_id = %job.id,
        f.node_id = %node,
        f.upgrade_id = %id,
        f.state = v.state.as_str(),
        f.expected_core_generation = o.core_generation,
        f.expected_config_generation = config.map_or(0, ConfigGeneration::get),
        "console: the card planned the core upgrade"
    );
    transition(
        c,
        &job.id,
        node,
        RolloutState::Installing,
        Move {
            upgrade_id: Some(id.clone()),
            ..Move::default()
        },
    )
    .then_some(id)
}

/// Step 3: the start. Never success on its own: the card is `installing` until its restarted core reports.
async fn start(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str, id: &str) {
    let job = &s.job;
    if let Some(code) = target_refusal(c, &job.created_by, node, "core") {
        refused_before_start(c, s, node, code);
        return;
    }
    let Some(target) = target(s) else {
        return;
    };
    let post = op(
        HttpMethod::Post,
        format!("{UPGRADES_PATH}/{id}/start"),
        ActionGroup::CoreUpgrade,
        Some(key(
            &job.id,
            node,
            s.rollout.attempt.max(1),
            "upgrade-start",
        )),
    );
    match call(link, node, post).await {
        Call::Ok(r) => {
            let consistent = upgrade_view(&r, Some(id), target).is_some();
            tracing::info!(
                f.deployment_job_id = %job.id,
                f.node_id = %node,
                f.upgrade_id = %id,
                f.consistent = consistent,
                "console: the card accepted the core upgrade's start; waiting for its restart"
            );
            transition(
                c,
                &job.id,
                node,
                RolloutState::Installing,
                Move {
                    upgrade_started: Some(true),
                    // a start answer that breaks SEAM-17's rules is not believed either way
                    code: (!consistent).then(outcome_unknown).flatten(),
                    ..Move::default()
                },
            );
        }
        // sent, no answer: the card may be restarting already; its record decides on the reconnect
        Call::Wait(WaitReason::ChannelUnavailable, Some(code)) => {
            lost(c, s, node, true, Some(code_name(code)));
        }
        other => settle_before_start(c, s, node, other),
    }
}

/// Step 5: reads the card's operation `id` and applies it (module doc). The card's channel is live.
async fn reconcile(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str, id: &str) {
    let job = &s.job;
    let Some(target) = target(s) else {
        return;
    };
    let get = op(
        HttpMethod::Get,
        format!("{UPGRADES_PATH}/{id}"),
        ActionGroup::CoreUpgrade,
        None,
    );
    let r = match call(link, node, get).await {
        Call::Ok(r) => r,
        Call::Wait(WaitReason::ChannelUnavailable, _) => {
            lost(c, s, node, true, None);
            return;
        }
        // busy, or the card asked to back off: read again next pass
        Call::Wait(..) => return,
        Call::Refused(code) => {
            return uncertain(
                c,
                s,
                node,
                &format!("the card refused the read ({})", code_name(code)),
            );
        }
    };
    let Some(v) = upgrade_view(&r, Some(id), target) else {
        return uncertain(c, s, node, "the card's view breaks SEAM-17 §3.15's rules");
    };
    let loaded = v.loaded_digest_after_restart.map(|d| d.to_string());
    use CoreUpgradeState as U;
    match v.state {
        U::Planned => {
            // the start never reached the card: replay it under its same key
            if to_installing(c, s, node)
                && let Some(s) = snapshot(c, &job.id, node)
            {
                start(c, link, &s, node, id).await;
            }
        }
        U::Started | U::Draining | U::Installing | U::Restarting | U::Committing => {
            // the card's work in progress
            to_installing(c, s, node);
        }
        U::Completed => {
            let o = link.observed(node);
            let hello_loaded = o.as_ref().map(|o| o.loaded_core);
            let pending = o
                .as_ref()
                .is_some_and(|o| o.pending_operations.iter().any(|p| p.to_text() == id));
            // SEAM-23 INV-CON-31: active only from the reconnected card's loaded digest, the record's and the HELLO's
            if v.loaded_digest_after_restart == Some(target)
                && hello_loaded == Some(target)
                && !pending
            {
                tracing::info!(
                    f.deployment_job_id = %job.id,
                    f.node_id = %node,
                    f.upgrade_id = %id,
                    f.loaded_digest = %target,
                    "console: the reconnected card runs the target core; the core upgrade is active"
                );
                if to_installing(c, s, node) {
                    transition(
                        c,
                        &job.id,
                        node,
                        RolloutState::Active,
                        Move {
                            loaded_digest: Some(target.to_string()),
                            disconnected: Some(None),
                            ..Move::default()
                        },
                    );
                }
            } else {
                tracing::warn!(
                    f.deployment_job_id = %job.id,
                    f.node_id = %node,
                    f.upgrade_id = %id,
                    f.view_loaded = loaded.as_deref().unwrap_or(""),
                    f.hello_loaded = %hello_loaded.map(|d| d.to_string()).unwrap_or_default(),
                    f.pending = pending,
                    "console: the card reports the core upgrade completed but its session does not run the target \
                     core; the outcome is unknown"
                );
                uncertain(c, s, node, "completed, contradicted by the card's HELLO");
            }
        }
        U::ActivationUncertain => uncertain(c, s, node, "the card reports activation_uncertain"),
        U::FailedBeforeBoundary | U::FailedAfterBoundary | U::RevertedUncommitted => {
            let code = card_code(v.failure.as_ref().and_then(|p| p.detail_code.as_deref()));
            tracing::warn!(
                f.deployment_job_id = %job.id,
                f.node_id = %node,
                f.upgrade_id = %id,
                f.state = v.state.as_str(),
                f.code = %code,
                f.loaded_digest = loaded.as_deref().unwrap_or(""),
                "console: the card reports the core upgrade failed"
            );
            if to_installing(c, s, node) {
                transition(
                    c,
                    &job.id,
                    node,
                    RolloutState::Failed,
                    Move {
                        code: Some(code),
                        loaded_digest: loaded,
                        disconnected: Some(None),
                        ..Move::default()
                    },
                );
            }
        }
        U::Cancelled => {
            if to_installing(c, s, node) {
                transition(
                    c,
                    &job.id,
                    node,
                    RolloutState::Failed,
                    Move {
                        code: Some(code_name(err::ERR_CANCELLED)),
                        disconnected: Some(None),
                        ..Move::default()
                    },
                );
            }
        }
    }
}

/// The outcome cannot be established from what the card said: `waiting` with `ERR_OUTCOME_UNKNOWN` (never `active`,
/// never `failed`), read again after [`UNCERTAIN_RECHECK_MS`].
fn uncertain(c: &Console, s: &Snapshot, node: &str, why: &str) {
    tracing::warn!(
        f.deployment_job_id = %s.job.id,
        f.node_id = %node,
        f.upgrade_id = s.rollout.upgrade_id.as_deref().unwrap_or(""),
        f.reason = why,
        "console: core upgrade outcome unknown; reconciled again later"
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
