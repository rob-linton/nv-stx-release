//! WP-D1-02 slice 1: the deployment executor (SEAM-23 §3.17, §3.18.2). It moves each card's rollout of a `stage` job
//! `desired` → `downloading` → `verifying` → `staged` or `failed`, through the card's own channel-delegable upload
//! routes (reserve, chunks, complete, then the session read until the card's verification settles), which the card
//! serves as the binding's console delegate. Every move is one durable batch: the rollout, and the job when its state
//! changes. `staged` means the card verified and staged the artifact inert; nothing is installed or activated (PDE §4
//! L91, INV-CON-22).
//!
//! - **Revalidation first** (INV-CON-24; the XO's fail-closed rules of 9 November 2026). After `desired` → `downloading`
//!   and before the reserve, [`super::jobs::target_refusal`] (the creator still holds `console:jobs.run`, the card is
//!   still registered and not revoked, the kind's group still delegated) and [`super::jobs::artifact_refusal`] (a cache
//!   entry, a `verified` precheck, and the cached file re-hashed to the entry's `stream_sha256` and size) run again. A
//!   refusal is `downloading` → `failed` with its code, and nothing reaches the card.
//! - **Reconcile before resend.** Each step's `operation_key` is derived from the job, the card, the attempt and the
//!   step, so a later pass replays the same reserve (the card answers the session it reserved), reads that session's
//!   ranges and sends only the chunks the card does not hold (resume by digest and offset, §3.17).
//! - **Outcomes** (SEAM-20). A call never handed to the session (no live session, or the per-device queue full) is
//!   `waiting` (`channel_unavailable` / `channel_busy`) with nothing sent. A call handed over whose answer never came
//!   (timeout, session lost) or that the card answered `reconcile` is `waiting`/`channel_unavailable` with
//!   `ERR_OUTCOME_UNKNOWN` recorded: never `staged`, never `failed`, and never a resend before the replayed reserve.
//!   `backoff`/`reselect` is `waiting`/`transfer_slots`. Any other refusal is `failed` with the card's code, after a
//!   best-effort `DELETE` of the card's upload session so no staging stays reserved.
//! - **Job** (§3.18.4): `created` becomes `running` at the first move; `completed` when every card is `staged`,
//!   `failed` once every card is terminal and one failed (`failure_threshold` 1, §3.18.1's default).
//!
//! - **Core upgrade** (WP-D1-02 task 6; SEAM-23 §3.19 `JobAction::CoreUpgrade`, INV-CON-31): a `core_upgrade` job
//!   stages the core exactly as above (`artifact_kind = core`, group `core_upgrade`), then goes on `staged` →
//!   `installing` → `active`, `failed` or `waiting`, through the card's `S/upgrades` routes ([`upgrade`]). Its job is
//!   `completed` only when the card is `active`, which only the reconnected card's loaded digest gives.
//!
//! - **Plugin installation** (WP-D1-02 task 5; SEAM-23 §3.18.1 `JobAction::Install`, `Update`, `SetState`): an
//!   `install` or `update` job stages the release exactly as above, then goes on `staged` → `installing` → `active`,
//!   `installed`, `failed` or `waiting` through the card's `S/plugin-installations` route, its operation and its
//!   installation view ([`install`]); a `set_state` job delivers nothing and goes `desired` → `installing` directly.
//!   `active` comes only from the card's own installation saying `active`, `installed` (a plugin release staged and
//!   never activated) only from it saying `installed`; an accepted call or a succeeded operation alone is never
//!   activation (PDE §4 L91). Both are the job's terminal success.
//!
//! - **Service upgrade** (S1.10 slice 2, WP-D0-10 task 8; SEAM-23 §3.19): a `service_upgrade` job stages a
//!   `native-dependency` artifact exactly as above (group `packages`), then goes on `staged` → `installing` → `active`,
//!   `failed` or `waiting` through the card's `S/service-upgrades` routes (group `core_upgrade`; [`service_upgrade`]).
//!   Its `active` is the card's own `installed` record: the release is installed, never activated, and nothing
//!   restarts.
//!
//! Owed (later slices): retry with a new `attempt`, pause, resume, cancel, several cards per job, the `con.*` audit
//! records of each move (the console's SEAM-18 C1 path).

pub(crate) mod install;
pub(crate) mod service_upgrade;
pub(crate) mod upgrade;

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::envelope::{BodyDescriptor, ChannelResponse, HttpMethod, RequestHeader};
use nv_stx_errors::{ErrorCode, RetryClass, con, err, mgt, registry};
use nv_stx_mgmt_api::package::UPLOADS_PATH;
use nv_stx_types::id::PackageUploadId;
use tokio::sync::oneshot;

use super::Console;
use super::channel::{Channels, HTTP_TTL_MS, HttpOp, Observed};
use super::enroll::now_ms;
use super::jobs::{artifact_refusal, target_refusal};
use crate::store::{CacheEntry, DeploymentJob, DeviceRollout, Enrollment, Rec};

/// One chunk's bytes: one inline body (at most `MAX_INLINE_BODY`, 64 KiB) with room for the frame's other keys.
pub(crate) const CHUNK_BYTES: u64 = 60 * 1024;
/// How often the executor looks for work.
pub(crate) const TICK: Duration = Duration::from_millis(500);
/// How long one call may wait for its answer: the session's own ttl closes it first, so this only bounds a session
/// that neither answers nor closes.
const CALL_WAIT: Duration = Duration::from_millis(HTTP_TTL_MS + 5_000);
/// How often, and how many times per pass, a `verifying` card's session is read.
const VERIFY_POLL: Duration = Duration::from_millis(200);
const VERIFY_POLLS: u32 = 50;

/// SEAM-23 §3.18.2 `RolloutState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RolloutState {
    Desired,
    Waiting,
    Downloading,
    Verifying,
    Staged,
    Installing,
    Active,
    /// Terminal for a plugin-installation job whose card answered its installation `installed`: the plugin release
    /// staged on the card and never activated (the card's plugin create, S2.7 3e B1). Never `active`.
    Installed,
    Failed,
    Cancelled,
}

impl RolloutState {
    pub(crate) const ALL: [Self; 10] = [
        Self::Desired,
        Self::Waiting,
        Self::Downloading,
        Self::Verifying,
        Self::Staged,
        Self::Installing,
        Self::Active,
        Self::Installed,
        Self::Failed,
        Self::Cancelled,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Desired => "desired",
            Self::Waiting => "waiting",
            Self::Downloading => "downloading",
            Self::Verifying => "verifying",
            Self::Staged => "staged",
            Self::Installing => "installing",
            Self::Active => "active",
            Self::Installed => "installed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub(crate) fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.name() == s)
    }

    /// Terminal for a `stage` job.
    pub(crate) const fn is_done(self) -> bool {
        matches!(self, Self::Staged | Self::Failed | Self::Cancelled)
    }

    /// Terminal for a job of `action`: a `core_upgrade`, `install`, `update` or `set_state` card is done only at
    /// `active`, `failed` or `cancelled`, and a plugin-installation card at `installed` too (`staged` is a step on its
    /// way, SEAM-23 §3.18.2).
    pub(crate) fn is_done_for(self, action: &str) -> bool {
        if activates(action) {
            matches!(self, Self::Active | Self::Failed | Self::Cancelled)
                || (self == Self::Installed && install::is_action(action))
        } else {
            self.is_done()
        }
    }

    /// Whether this is a terminal success of a job of `action` (§3.18.1): `staged` for `stage`; `active` for the
    /// others, or `installed` for a plugin-installation job (the card's own state for a staged plugin release).
    pub(crate) fn is_success_for(self, action: &str) -> bool {
        if !activates(action) {
            self == Self::Staged
        } else if install::is_action(action) {
            matches!(self, Self::Active | Self::Installed)
        } else {
            self == Self::Active
        }
    }
}

/// Whether a job of `action` goes on past `staged` to `installing` and `active`: `core_upgrade`, the
/// plugin-installation actions and `service_upgrade`.
pub(crate) fn activates(action: &str) -> bool {
    action == upgrade::ACTION || install::is_action(action) || action == service_upgrade::ACTION
}

/// SEAM-23 §3.18.2 `WaitReason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitReason {
    RolloutTurn,
    TransferSlots,
    ChannelUnavailable,
    ChannelBusy,
    Dependencies,
    OfflineSafety,
    Drain,
    OperatorPause,
}

impl WaitReason {
    pub(crate) const ALL: [Self; 8] = [
        Self::RolloutTurn,
        Self::TransferSlots,
        Self::ChannelUnavailable,
        Self::ChannelBusy,
        Self::Dependencies,
        Self::OfflineSafety,
        Self::Drain,
        Self::OperatorPause,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::RolloutTurn => "rollout_turn",
            Self::TransferSlots => "transfer_slots",
            Self::ChannelUnavailable => "channel_unavailable",
            Self::ChannelBusy => "channel_busy",
            Self::Dependencies => "dependencies",
            Self::OfflineSafety => "offline_safety",
            Self::Drain => "drain",
            Self::OperatorPause => "operator_pause",
        }
    }

    pub(crate) fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.name() == s)
    }

    /// The reasons this executor clears itself on a later pass (the others belong to later slices).
    const fn resumes(self) -> bool {
        matches!(
            self,
            Self::ChannelUnavailable | Self::ChannelBusy | Self::TransferSlots
        )
    }
}

/// The §3.18.2 edges this slice moves along, plus `downloading` → `failed` (a refusal before or during the transfer,
/// the brief's rule; the docs PR owes its row). `installing` → `cancelled` is never one.
const EDGES: [(RolloutState, RolloutState); 7] = {
    use RolloutState::{Desired, Downloading, Failed, Staged, Verifying, Waiting};
    [
        (Desired, Waiting),
        (Desired, Downloading),
        (Waiting, Downloading),
        (Downloading, Waiting),
        (Downloading, Verifying),
        (Downloading, Failed),
        (Verifying, Staged),
    ]
};

/// Whether the executor may move a rollout `from` → `to` (`verifying` → `failed` is §3.18.2's card rejection).
pub(crate) fn is_edge(from: RolloutState, to: RolloutState) -> bool {
    EDGES.contains(&(from, to)) || (from, to) == (RolloutState::Verifying, RolloutState::Failed)
}

/// The §3.18.2 edges a `core_upgrade` job adds after `staged` (WP-D1-02 task 6): the card's upgrade operation starts
/// (`staged` → `installing`), the channel drops during it (`installing` → `waiting`, reconciled by the operation),
/// a reconnect resumes it (`waiting` → `installing`, "reason cleared (post-staging)"), and only the card's own record
/// ends it (`installing` → `active` or `failed`). `installing` → `cancelled` is never one. `staged` → `failed` is the
/// revalidation's refusal before the card's operation is planned (the rule `downloading` → `failed` follows; the docs
/// PR owes its row).
const CORE_EDGES: [(RolloutState, RolloutState); 6] = {
    use RolloutState::{Active, Failed, Installing, Staged, Waiting};
    [
        (Staged, Installing),
        (Staged, Failed),
        (Installing, Waiting),
        (Waiting, Installing),
        (Installing, Active),
        (Installing, Failed),
    ]
};

/// The §3.18.2 edges a plugin-installation job (`install`, `update`, `set_state`; WP-D1-02 task 5) adds: the card's
/// installation call starts after staging (`staged` → `installing`) or, for `set_state`, which delivers nothing, from
/// `desired` or a cleared wait (`desired` → `installing`, the docs PR owes its row; `waiting` → `installing`); the
/// channel drops (`installing` → `waiting`, reconciled by the card's operation); only the card's operation and its
/// installation view, or its refusal, end it (`installing` → `active`, `installed` or `failed`). The revalidation
/// before the card's call refuses from `installing`. `installing` → `cancelled` is never one.
const PLUGIN_EDGES: [(RolloutState, RolloutState); 7] = {
    use RolloutState::{Active, Desired, Failed, Installed, Installing, Staged, Waiting};
    [
        (Staged, Installing),
        (Desired, Installing),
        (Waiting, Installing),
        (Installing, Waiting),
        (Installing, Active),
        (Installing, Installed),
        (Installing, Failed),
    ]
};

/// Whether a rollout of a job of `action` may move `from` → `to`: [`is_edge`], plus [`CORE_EDGES`] for `core_upgrade`
/// and `service_upgrade` (the same plan-start-read shape after staging, without the restart) and [`PLUGIN_EDGES`] for
/// the plugin-installation actions.
pub(crate) fn is_edge_for(action: &str, from: RolloutState, to: RolloutState) -> bool {
    is_edge(from, to)
        || ((action == upgrade::ACTION || action == service_upgrade::ACTION)
            && CORE_EDGES.contains(&(from, to)))
        || (install::is_action(action) && PLUGIN_EDGES.contains(&(from, to)))
}

/// The channel group of an artifact kind's uploads (SEAM-17 §3.14 `ByArtifactKind`, as the card checks it): `core` is
/// `core_upgrade`, every other kind `packages`.
pub(crate) fn group_of(kind: &str) -> ActionGroup {
    if kind == "core" {
        ActionGroup::CoreUpgrade
    } else {
        ActionGroup::Packages
    }
}

/// The executor's way to a card: whether its session is live, and one node-route call (the session's one outstanding
/// command). Tests use a scripted card.
pub(crate) trait CardLink: Send + Sync {
    fn is_live(&self, node: &str) -> bool;
    /// What `node`'s current live session's HELLO said (its mode, epoch, loaded core and pending operations), or
    /// `None` without one.
    fn observed(&self, node: &str) -> Option<Observed>;
    /// # Errors
    /// `CON_CHANNEL_DISCONNECTED` (no live session) or `CON_CHANNEL_BUSY` (it holds a command): nothing was sent.
    fn call(&self, node: &str, op: HttpOp)
    -> Result<oneshot::Receiver<ChannelResponse>, ErrorCode>;
}

impl CardLink for Channels {
    fn is_live(&self, node: &str) -> bool {
        Channels::is_live(self, node)
    }

    fn observed(&self, node: &str) -> Option<Observed> {
        Channels::observed(self, node)
    }

    fn call(
        &self,
        node: &str,
        op: HttpOp,
    ) -> Result<oneshot::Receiver<ChannelResponse>, ErrorCode> {
        self.send_http(node, op)
    }
}

/// Runs the executor over `console`'s live channels until the task is dropped.
pub(crate) async fn run(console: Arc<Console>) {
    let mut tick = tokio::time::interval(TICK);
    loop {
        tick.tick().await;
        step(&console, &console.channels).await;
    }
}

/// One pass: every rollout of a `stage`, `core_upgrade`, `install`, `update`, `set_state` or `service_upgrade` job that
/// is not terminal, one card after another.
pub(crate) async fn step(c: &Arc<Console>, link: &dyn CardLink) {
    let work = c
        .store
        .read(|e: &Enrollment| {
            e.rollouts
                .iter()
                .filter_map(|r| {
                    let job = e.jobs.iter().find(|j| {
                        j.id == r.job
                            && (j.action == "stage" || activates(&j.action))
                            && matches!(j.state.as_str(), "created" | "running")
                    })?;
                    let s = RolloutState::from_name(&r.state)?;
                    (!s.is_done_for(&job.action)).then(|| (r.job.clone(), r.node_id.clone()))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for (dj, node) in work {
        drive(c, link, &dj, &node).await;
    }
    // WP-D1-02 task 8: each running profile deployment starts its next step's job once the last one completed (a
    // step's create re-hashes its artifact, so off the runtime's threads)
    let c2 = Arc::clone(c);
    if tokio::task::spawn_blocking(move || super::profile::advance(&c2))
        .await
        .is_err()
    {
        tracing::warn!(
            "console: the profile deployment pass ended abnormally; the next pass retries"
        );
    }
}

/// What one call came to.
#[derive(Debug)]
enum Call {
    /// A 2xx RESPONSE.
    Ok(Box<ChannelResponse>),
    /// Not this pass: the wait reason, and `ERR_OUTCOME_UNKNOWN` when the call may have reached the card.
    Wait(WaitReason, Option<ErrorCode>),
    /// A definite refusal the same request would meet again.
    Refused(ErrorCode),
}

async fn call(link: &dyn CardLink, node: &str, op: HttpOp) -> Call {
    let rx = match link.call(node, op) {
        Ok(rx) => rx,
        // never handed to a session: nothing was sent
        Err(c) if c == con::CON_CHANNEL_BUSY => return Call::Wait(WaitReason::ChannelBusy, None),
        Err(_) => return Call::Wait(WaitReason::ChannelUnavailable, None),
    };
    match tokio::time::timeout(CALL_WAIT, rx).await {
        Ok(Ok(r)) => classify(r),
        // handed over, no answer (a timeout or a lost session): the outcome is unknown (SEAM-20 INV-ERR-13), reconciled
        // by the same keys on a later pass
        _ => Call::Wait(
            WaitReason::ChannelUnavailable,
            Some(err::ERR_OUTCOME_UNKNOWN),
        ),
    }
}

/// The SEAM-20 classification of a RESPONSE.
fn classify(r: ChannelResponse) -> Call {
    let Some(e) = &r.error else {
        return if (200..300).contains(&r.http_status) {
            Call::Ok(Box::new(r))
        } else {
            Call::Refused(err::ERR_MALFORMED_MESSAGE)
        };
    };
    let Some(code) = ErrorCode::from_wire(e.code) else {
        return Call::Refused(err::ERR_MALFORMED_MESSAGE);
    };
    match u8::try_from(e.retry).ok().and_then(RetryClass::from_wire) {
        Some(RetryClass::Reconcile) => Call::Wait(
            WaitReason::ChannelUnavailable,
            Some(err::ERR_OUTCOME_UNKNOWN),
        ),
        Some(RetryClass::Backoff | RetryClass::Reselect) => Call::Wait(
            if code == con::CON_CHANNEL_BUSY {
                WaitReason::ChannelBusy
            } else {
                WaitReason::TransferSlots
            },
            None,
        ),
        _ => Call::Refused(code),
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn code_name(c: ErrorCode) -> String {
    c.name()
        .map_or_else(|| format!("{:#x}", c.get()), str::to_owned)
}

/// `ERR_OUTCOME_UNKNOWN`'s name, as a rollout records it (SEAM-20 INV-ERR-13).
fn outcome_unknown() -> Option<String> {
    Some(code_name(err::ERR_OUTCOME_UNKNOWN))
}

/// The card's answer body's bytes (none for an empty body).
fn body(r: &ChannelResponse) -> &[u8] {
    match &r.body {
        BodyDescriptor::Inline(b) => b,
        BodyDescriptor::Empty => &[],
    }
}

/// The `operation_key` of `step` for `node` in job `dj` at `attempt`: the same on every pass, so a replay is answered
/// by the card's record of the first (reconcile by operation key). `ik_` and 40 lowercase hex digits (SEAM-17 §3.14's
/// 16-128 bytes of `[A-Za-z0-9._~-]`).
pub(crate) fn key(dj: &str, node: &str, attempt: u16, step: &str) -> String {
    let d = digest(
        &SHA256,
        format!("nv-stx/con/rollout/v1\0{dj}\0{node}\0{attempt}\0{step}").as_bytes(),
    );
    format!("ik_{}", hex(d.as_ref().get(..20).unwrap_or_default()))
}

/// One card's work: its job and rollout, read under the store lock.
struct Snapshot {
    job: DeploymentJob,
    rollout: DeviceRollout,
}

fn snapshot(c: &Console, dj: &str, node: &str) -> Option<Snapshot> {
    c.store
        .read(|e: &Enrollment| {
            let job = e.jobs.iter().find(|j| j.id == dj)?.clone();
            let rollout = e
                .rollouts
                .iter()
                .find(|r| r.job == dj && r.node_id == node)?
                .clone();
            Some(Snapshot { job, rollout })
        })
        .ok()
        .flatten()
}

/// A move along an edge, with what it records. The upgrade fields are kept from the record unless set here.
#[derive(Default)]
struct Move {
    wait: Option<WaitReason>,
    code: Option<String>,
    /// The card's upload session.
    upload_id: Option<String>,
    verified_bytes: Option<u64>,
    /// The card's `CoreUpgrade` operation (`op_…`).
    upgrade_id: Option<String>,
    /// The start was sent.
    upgrade_started: Option<bool>,
    /// The loaded core the card reported after its restart.
    loaded_digest: Option<String>,
    /// `Some(t)` records the disconnect at `t`, `Some(None)` clears it.
    disconnected: Option<Option<u64>>,
    /// The card's installation (`in_…`) and its operation (`op_…`).
    installation_id: Option<String>,
    operation_id: Option<String>,
    /// The installation generation the card reported active.
    effective_generation: Option<u64>,
    /// The warning codes of the card's installation answer.
    warnings: Option<Vec<String>>,
}

/// The job state its rollouts give (§3.18.4): `completed` when every card reached the action's terminal success
/// (`staged` for `stage`, `active` for `core_upgrade`, `active` or `installed` for a plugin installation), `failed`
/// when every card is terminal and one did not, else `running`.
pub(crate) fn job_state(action: &str, states: &[RolloutState]) -> &'static str {
    if states.iter().all(|s| s.is_done_for(action)) {
        if states.iter().all(|s| s.is_success_for(action)) {
            "completed"
        } else {
            "failed"
        }
    } else {
        "running"
    }
}

/// Moves `node`'s rollout in `dj` to `to`, or records progress when `to` is its state (`downloading`, and for a
/// `core_upgrade` job `installing` and `waiting`). One batch: the rollout and the job when its state changes. A move
/// that is not an edge writes nothing.
fn transition(c: &Console, dj: &str, node: &str, to: RolloutState, mv: Move) -> bool {
    let now = now_ms();
    let done = c.store.transact(|e: &Enrollment| {
        let job = e.jobs.iter().find(|j| j.id == dj).ok_or(())?;
        let r = e
            .rollouts
            .iter()
            .find(|r| r.job == dj && r.node_id == node)
            .ok_or(())?;
        let from = RolloutState::from_name(&r.state).ok_or(())?;
        let progress = from == to
            && (to == RolloutState::Downloading
                || (activates(&job.action)
                    && matches!(to, RolloutState::Installing | RolloutState::Waiting)));
        if !progress && !is_edge_for(&job.action, from, to) {
            return Err(());
        }
        let next = DeviceRollout {
            job: dj.to_owned(),
            node_id: node.to_owned(),
            state: to.name().to_owned(),
            wait_reason: mv.wait.map(|w| w.name().to_owned()),
            error_code: mv.code.clone(),
            upload_id: mv.upload_id.clone().or_else(|| r.upload_id.clone()),
            attempt: r.attempt.max(1),
            verified_bytes: mv.verified_bytes.unwrap_or(r.verified_bytes),
            updated_unix_ms: now,
            staged_unix_ms: if to == RolloutState::Staged && r.staged_unix_ms.is_none() {
                Some(now)
            } else {
                r.staged_unix_ms
            },
            upgrade_id: mv.upgrade_id.clone().or_else(|| r.upgrade_id.clone()),
            upgrade_started: mv.upgrade_started.unwrap_or(r.upgrade_started),
            loaded_digest: mv.loaded_digest.clone().or_else(|| r.loaded_digest.clone()),
            disconnected_unix_ms: mv.disconnected.unwrap_or(r.disconnected_unix_ms),
            installation_id: mv
                .installation_id
                .clone()
                .or_else(|| r.installation_id.clone()),
            operation_id: mv.operation_id.clone().or_else(|| r.operation_id.clone()),
            effective_generation: mv.effective_generation.or(r.effective_generation),
            warnings: mv.warnings.clone().unwrap_or_else(|| r.warnings.clone()),
        };
        let mut recs = vec![Rec::Rollout(next)];
        let states = e
            .rollouts
            .iter()
            .filter(|x| x.job == dj)
            .map(|x| {
                if x.node_id == node {
                    to
                } else {
                    RolloutState::from_name(&x.state).unwrap_or(RolloutState::Desired)
                }
            })
            .collect::<Vec<_>>();
        let state = job_state(&job.action, &states);
        if job.state != state {
            let mut j = job.clone();
            state.clone_into(&mut j.state);
            j.revision = j.revision.saturating_add(1);
            recs.push(Rec::Job(j));
        }
        Ok((recs, from))
    });
    match done {
        Ok(from) => {
            if from != to {
                tracing::info!(
                    f.deployment_job_id = %dj,
                    f.node_id = %node,
                    f.from = from.name(),
                    f.to = to.name(),
                    f.wait_reason = mv.wait.map_or("", WaitReason::name),
                    f.code = mv.code.as_deref().unwrap_or(""),
                    "console: rollout moved"
                );
            }
            true
        }
        Err(_) => {
            tracing::warn!(
                f.deployment_job_id = %dj,
                f.node_id = %node,
                f.to = to.name(),
                "console: rollout move not recorded"
            );
            false
        }
    }
}

fn failed(code: impl Into<String>) -> Move {
    Move {
        code: Some(code.into()),
        ..Move::default()
    }
}

async fn drive(c: &Arc<Console>, link: &dyn CardLink, dj: &str, node: &str) {
    let Some(s) = snapshot(c, dj, node) else {
        return;
    };
    let Some(state) = RolloutState::from_name(&s.rollout.state) else {
        return;
    };
    if s.job.action == upgrade::ACTION {
        // after the card staged the core, the job's work is the card's upgrade operation (SEAM-23 §3.19)
        if s.rollout.staged_unix_ms.is_some() || state == RolloutState::Staged {
            return upgrade::drive(c, link, &s, node, state).await;
        }
    }
    if s.job.action == service_upgrade::ACTION {
        // after the card staged the native dependency, the job's work is the card's service upgrade (S1.10)
        if s.rollout.staged_unix_ms.is_some() || state == RolloutState::Staged {
            return service_upgrade::drive(c, link, &s, node, state).await;
        }
    }
    if install::is_action(&s.job.action) {
        // after the card staged the release (set_state delivers nothing), the job's work is the card's installation
        // call (WP-D1-02 task 5)
        if !install::stages(&s.job.action)
            || s.rollout.staged_unix_ms.is_some()
            || state == RolloutState::Staged
        {
            return install::drive(c, link, &s, node, state).await;
        }
    }
    match state {
        RolloutState::Desired | RolloutState::Waiting => {
            let reason = s
                .rollout
                .wait_reason
                .as_deref()
                .and_then(WaitReason::from_name);
            if state == RolloutState::Waiting && !reason.is_some_and(WaitReason::resumes) {
                return;
            }
            if !link.is_live(node) {
                if state == RolloutState::Desired {
                    transition(
                        c,
                        dj,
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
            if transition(c, dj, node, RolloutState::Downloading, Move::default()) {
                download(c, link, &s, node).await;
            }
        }
        RolloutState::Downloading => download(c, link, &s, node).await,
        RolloutState::Verifying => {
            if let Some(id) = s.rollout.upload_id.clone() {
                verify(c, link, &s, node, &id).await;
            }
        }
        _ => {}
    }
    // a core (a release to install, a native dependency) the card staged in this pass goes on to its upgrade
    // (installation, service upgrade) in the same pass
    if activates(&s.job.action)
        && let Some(after) = snapshot(c, dj, node)
        && after.rollout.state == RolloutState::Staged.name()
    {
        if s.job.action == upgrade::ACTION {
            upgrade::drive(c, link, &after, node, RolloutState::Staged).await;
        } else if s.job.action == service_upgrade::ACTION {
            service_upgrade::drive(c, link, &after, node, RolloutState::Staged).await;
        } else {
            install::drive(c, link, &after, node, RolloutState::Staged).await;
        }
    }
}

/// The revalidation before any byte leaves (module doc): the entry whose re-hashed bytes the transfer sends, or the
/// refusal's code. The re-hash runs off the runtime's threads.
async fn revalidate(
    c: &Arc<Console>,
    job: &DeploymentJob,
    node: &str,
) -> Result<CacheEntry, ErrorCode> {
    let (c2, job2, node2) = (Arc::clone(c), job.clone(), node.to_owned());
    tokio::task::spawn_blocking(move || {
        target_refusal(&c2, &job2.created_by, &node2, &job2.artifact_kind)
            .map_or(Ok(()), Err)
            .and_then(|()| artifact_refusal(&c2, &job2.artifact))
            .and_then(|e| {
                // the frozen kind: an entry replaced under another kind is not the job's artifact
                if e.kind == job2.artifact_kind {
                    Ok(e)
                } else {
                    Err(con::CON_ARTIFACT_UNVERIFIED)
                }
            })
    })
    .await
    .unwrap_or(Err(err::ERR_INTERNAL))
}

fn view(r: &ChannelResponse) -> serde_json::Value {
    match &r.body {
        BodyDescriptor::Inline(b) => serde_json::from_slice(b).unwrap_or_default(),
        BodyDescriptor::Empty => serde_json::Value::Null,
    }
}

/// Whether `received` (the card's `[{start, end}]`) covers `[start, end)`.
fn covered(received: &serde_json::Value, start: u64, end: u64) -> bool {
    received.as_array().is_some_and(|rs| {
        rs.iter().any(|r| {
            r["start"].as_u64().is_some_and(|s| s <= start)
                && r["end"].as_u64().is_some_and(|e| e >= end)
        })
    })
}

/// The bytes the card's `received` ranges cover, bounded by `total`.
fn held_bytes(received: &serde_json::Value, total: u64) -> u64 {
    received.as_array().map_or(0, |rs| {
        rs.iter()
            .filter_map(|r| Some(r["end"].as_u64()?.saturating_sub(r["start"].as_u64()?)))
            .fold(0u64, u64::saturating_add)
            .min(total)
    })
}

/// `[start, end)` of the cached file at `path`, read in place (never the whole artifact in memory).
fn read_range(path: &std::path::Path, start: u64, end: u64) -> Option<Vec<u8>> {
    let f = File::open(path).ok()?;
    let mut buf = vec![0u8; usize::try_from(end.checked_sub(start)?).ok()?];
    f.read_exact_at(&mut buf, start).ok()?;
    Some(buf)
}

/// `downloading`: the revalidation, the reserve (replayed by key), the card's ranges, the missing chunks, complete.
#[allow(clippy::too_many_lines)]
async fn download(c: &Arc<Console>, link: &dyn CardLink, s: &Snapshot, node: &str) {
    let (job, attempt) = (&s.job, s.rollout.attempt.max(1));
    let entry = match revalidate(c, job, node).await {
        Ok(e) => e,
        Err(code) => {
            tracing::warn!(
                f.deployment_job_id = %job.id,
                f.node_id = %node,
                f.artifact = %job.artifact,
                f.code = %code_name(code),
                "console: deployment refused before the transfer; nothing sent to the card"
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
    };
    let Some(path) = c.packages.cache_file(&entry.artifact) else {
        transition(
            c,
            &job.id,
            node,
            RolloutState::Failed,
            failed(code_name(con::CON_ARTIFACT_UNVERIFIED)),
        );
        return;
    };
    let group = group_of(&job.artifact_kind);
    let k = |step: &str| key(&job.id, node, attempt, step);
    let op = |method, path: String, step: Option<String>, headers, body| HttpOp {
        method,
        path,
        group,
        operation_key: step,
        expected_revision: None,
        headers,
        body,
    };
    let reservation = serde_json::json!({
        "artifact_kind": entry.kind,
        "release": {"package_id": entry.package_id, "release_id": entry.release_id, "version": entry.version},
        "expected_digest": entry.artifact,
        "total_size": entry.size,
    });
    let Ok(body) = serde_json::to_vec(&reservation) else {
        return;
    };
    let reserve = op(
        HttpMethod::Post,
        UPLOADS_PATH.to_owned(),
        Some(k("reserve")),
        Vec::new(),
        body,
    );
    let r = match call(link, node, reserve).await {
        Call::Ok(r) => r,
        other => return settle(c, link, s, node, None, other).await,
    };
    // the card's answer is untrusted: only the canonical text of a PackageUploadId reaches a request path or the record
    let v = view(&r);
    let Some(id) = v["upload_id"]
        .as_str()
        .and_then(|i| PackageUploadId::parse_text(i).ok())
        .map(|i| i.to_text())
    else {
        return settle(
            c,
            link,
            s,
            node,
            None,
            Call::Refused(err::ERR_MALFORMED_MESSAGE),
        )
        .await;
    };
    let max = v["max_chunk_bytes"]
        .as_u64()
        .filter(|m| *m > 0)
        .map_or(CHUNK_BYTES, |m| m.min(CHUNK_BYTES));
    let path_id = format!("{UPLOADS_PATH}/{id}");
    // reconcile: what the card holds of this session, before any chunk is sent
    let held = match call(
        link,
        node,
        op(
            HttpMethod::Get,
            path_id.clone(),
            None,
            Vec::new(),
            Vec::new(),
        ),
    )
    .await
    {
        Call::Ok(r) => view(&r),
        other => return settle(c, link, s, node, Some(&id), other).await,
    };
    // an expired or aborted session never completes: refused, the session released, the card failed from downloading
    if matches!(held["state"].as_str(), Some("expired" | "aborted")) {
        return settle(
            c,
            link,
            s,
            node,
            Some(&id),
            Call::Refused(mgt::MGT_UPLOAD_EXPIRED),
        )
        .await;
    }
    let mut acked = held_bytes(&held["received"], entry.size);
    transition(
        c,
        &job.id,
        node,
        RolloutState::Downloading,
        Move {
            upload_id: Some(id.clone()),
            verified_bytes: Some(acked),
            ..Move::default()
        },
    );
    if held["state"] == "open" {
        let mut start = 0u64;
        while start < entry.size {
            let end = start.saturating_add(max).min(entry.size);
            if !covered(&held["received"], start, end) {
                let Some(chunk) = read_range(&path, start, end) else {
                    return settle(
                        c,
                        link,
                        s,
                        node,
                        Some(&id),
                        Call::Refused(con::CON_ARTIFACT_UNVERIFIED),
                    )
                    .await;
                };
                let put = op(
                    HttpMethod::Put,
                    format!("{path_id}/chunks/{start}"),
                    Some(k(&format!("chunk-{start}"))),
                    vec![(
                        RequestHeader::ChunkSha256,
                        hex(digest(&SHA256, &chunk).as_ref()),
                    )],
                    chunk,
                );
                match call(link, node, put).await {
                    Call::Ok(_) => {
                        acked = acked.saturating_add(end - start).min(entry.size);
                    }
                    other => {
                        // the bytes the card acknowledged so far stay on the record
                        transition(
                            c,
                            &job.id,
                            node,
                            RolloutState::Downloading,
                            Move {
                                verified_bytes: Some(acked),
                                ..Move::default()
                            },
                        );
                        return settle(c, link, s, node, Some(&id), other).await;
                    }
                }
            }
            start = end;
        }
        let complete = op(
            HttpMethod::Post,
            format!("{path_id}/complete"),
            Some(k("complete")),
            Vec::new(),
            Vec::new(),
        );
        match call(link, node, complete).await {
            Call::Ok(_) => {}
            other => return settle(c, link, s, node, Some(&id), other).await,
        }
    }
    // complete accepted now or on an earlier pass (the session is completing, verified or failed)
    if transition(
        c,
        &job.id,
        node,
        RolloutState::Verifying,
        Move {
            upload_id: Some(id.clone()),
            verified_bytes: Some(entry.size),
            ..Move::default()
        },
    ) {
        verify(c, link, s, node, &id).await;
    }
}

/// The end of a `downloading` pass that did not reach `verifying`.
async fn settle(
    c: &Console,
    link: &dyn CardLink,
    s: &Snapshot,
    node: &str,
    upload: Option<&str>,
    outcome: Call,
) {
    let job = &s.job;
    match outcome {
        Call::Ok(_) => {}
        Call::Wait(reason, code) => {
            transition(
                c,
                &job.id,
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
            // no staging is left reserved on the card (best effort, logged)
            if let Some(id) = upload {
                let delete = HttpOp {
                    method: HttpMethod::Delete,
                    path: format!("{UPLOADS_PATH}/{id}"),
                    group: group_of(&job.artifact_kind),
                    operation_key: Some(key(&job.id, node, s.rollout.attempt.max(1), "delete")),
                    expected_revision: None,
                    headers: Vec::new(),
                    body: Vec::new(),
                };
                let deleted = matches!(call(link, node, delete).await, Call::Ok(_));
                tracing::info!(
                    f.deployment_job_id = %job.id,
                    f.node_id = %node,
                    f.deleted = deleted,
                    "console: refused upload session released"
                );
            }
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

/// A card's failure code text as recorded: a registered code's name, else `ERR_UNKNOWN_CODE` (the card's text is
/// untrusted and never stored as given).
fn card_code(text: Option<&str>) -> String {
    text.and_then(registry::lookup_name)
        .map_or_else(|| code_name(err::ERR_UNKNOWN_CODE), |e| e.name().to_owned())
}

/// `verifying`: reads the card's session until its verification settles; a lost answer leaves the card `verifying`
/// for the next pass (`verifying` → `waiting` is not an edge).
async fn verify(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str, id: &str) {
    let job = &s.job;
    for _ in 0..VERIFY_POLLS {
        let get = HttpOp {
            method: HttpMethod::Get,
            path: format!("{UPLOADS_PATH}/{id}"),
            group: group_of(&job.artifact_kind),
            operation_key: None,
            expected_revision: None,
            headers: Vec::new(),
            body: Vec::new(),
        };
        match call(link, node, get).await {
            Call::Ok(r) => {
                let v = view(&r);
                match v["state"].as_str() {
                    // the card's own verification record: staged inert, never installed (INV-CON-22)
                    Some("verified") => {
                        transition(c, &job.id, node, RolloutState::Staged, Move::default());
                        return;
                    }
                    Some("expired" | "aborted") => {
                        transition(
                            c,
                            &job.id,
                            node,
                            RolloutState::Failed,
                            failed(code_name(mgt::MGT_UPLOAD_EXPIRED)),
                        );
                        return;
                    }
                    Some("failed") => {
                        let code = card_code(v["failure"]["code"].as_str());
                        transition(c, &job.id, node, RolloutState::Failed, failed(code));
                        return;
                    }
                    _ => {}
                }
            }
            Call::Refused(code) => {
                transition(
                    c,
                    &job.id,
                    node,
                    RolloutState::Failed,
                    failed(code_name(code)),
                );
                return;
            }
            Call::Wait(..) => return,
        }
        tokio::time::sleep(VERIFY_POLL).await;
    }
}
