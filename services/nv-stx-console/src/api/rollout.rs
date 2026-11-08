//! WP-D1-02 E2: the deployment executor (SEAM-23 §3.18.2; nv-stx3's rulings of 8 November 2026). It moves each card's
//! rollout of a `stage` job along the edges of `schemas/records/con/rollout-states.v1.json`: `desired` → `downloading`
//! → `verifying` → `staged` or `failed`, through the card's channel-delegable upload routes (the card serves them as
//! the binding's console delegate, E1). Every move is one durable batch: the rollout record, the job's state when it
//! changes, and the C1 record `con.rollout.state_changed`.
//!
//! - **Bytes.** The cached `.nvx` is re-read and checked against its entry's `stream_sha256` and `size` before any
//!   byte is served (nv-stx3's condition 2). A mismatch is the console's own integrity fault: the entry is
//!   quarantined in the same batch as `downloading` → `failed` (`CON_PACKAGE_INTEGRITY`), and no chunk is sent. Chunks
//!   are [`CHUNK_BYTES`], one inline body each.
//! - **Reconcile before resend.** Every step's `operation_key` is derived from the job, the card, the attempt and the
//!   step, so a pass after a lost answer replays the same reserve (the card answers the session it reserved), reads
//!   that session's ranges, and sends only the chunks it does not hold.
//! - **Refusals** split on the SEAM-20 retry class of the card's code: `reconcile` (and a timeout or a lost channel)
//!   is `waiting`/`channel_unavailable`, never `failed` and never a resend first; `backoff`/`reselect` is
//!   `waiting`/`transfer_slots` (`channel_busy` for the per-device queue), resumed by digest and offset; any other
//!   class is `failed` with the code, after a best-effort `DELETE` of the card's upload session so nothing stays
//!   reserved.
//! - **Job.** `created` becomes `running` at the first move, and `completed` (every card `staged`) or
//!   `completed_with_failures` once every card is terminal.

use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::envelope::{BodyDescriptor, ChannelResponse, HttpMethod, RequestHeader};
use nv_stx_errors::{ErrorCode, RetryClass, con, err, mgt};
use nv_stx_mgmt_api::package::UPLOADS_PATH;
use nv_stx_telemetry::audit::kinds::CON_ROLLOUT_STATE_CHANGED;
use nv_stx_telemetry::audit::proto::ConRolloutStateChanged;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::{DeploymentJobId, NodeId, PackageUploadId};
use tokio::sync::oneshot;

use super::channel::{Channels, HTTP_TTL_MS, HttpOp};
use super::enroll::now_ms;
use super::{Console, audit};
use crate::store::{CacheEntry, DeploymentJob, DeviceRollout, Enrollment, Rec};

/// One chunk's bytes: an inline body (at most `MAX_INLINE_BODY`, 64 KiB) with room for the frame's other keys.
pub(crate) const CHUNK_BYTES: usize = 60 * 1024;
/// How often the executor looks for work.
pub(crate) const TICK: Duration = Duration::from_millis(500);
/// How long one call may wait for its answer: the session's own ttl closes it first, so this only bounds a session
/// that never answers or closes.
const CALL_WAIT: Duration = Duration::from_millis(HTTP_TTL_MS + 5_000);
/// How often, and how many times per pass, a `verifying` card's session is read.
const VERIFY_POLL: Duration = Duration::from_millis(200);
const VERIFY_POLLS: u32 = 50;

/// SEAM-23 §3.18.2 `RolloutState` (codes and names from `rollout-states.v1.json`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RolloutState {
    Desired = 1,
    Waiting = 2,
    Downloading = 3,
    Verifying = 4,
    Staged = 5,
    Installing = 6,
    Active = 7,
    Failed = 8,
    Cancelled = 9,
}

impl RolloutState {
    pub(crate) const ALL: [Self; 9] = [
        Self::Desired,
        Self::Waiting,
        Self::Downloading,
        Self::Verifying,
        Self::Staged,
        Self::Installing,
        Self::Active,
        Self::Failed,
        Self::Cancelled,
    ];

    pub(crate) const fn code(self) -> u32 {
        self as u32
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Desired => "desired",
            Self::Waiting => "waiting",
            Self::Downloading => "downloading",
            Self::Verifying => "verifying",
            Self::Staged => "staged",
            Self::Installing => "installing",
            Self::Active => "active",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub(crate) fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.name() == s)
    }

    /// Terminal for a `stage` job.
    const fn is_done(self) -> bool {
        matches!(self, Self::Staged | Self::Failed | Self::Cancelled)
    }
}

/// SEAM-23 §3.18.2 `WaitReason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitReason {
    RolloutTurn = 1,
    TransferSlots = 2,
    ChannelUnavailable = 3,
    ChannelBusy = 4,
    Dependencies = 5,
    OfflineSafety = 6,
    Drain = 7,
    OperatorPause = 8,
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

    pub(crate) const fn code(self) -> u32 {
        self as u32
    }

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

    /// The reasons this executor clears itself on its next pass (the others belong to later slices).
    const fn resumes(self) -> bool {
        matches!(
            self,
            Self::ChannelUnavailable | Self::ChannelBusy | Self::TransferSlots
        )
    }
}

/// SEAM-23 §3.18.2's edges (`rollout-states.v1.json`; `Installing` → `Cancelled` is not one).
pub(crate) const EDGES: [(RolloutState, RolloutState); 20] = {
    use RolloutState::{
        Active, Cancelled, Desired, Downloading, Failed, Installing, Staged, Verifying, Waiting,
    };
    [
        (Desired, Waiting),
        (Desired, Downloading),
        (Desired, Cancelled),
        (Waiting, Downloading),
        (Waiting, Installing),
        (Waiting, Cancelled),
        (Downloading, Waiting),
        (Downloading, Verifying),
        (Downloading, Failed),
        (Downloading, Cancelled),
        (Verifying, Staged),
        (Verifying, Failed),
        (Verifying, Cancelled),
        (Staged, Waiting),
        (Staged, Installing),
        (Staged, Cancelled),
        (Installing, Active),
        (Installing, Waiting),
        (Installing, Failed),
        (Failed, Desired),
    ]
};

pub(crate) fn is_edge(from: RolloutState, to: RolloutState) -> bool {
    EDGES.contains(&(from, to))
}

/// The channel group of an artifact kind's uploads (SEAM-17 §3.14 `ByArtifactKind`; nv-stx3's ruling): `core` is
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
    /// # Errors
    /// `CON_CHANNEL_DISCONNECTED` (no live session) or `CON_CHANNEL_BUSY` (it holds a command): nothing was sent.
    fn call(&self, node: &str, op: HttpOp)
    -> Result<oneshot::Receiver<ChannelResponse>, ErrorCode>;
}

impl CardLink for Channels {
    fn is_live(&self, node: &str) -> bool {
        Channels::is_live(self, node)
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
pub(crate) async fn run(console: std::sync::Arc<Console>) {
    let mut tick = tokio::time::interval(TICK);
    loop {
        tick.tick().await;
        step(&console, &console.channels).await;
    }
}

/// One pass: every rollout of a `stage` job that is not terminal, one card after another.
pub(crate) async fn step(c: &Console, link: &dyn CardLink) {
    let work = c
        .store
        .read(|e: &Enrollment| {
            e.rollouts
                .iter()
                .filter(|r| {
                    RolloutState::from_name(&r.state).is_some_and(|s| {
                        matches!(
                            s,
                            RolloutState::Desired
                                | RolloutState::Waiting
                                | RolloutState::Downloading
                                | RolloutState::Verifying
                        )
                    })
                })
                .filter(|r| {
                    e.jobs.iter().any(|j| {
                        j.id == r.job
                            && j.action == "stage"
                            && matches!(j.state.as_str(), "created" | "running")
                    })
                })
                .map(|r| (r.job.clone(), r.node_id.clone()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for (dj, node) in work {
        drive(c, link, &dj, &node).await;
    }
}

/// What one call came to.
#[derive(Debug)]
enum Call {
    /// A 2xx RESPONSE.
    Ok(Box<ChannelResponse>),
    /// Not this pass: the wait reason, and `ERR_OUTCOME_UNKNOWN` when the card said so.
    Wait(WaitReason, Option<&'static str>),
    /// A definite refusal the same request would meet again.
    Refused(ErrorCode),
}

async fn call(link: &dyn CardLink, node: &str, op: HttpOp) -> Call {
    let rx = match link.call(node, op) {
        Ok(rx) => rx,
        Err(c) if c == con::CON_CHANNEL_BUSY => return Call::Wait(WaitReason::ChannelBusy, None),
        Err(_) => return Call::Wait(WaitReason::ChannelUnavailable, None),
    };
    match tokio::time::timeout(CALL_WAIT, rx).await {
        Ok(Ok(r)) => classify(r),
        // a timeout or a lost session: the outcome is unknown, reconciled by the same keys on the next pass
        _ => Call::Wait(WaitReason::ChannelUnavailable, None),
    }
}

/// SEAM-20 classification of a RESPONSE (nv-stx3's three-way split).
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
            (code == err::ERR_OUTCOME_UNKNOWN).then_some("ERR_OUTCOME_UNKNOWN"),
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn code_name(c: ErrorCode) -> String {
    c.name()
        .map_or_else(|| format!("{:#x}", c.get()), str::to_owned)
}

/// The `operation_key` of `step` for `node` in job `dj` at `attempt`: the same on every pass, so a replay is answered
/// by the card's record of the first (reconcile by operation key).
fn key(dj: &str, node: &str, attempt: u16, step: &str) -> String {
    let d = digest(
        &SHA256,
        format!("nv-stx/con/rollout/v1\0{dj}\0{node}\0{attempt}\0{step}").as_bytes(),
    );
    format!("ik_{}", hex(d.as_ref().get(..20).unwrap_or_default()))
}

/// One card's work: its job, its rollout and the job's cache entry, read under the store lock.
struct Snapshot {
    job: DeploymentJob,
    rollout: DeviceRollout,
    entry: Option<CacheEntry>,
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
            let entry = e.cache.iter().find(|x| x.artifact == job.artifact).cloned();
            Some(Snapshot {
                job,
                rollout,
                entry,
            })
        })
        .ok()
        .flatten()
}

/// A move along an edge, with what it records.
#[derive(Default)]
struct Move {
    wait: Option<WaitReason>,
    code: Option<String>,
    /// The card's upload session, kept on the rollout from `verifying` on.
    upload_id: Option<String>,
    /// Quarantine the job's cache entry in the same batch (`CON_PACKAGE_INTEGRITY`).
    quarantine: bool,
}

/// Moves `node`'s rollout in `dj` to `to` (one batch: the rollout, the job when its state changes, the quarantined
/// entry, the C1 record). A move that is not an edge writes nothing.
fn transition(c: &Console, dj: &str, node: &str, to: RolloutState, mv: Move) -> bool {
    let now = now_ms();
    let done = c.store.transact(|e: &Enrollment| {
        let job = e
            .jobs
            .iter()
            .find(|j| j.id == dj)
            .ok_or(err::ERR_INTERNAL)?;
        let r = e
            .rollouts
            .iter()
            .find(|r| r.job == dj && r.node_id == node)
            .ok_or(err::ERR_INTERNAL)?;
        let from = RolloutState::from_name(&r.state).ok_or(err::ERR_INTERNAL)?;
        if !is_edge(from, to) {
            return Err(err::ERR_INTERNAL);
        }
        let (Ok(job_id), Ok(node_id)) = (DeploymentJobId::parse_text(dj), NodeId::parse_text(node))
        else {
            return Err(err::ERR_INTERNAL);
        };
        let attempt = r.attempt.max(1);
        let next = DeviceRollout {
            job: dj.to_owned(),
            node_id: node.to_owned(),
            state: to.name().to_owned(),
            wait_reason: mv.wait.map(|w| w.name().to_owned()),
            error_code: mv.code.clone(),
            upload_id: mv.upload_id.clone().or_else(|| r.upload_id.clone()),
            attempt,
            updated_unix_ms: now,
        };
        let mut recs = vec![Rec::Rollout(next)];
        // the job: running from the first move; completed (or with failures) once every card is terminal
        let done = e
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
        let state = if done.iter().all(|s| s.is_done()) {
            if done.iter().all(|s| *s == RolloutState::Staged) {
                "completed"
            } else {
                "completed_with_failures"
            }
        } else {
            "running"
        };
        if job.state != state {
            let mut j = job.clone();
            j.state = state.to_owned();
            j.revision = j.revision.saturating_add(1);
            recs.push(Rec::Job(j));
        }
        if mv.quarantine
            && let Some(x) = e.cache.iter().find(|x| x.artifact == job.artifact)
            && !x.quarantined
        {
            let mut q = x.clone();
            q.quarantined = true;
            recs.push(Rec::Cache(q));
        }
        recs.push(audit::record(
            e,
            c.store.console_id_bytes(),
            now,
            &audit::Draft {
                kind: CON_ROLLOUT_STATE_CHANGED,
                action: audit::ACTION_JOBS_ROLLOUT,
                who: audit::Who::System,
                what: audit::What::Job(*job_id.as_bytes()),
                refused: None,
                details: Some(Details::ConRolloutStateChanged(ConRolloutStateChanged {
                    job: job_id.as_bytes().to_vec(),
                    node_id: node_id.as_bytes().to_vec(),
                    from: from.code(),
                    to: to.code(),
                    wait_reason: mv.wait.map_or(0, WaitReason::code),
                    error_code: mv.code.clone().unwrap_or_default(),
                    attempt: u32::from(attempt),
                })),
            },
        )?);
        Ok((recs, from))
    });
    match done {
        Ok(from) => {
            tracing::info!(
                f.deployment_job_id = %dj,
                f.node_id = %node,
                f.from = from.name(),
                f.to = to.name(),
                f.code = mv.code.as_deref().unwrap_or(""),
                "console: rollout moved"
            );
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

async fn drive(c: &Console, link: &dyn CardLink, dj: &str, node: &str) {
    let Some(s) = snapshot(c, dj, node) else {
        return;
    };
    let Some(state) = RolloutState::from_name(&s.rollout.state) else {
        return;
    };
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
}

/// The cached bytes of `e`, only when they still match its digest and size (nv-stx3's condition 2).
fn cached_bytes(c: &Console, e: &CacheEntry) -> Option<Vec<u8>> {
    if e.quarantined {
        return None;
    }
    let b = std::fs::read(c.packages.cache_file(&e.artifact)?).ok()?;
    let same = u64::try_from(b.len()).ok() == Some(e.size)
        && hex(digest(&SHA256, &b).as_ref()) == e.stream_sha256;
    same.then_some(b)
}

fn view(r: &ChannelResponse) -> serde_json::Value {
    match &r.body {
        BodyDescriptor::Inline(b) => serde_json::from_slice(b).unwrap_or_default(),
        BodyDescriptor::Empty => serde_json::Value::Null,
    }
}

/// Whether `received` (the card's `[{start, end}]`) covers `[start, end)`.
fn covered(received: &serde_json::Value, start: usize, end: usize) -> bool {
    received.as_array().is_some_and(|rs| {
        rs.iter().any(|r| {
            let at = |k: &str| r[k].as_u64().and_then(|v| usize::try_from(v).ok());
            at("start").is_some_and(|s| s <= start) && at("end").is_some_and(|e| e >= end)
        })
    })
}

/// `downloading`: the cond-2 check, the reserve (replayed by key), the card's ranges, the missing chunks, complete.
async fn download(c: &Console, link: &dyn CardLink, s: &Snapshot, node: &str) {
    let (job, attempt) = (&s.job, s.rollout.attempt.max(1));
    let group = group_of(&job.artifact_kind);
    let k = |step: &str| key(&job.id, node, attempt, step);
    let Some((entry, bytes)) = s
        .entry
        .as_ref()
        .and_then(|e| cached_bytes(c, e).map(|b| (e, b)))
    else {
        tracing::warn!(
            f.deployment_job_id = %job.id,
            f.artifact = %job.artifact,
            "console: the cached package bytes no longer match their entry; quarantined, nothing sent"
        );
        transition(
            c,
            &job.id,
            node,
            RolloutState::Failed,
            Move {
                code: Some(code_name(con::CON_PACKAGE_INTEGRITY)),
                quarantine: true,
                ..Move::default()
            },
        );
        return;
    };
    let op = |method, path: String, step: Option<String>, headers, body| HttpOp {
        method,
        path,
        group,
        operation_key: step,
        headers,
        body,
    };
    let reservation = serde_json::json!({
        "artifact_kind": job.artifact_kind,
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
    // the card's answer is untrusted: only the canonical text of a PackageUploadId reaches a request path or the
    // rollout record (review M1)
    let Some(id) = view(&r)["upload_id"]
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
    let path = format!("{UPLOADS_PATH}/{id}");
    // reconcile: what the card holds of this session, before any chunk is sent
    let held = match call(
        link,
        node,
        op(HttpMethod::Get, path.clone(), None, Vec::new(), Vec::new()),
    )
    .await
    {
        Call::Ok(r) => view(&r),
        other => return settle(c, link, s, node, Some(&id), other).await,
    };
    // an expired or aborted session never completes: a definite refusal (nv-stx3's case 1, upload-expired), the
    // session released and the card failed from downloading, never left verifying (review H1)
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
    if held["state"] == "open" {
        for start in (0..bytes.len()).step_by(CHUNK_BYTES) {
            let end = start.saturating_add(CHUNK_BYTES).min(bytes.len());
            if covered(&held["received"], start, end) {
                continue;
            }
            let chunk = bytes.get(start..end).unwrap_or_default();
            let put = op(
                HttpMethod::Put,
                format!("{path}/chunks/{start}"),
                Some(k(&format!("chunk-{start}"))),
                vec![(
                    RequestHeader::ChunkSha256,
                    hex(digest(&SHA256, chunk).as_ref()),
                )],
                chunk.to_vec(),
            );
            match call(link, node, put).await {
                Call::Ok(_) => {}
                other => return settle(c, link, s, node, Some(&id), other).await,
            }
        }
        let complete = op(
            HttpMethod::Post,
            format!("{path}/complete"),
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
            ..Move::default()
        },
    ) {
        verify(c, link, s, node, &id).await;
    }
}

/// The end of a `downloading` pass that did not reach `verifying` (nv-stx3's three-way split).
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
                    code: code.map(str::to_owned),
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
                Move {
                    code: Some(code_name(code)),
                    ..Move::default()
                },
            );
        }
    }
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
            headers: Vec::new(),
            body: Vec::new(),
        };
        match call(link, node, get).await {
            Call::Ok(r) => {
                let v = view(&r);
                match v["state"].as_str() {
                    Some("verified") => {
                        transition(c, &job.id, node, RolloutState::Staged, Move::default());
                        return;
                    }
                    // the session expired or was aborted after complete: it will never verify (review H1)
                    Some("expired" | "aborted") => {
                        transition(
                            c,
                            &job.id,
                            node,
                            RolloutState::Failed,
                            Move {
                                code: Some(code_name(mgt::MGT_UPLOAD_EXPIRED)),
                                ..Move::default()
                            },
                        );
                        return;
                    }
                    Some("failed") => {
                        let code = v["failure"]["code"]
                            .as_str()
                            .filter(|x| !x.is_empty() && x.len() <= 64)
                            .map_or_else(|| code_name(err::ERR_INTERNAL), str::to_owned);
                        transition(
                            c,
                            &job.id,
                            node,
                            RolloutState::Failed,
                            Move {
                                code: Some(code),
                                ..Move::default()
                            },
                        );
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
                    Move {
                        code: Some(code_name(code)),
                        ..Move::default()
                    },
                );
                return;
            }
            Call::Wait(..) => return,
        }
        tokio::time::sleep(VERIFY_POLL).await;
    }
}
