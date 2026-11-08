//! WP-D1-14 slice 8: deployment jobs, `S/deployment-jobs` (SEAM-23 §3.18 and §11; nv-stx3's ruling of 8 November
//! 2026 for the store families, the audit kind and the permissions).
//!
//! - **Routes.** `POST /v1/system/deployment-jobs` creates a job, `GET` lists them, `GET …/{dj}` shows one (each
//!   `console:jobs.run`), and `GET …/{dj}/devices` lists its per-card rollout states (`console:jobs.read`, a read).
//! - **Create.** `{artifact, action, targets: {devices}}` with one `Idempotency-Key` (SEAM-20 §3.14). The job freezes
//!   one artifact digest, which must be in the package cache with no failed precheck step (`CON_ARTIFACT_UNVERIFIED`
//!   otherwise), the action, and the resolved targets with the binding and credential generations each card holds.
//!   A device that is not registered, or whose credential is revoked, is excluded as `not_registered`; one that did not
//!   delegate the `packages` group is excluded as `not_delegated`. Exclusions are listed with their reason, never
//!   dropped (INV-CON-45). A job with no included target is refused (`CON_TARGET_INELIGIBLE`). At most
//!   [`MAX_TARGETS`] devices per job (`ERR_LIMIT_EXCEEDED` above it, never truncated) and [`MAX_JOBS`] jobs.
//! - **Not yet.** Only `stage` is created; `install`, `update`, `set_state` and `core_upgrade` are
//!   `ERR_FEATURE_PLANNED`, as are `groups` and `roles` selectors. Nothing is sent to a card in this slice: the job
//!   stays `created` and each card `desired` (its channel is live) or `waiting` (`channel_unavailable`) until the
//!   executor (a later slice) moves the bytes. No state is ever reported as staged before a card verified it.
//! - **Durability and audit.** The job, every rollout record, the cache entry's `pinned_by` and the C1 record
//!   `con.job.created` (action 26) are one durable batch before the 201; any failure writes nothing. The initial
//!   rollout states are creation, not transitions: no state-change record is written for them.

use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{ErrorCode, auz, con, err};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_telemetry::audit::kinds::CON_JOB_CREATED;
use nv_stx_telemetry::audit::proto::ConJobCreated;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{DeploymentJobId, NodeId};
use serde::{Deserialize, Serialize};

use super::enroll::{json, now_ms, parse, store_answer};
use super::{Answer, Console, Head, audit, channel, entropy, grants, packages};
use crate::store::{DeploymentJob, DeviceRollout, Enrollment, JobExclusion, JobTarget, Rec};

/// `S/deployment-jobs`.
pub(crate) const JOBS_PATH: &str = "/v1/system/deployment-jobs";
/// At most this many devices per job: the job, its rollout records, the cache entry and the audit record stay one
/// bounded batch (nv-stx3's ruling).
pub(crate) const MAX_TARGETS: usize = 64;
/// At most this many jobs (no retention or deletion yet).
const MAX_JOBS: usize = 1024;
/// `ConJobCreated.action`: 1 = stage.
const ACTION_STAGE: u32 = 1;

/// The create body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    artifact: String,
    action: String,
    targets: Selector,
}

/// §3.18.1 `TargetSelector`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selector {
    #[serde(default)]
    devices: Vec<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    roles: Vec<String>,
}

#[derive(Debug, Serialize)]
struct TargetView<'a> {
    node_id: &'a str,
    group_index: u32,
}

#[derive(Debug, Default, Serialize)]
struct Counts {
    desired: u32,
    waiting: u32,
    downloading: u32,
    verifying: u32,
    staged: u32,
    failed: u32,
}

#[derive(Debug, Serialize)]
struct JobView<'a> {
    id: &'a str,
    artifact: &'a str,
    artifact_kind: &'a str,
    action: &'a str,
    state: &'a str,
    revision: u64,
    created_by: &'a str,
    created_at: Rfc3339Millis,
    targets: Vec<TargetView<'a>>,
    excluded: &'a [JobExclusion],
    counts: Counts,
}

#[derive(Debug, Serialize)]
struct RolloutView<'a> {
    node_id: &'a str,
    state: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'a str>,
    attempt: u16,
    updated_at: Rfc3339Millis,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn job_view<'a>(j: &'a DeploymentJob, rollouts: &[DeviceRollout]) -> Option<JobView<'a>> {
    let mut counts = Counts::default();
    for r in rollouts.iter().filter(|r| r.job == j.id) {
        match r.state.as_str() {
            "desired" => counts.desired = counts.desired.saturating_add(1),
            "waiting" => counts.waiting = counts.waiting.saturating_add(1),
            "downloading" => counts.downloading = counts.downloading.saturating_add(1),
            "verifying" => counts.verifying = counts.verifying.saturating_add(1),
            "staged" => counts.staged = counts.staged.saturating_add(1),
            "failed" => counts.failed = counts.failed.saturating_add(1),
            _ => {}
        }
    }
    Some(JobView {
        id: &j.id,
        artifact: &j.artifact,
        artifact_kind: &j.artifact_kind,
        action: &j.action,
        state: &j.state,
        revision: j.revision,
        created_by: &j.created_by,
        created_at: Rfc3339Millis::from_unix_millis(j.created_unix_ms)?,
        targets: j
            .targets
            .iter()
            .map(|t| TargetView {
                node_id: &t.node_id,
                group_index: t.group_index,
            })
            .collect(),
        excluded: &j.excluded,
        counts,
    })
}

/// Routes `S/deployment-jobs…` behind the router's session and action gates.
pub(super) async fn route(
    head: &Head,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = grants::admit(session, console) {
        return Answer::Problem(code, None);
    }
    let rest = head
        .target
        .strip_prefix(JOBS_PATH)
        .unwrap_or_default()
        .to_owned();
    match (head.method.as_str(), rest.as_str()) {
        ("POST", "") => match packages::one_key(head) {
            Ok(key) => create(&key, body, session, console).await,
            Err(code) => Answer::Problem(code, None),
        },
        ("GET", "") => list(console),
        ("GET", r) => {
            let r = r.strip_prefix('/').unwrap_or_default();
            let (id, devices) = match r.strip_suffix("/devices") {
                Some(id) => (id, true),
                None => (r, false),
            };
            if DeploymentJobId::parse_text(id).is_err() {
                return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
            }
            if devices {
                rollouts(console, id)
            } else {
                show(console, id)
            }
        }
        _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
    }
}

fn list(console: &Console) -> Answer {
    let views = console.store.read(|e: &Enrollment| {
        e.jobs
            .iter()
            .map(|j| job_view(j, &e.rollouts).map(|v| serde_json::to_value(v).ok()))
            .collect::<Option<Option<Vec<_>>>>()
    });
    match views {
        Ok(Some(Some(items))) => json(200, &serde_json::json!({ "items": items })),
        Ok(_) => Answer::Problem(err::ERR_INTERNAL, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

fn show(console: &Console, id: &str) -> Answer {
    let found = console.store.read(|e: &Enrollment| {
        e.jobs
            .iter()
            .find(|j| j.id == id)
            .map(|j| job_view(j, &e.rollouts).map(|v| json(200, &v)))
    });
    match found {
        Ok(Some(Some(a))) => a,
        Ok(Some(None)) => Answer::Problem(err::ERR_INTERNAL, None),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

fn rollouts(console: &Console, id: &str) -> Answer {
    let found = console.store.read(|e: &Enrollment| {
        e.jobs.iter().any(|j| j.id == id).then(|| {
            e.rollouts
                .iter()
                .filter(|r| r.job == id)
                .map(|r| {
                    Some(RolloutView {
                        node_id: &r.node_id,
                        state: &r.state,
                        wait_reason: r.wait_reason.as_deref(),
                        error_code: r.error_code.as_deref(),
                        attempt: r.attempt,
                        updated_at: Rfc3339Millis::from_unix_millis(r.updated_unix_ms)?,
                    })
                    .and_then(|v| serde_json::to_value(v).ok())
                })
                .collect::<Option<Vec<_>>>()
        })
    });
    match found {
        Ok(Some(Some(items))) => json(200, &serde_json::json!({ "items": items })),
        Ok(Some(None)) => Answer::Problem(err::ERR_INTERNAL, None),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// The checked create request: the digest and the device IDs (distinct, at most [`MAX_TARGETS`]).
fn checked(req: CreateBody) -> Result<(ArtifactDigest, Vec<String>), ErrorCode> {
    match req.action.as_str() {
        "stage" => {}
        "install" | "update" | "set_state" | "core_upgrade" => {
            return Err(err::ERR_FEATURE_PLANNED);
        }
        _ => return Err(err::ERR_MALFORMED_MESSAGE),
    }
    if !req.targets.groups.is_empty() || !req.targets.roles.is_empty() {
        return Err(err::ERR_FEATURE_PLANNED);
    }
    let artifact =
        ArtifactDigest::from_str(&req.artifact).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    let devices = req.targets.devices;
    if devices.is_empty() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    if devices.len() > MAX_TARGETS {
        return Err(err::ERR_LIMIT_EXCEEDED);
    }
    let mut seen = HashSet::new();
    for d in &devices {
        if NodeId::parse_text(d).is_err() || !seen.insert(d.as_str()) {
            return Err(err::ERR_MALFORMED_MESSAGE);
        }
    }
    Ok((artifact, devices))
}

/// `POST S/deployment-jobs` (see the module documentation).
async fn create(
    key: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    let Some(req) = parse::<CreateBody>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (artifact, devices) = match checked(req) {
        Ok(v) => v,
        Err(code) => return Answer::Problem(code, None),
    };
    let owner = session.principal_id.to_text();
    let key_sha = hex(digest(&SHA256, format!("{owner}\0{key}").as_bytes()).as_ref());
    let request_sha = hex(digest(&SHA256, body).as_ref());
    let who = audit::Who::Admin {
        principal: *session.principal_id.as_bytes(),
        session: Some(*session.session_id.as_bytes()),
    };
    let (c, now) = (Arc::clone(console), now_ms());
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            if let Some(j) = e
                .jobs
                .iter()
                .find(|j| j.created_by == owner && j.idempotency_key_sha256 == key_sha)
            {
                // a replay answers the job it created; another body under the same key is refused
                return if j.request_sha256 == request_sha {
                    Ok((Vec::new(), j.id.clone()))
                } else {
                    Err(err::ERR_IDEMPOTENCY_KEY_REUSED)
                };
            }
            if e.jobs.len() >= MAX_JOBS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let text = artifact.to_string();
            let Some(entry) = e.cache.iter().find(|x| x.artifact == text) else {
                return Err(con::CON_ARTIFACT_UNVERIFIED);
            };
            if entry.quarantined || entry.precheck.steps.iter().any(|s| s.result == "fail") {
                return Err(con::CON_ARTIFACT_UNVERIFIED);
            }
            // a core artifact's uploads are core_upgrade's (SEAM-17 §3.14 ByArtifactKind, nv-stx3's ruling)
            let group = super::rollout::group_of(&entry.kind).name();
            let id = DeploymentJobId::generate(&mut entropy()).map_err(|_| err::ERR_INTERNAL)?;
            let dj = id.to_text();
            let mut targets = Vec::new();
            let mut excluded = Vec::new();
            let mut recs = Vec::new();
            for node_id in &devices {
                let exclude = |reason: &str| JobExclusion {
                    node_id: node_id.clone(),
                    reason: reason.to_owned(),
                    code: "CON_TARGET_INELIGIBLE".to_owned(),
                };
                let Some(d) = e.device(node_id).filter(|d| {
                    d.state == "registered" && channel::not_revoked(d, d.credential_generation)
                }) else {
                    excluded.push(exclude("not_registered"));
                    continue;
                };
                if !d.delegated_actions.iter().any(|a| a == group) {
                    excluded.push(exclude("not_delegated"));
                    continue;
                }
                targets.push(JobTarget {
                    node_id: node_id.clone(),
                    group_index: 0,
                    binding_generation: d.binding_generation,
                    credential_generation: d.credential_generation,
                });
                let live = c.channels.is_live(node_id);
                recs.push(Rec::Rollout(DeviceRollout {
                    job: dj.clone(),
                    node_id: node_id.clone(),
                    state: if live { "desired" } else { "waiting" }.to_owned(),
                    wait_reason: (!live).then(|| "channel_unavailable".to_owned()),
                    error_code: None,
                    upload_id: None,
                    attempt: 0,
                    updated_unix_ms: now,
                }));
            }
            if targets.is_empty() {
                return Err(con::CON_TARGET_INELIGIBLE);
            }
            let counts = (
                u32::try_from(targets.len()).map_err(|_| err::ERR_INTERNAL)?,
                u32::try_from(excluded.len()).map_err(|_| err::ERR_INTERNAL)?,
            );
            let mut pinned = entry.clone();
            pinned.pinned_by.push(dj.clone());
            let record = audit::record(
                e,
                c.store.console_id_bytes(),
                now,
                &audit::Draft {
                    kind: CON_JOB_CREATED,
                    action: audit::ACTION_JOBS_CREATE,
                    who,
                    what: audit::What::Job(*id.as_bytes()),
                    refused: None,
                    details: Some(Details::ConJobCreated(ConJobCreated {
                        job: id.as_bytes().to_vec(),
                        artifact: artifact.as_bytes().to_vec(),
                        action: ACTION_STAGE,
                        targets: counts.0,
                        excluded: counts.1,
                    })),
                },
            )?;
            let job = DeploymentJob {
                id: dj.clone(),
                artifact: text,
                artifact_kind: entry.kind.clone(),
                action: "stage".to_owned(),
                targets,
                excluded,
                state: "created".to_owned(),
                revision: 1,
                created_by: owner,
                idempotency_key_sha256: key_sha,
                request_sha256: request_sha,
                created_unix_ms: now,
            };
            recs.insert(0, Rec::Job(job));
            recs.push(Rec::Cache(pinned));
            recs.push(record);
            Ok((recs, dj))
        })
    })
    .await;
    match done {
        Ok(Ok(dj)) => {
            tracing::info!(
                f.deployment_job_id = %dj,
                f.principal_id = %session.principal_id.to_text(),
                "console: deployment job created"
            );
            let found = console.store.read(|e: &Enrollment| {
                e.jobs
                    .iter()
                    .find(|j| j.id == dj)
                    .and_then(|j| job_view(j, &e.rollouts).map(|v| json(201, &v)))
            });
            match found {
                Ok(Some(a)) => a,
                Ok(None) => Answer::Problem(err::ERR_INTERNAL, None),
                Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
            }
        }
        Ok(Err(e)) => store_answer(e, |code: ErrorCode| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}
