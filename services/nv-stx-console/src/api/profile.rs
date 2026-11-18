//! WP-D1-02 task 8 (DEV-1 task 8): profile deployment, a pinned set of provider and plugin digests installed on one card
//! in dependency order, nothing auto-installed. Each member is one ordinary `install` job ([`super::jobs`]), created one
//! at a time by the same code and checks as `POST S/deployment-jobs` with `action: "install"`, and run by the executor
//! ([`super::rollout`]); this module only orders the set and starts the next job when the last one completed.
//!
//! - `POST /v1/system/profile-deployments` (`Idempotency-Key`, `console:jobs.run`, as a job's create), body
//!   `{"targets": {"devices": ["nd_…"]}, "installs": [{"artifact": "sha256:…", "target_instance": "cp-0xx"}, …]}`.
//!   `target_instance` names a provider's hosted instance and is absent for a plugin (the card's plugin form, S2.7 3e
//!   B1; S2.6): the job rules refuse a plugin naming one, or a provider naming none, `MGT_FIELD_INVALID`.
//!   Every refusal answers a problem with **nothing recorded** (no profile, no job, no audit record), in order:
//!   - the body's shapes: unknown members, a missing device, a non-canonical `nd_…` or a malformed digest are
//!     `ERR_MALFORMED_MESSAGE`; more than one device `ERR_UNSUPPORTED` (one card, as an installation job); no install
//!     or more than [`MAX_INSTALLS`], or a digest listed twice, `MGT_FIELD_INVALID`;
//!   - the administrator's rights (`AUZ_DENIED`), then a replay: the same administrator, key and body answer the same
//!     profile; another body under the key is `ERR_IDEMPOTENCY_KEY_REUSED`;
//!   - each member cached (`CON_ARTIFACT_UNVERIFIED`) and installable, a `plugin` or `provider` (`MGT_FIELD_INVALID`,
//!     [`super::jobs::action_for`]);
//!   - **pinned set**: every `dependencies[]` entry of each member's verified manifest
//!     ([`super::import::cached_dependencies`]) is matched by a member of the set by digest and kind, else
//!     `DEP_DEPENDENCY_MISSING` (the missing digest is logged; SEAM-20 registers no detail key for it yet). A dependency
//!     already installed on the card must still be in the set: the console never installs, or assumes, anything the
//!     request does not pin;
//!   - order: a stable topological sort, dependencies first and ties in request order; a cycle is `MGT_FIELD_INVALID`;
//!   - each member's install job as [`super::jobs::prepare`] builds it in that order (its `InstallationCreate`
//!     `{release: {artifact_digest}, target_instance, expected_generation: "0", desired_state: "active"}` and its
//!     `check()`, the card checks, the roles, the artifact's precheck and re-hash): its refusal, or the code a job
//!     would be recorded `failed` with, refuses the profile.
//!
//!   Accepted, one batch records the profile (`0xC01A`, `running`) with its first step's job, that job's rollout and
//!   its C1 `con.job.created` record, and answers 201 with the profile's view. The profile's ID is a freshly minted
//!   `DeploymentJobId` (`dj_…`, no ID kind of its own); a step's job is created under the key [`step_key`] derives
//!   from the profile and the step, so a replay or a restart never creates a second job for a step.
//! - **Sequencer** ([`advance`], run after each executor pass): for each `running` profile, when the current step's job
//!   is `completed` the next step's job is created ([`super::jobs::prepare`] again, in the creator's name with its
//!   rights re-checked, the same C1 record); after the last, the profile is `completed`. A job that ended any other way
//!   (`failed`) fails the profile with that step's artifact and the card's code, and no further job is created. A
//!   step's create refused then (the creator lost the right, the card was revoked, the artifact evicted) fails the
//!   profile with its code. One step at a time; all state is in the store, so a restart resumes where it stood.
//! - `GET /v1/system/profile-deployments` and `GET …/{dj}` (`console:jobs.run`, as a job's reads): `{id, state, device,
//!   steps: [{artifact, target_instance, job, job_state}], failed, created_by, created_at}`.

use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_errors::{ErrorCode, auz, con, dep, err};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_types::id::{DeploymentJobId, NodeId};
use serde::{Deserialize, Serialize};

use super::enroll::{json, now_ms, parse, store_answer};
use super::jobs::{self, Prepared};
use super::rollout::{code_name, hex};
use super::{Answer, Console, entropy};
use crate::store::{Enrollment, ProfileDeployment, ProfileFailure, ProfileStep, Rec, TxnError};

/// The profile deployments (WP-D1-02 task 8).
pub(crate) const PROFILE_DEPLOYMENTS_PATH: &str = "/v1/system/profile-deployments";
/// The most members one profile pins.
pub(crate) const MAX_INSTALLS: usize = 32;
/// Profiles the console keeps (no retention policy yet, as jobs): more is `ERR_LIMIT_EXCEEDED`.
const MAX_PROFILES: usize = 1024;
const RUNNING: &str = "running";
const COMPLETED: &str = "completed";
const FAILED: &str = "failed";
/// The install action each step's job runs.
const INSTALL: &str = "install";

/// Which profile route a path names.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProfilePath<'a> {
    Collection,
    Item(&'a str),
}

/// The profile route `target` names, if any.
pub(crate) fn path(target: &str) -> Option<ProfilePath<'_>> {
    let rest = target.strip_prefix(PROFILE_DEPLOYMENTS_PATH)?;
    if rest.is_empty() {
        return Some(ProfilePath::Collection);
    }
    let id = rest.strip_prefix('/')?;
    (!id.is_empty() && !id.contains('/')).then_some(ProfilePath::Item(id))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    targets: Targets,
    installs: Vec<Install>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Targets {
    devices: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Install {
    artifact: String,
    /// A provider's hosted instance; absent for a plugin, which the card installs by its plugin form (S2.7 3e B1).
    #[serde(default)]
    target_instance: Option<String>,
}

/// The `POST S/deployment-jobs` body of a step's install job: one card, the card's v1 `InstallationCreate` at generation
/// 0 (module doc), naming `target_instance` only when the step has one. The job rules decide the form against the
/// cached kind ([`super::jobs`]): a plugin naming an instance, or a provider naming none, is `MGT_FIELD_INVALID`.
fn step_body(artifact: &str, device: &str, target_instance: Option<&str>) -> Vec<u8> {
    let mut v = serde_json::json!({
        "artifact": artifact,
        "targets": {"devices": [device]},
        "action": INSTALL,
        "create": {
            "release": {"artifact_digest": artifact},
            "expected_generation": "0",
            "desired_state": "active",
        },
    });
    if let Some(t) = target_instance {
        v["create"]["target_instance"] = t.into();
    }
    serde_json::to_vec(&v).unwrap_or_default()
}

/// The `Idempotency-Key` of step `index`'s job in profile `id`: the same on every pass and after a restart, so the job
/// of a step is created once. `ik_` and 40 lowercase hex digits.
pub(crate) fn step_key(id: &str, index: usize) -> String {
    let d = digest(
        &SHA256,
        format!("nv-stx/con/profile-step/v1\0{id}\0{index}").as_bytes(),
    );
    format!("ik_{}", hex(d.as_ref().get(..20).unwrap_or_default()))
}

/// One step's view.
#[derive(Debug, Serialize)]
struct StepView<'a> {
    artifact: &'a str,
    /// A provider step's instance; absent for a plugin step.
    #[serde(skip_serializing_if = "Option::is_none")]
    target_instance: Option<&'a str>,
    job: Option<&'a str>,
    /// The step's job's state (`created`, `running`, `completed`, `failed`), absent until it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    job_state: Option<&'a str>,
}

/// A profile's view.
#[derive(Debug, Serialize)]
struct ProfileView<'a> {
    id: &'a str,
    state: &'a str,
    device: &'a str,
    steps: Vec<StepView<'a>>,
    failed: Option<&'a ProfileFailure>,
    created_by: &'a str,
    created_at: Option<Rfc3339Millis>,
    revision: u64,
}

fn view<'a>(p: &'a ProfileDeployment, e: &'a Enrollment) -> ProfileView<'a> {
    ProfileView {
        id: &p.id,
        state: &p.state,
        device: &p.device,
        steps: p
            .steps
            .iter()
            .map(|s| StepView {
                artifact: &s.artifact,
                target_instance: s.target_instance.as_deref(),
                job: s.job.as_deref(),
                job_state: s
                    .job
                    .as_deref()
                    .and_then(|dj| e.jobs.iter().find(|j| j.id == dj).map(|j| j.state.as_str())),
            })
            .collect(),
        failed: p.failed.as_ref(),
        created_by: &p.created_by,
        created_at: Rfc3339Millis::from_unix_millis(p.created_unix_ms),
        revision: p.revision,
    }
}

fn answer_profile(status: u16, c: &Console, id: &str) -> Answer {
    c.store
        .read(|e: &Enrollment| {
            e.profiles
                .iter()
                .find(|p| p.id == id)
                .map_or(Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None), |p| {
                    json(status, &view(p, e))
                })
        })
        .unwrap_or(Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None))
}

/// `GET S/profile-deployments`.
pub(super) fn list(c: &Console) -> Answer {
    c.store
        .read(|e: &Enrollment| {
            let items: Vec<ProfileView<'_>> = e.profiles.iter().map(|p| view(p, e)).collect();
            json(200, &serde_json::json!({ "items": items }))
        })
        .unwrap_or(Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None))
}

/// `GET S/profile-deployments/{dj}`; an unknown or malformed ID is the concealed 404.
pub(super) fn get(c: &Console, id: &str) -> Answer {
    if DeploymentJobId::parse_text(id).is_err() {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    answer_profile(200, c, id)
}

/// `POST S/profile-deployments` (module doc) by `principal` in its console session `session` under `key`.
pub(super) async fn create(
    c: &Arc<Console>,
    principal: String,
    session: Option<[u8; 16]>,
    key: String,
    body: Vec<u8>,
) -> Answer {
    let c = Arc::clone(c);
    super::audit::blocking(move || create_blocking(&c, &principal, session, &key, &body))
        .await
        .unwrap_or(Answer::Problem(err::ERR_INTERNAL, None))
}

/// The members' install order (module doc): `deps[i]` lists the members `i` depends on; dependencies first, ties in
/// request order. `None` on a cycle.
pub(crate) fn order(deps: &[Vec<usize>]) -> Option<Vec<usize>> {
    let mut placed = vec![false; deps.len()];
    let mut out = Vec::with_capacity(deps.len());
    while out.len() < deps.len() {
        // the first unplaced member (request order) whose dependencies are all placed
        let next = (0..deps.len()).find(|&i| {
            !placed.get(i).copied().unwrap_or(true)
                && deps
                    .get(i)
                    .is_some_and(|d| d.iter().all(|&j| placed.get(j).copied().unwrap_or(false)))
        })?;
        if let Some(p) = placed.get_mut(next) {
            *p = true;
        }
        out.push(next);
    }
    Some(out)
}

/// A refusal with nothing recorded: logged with its code, answered as a problem.
fn refuse(code: ErrorCode, why: &'static str) -> Answer {
    tracing::info!(f.code = %code_name(code), f.reason = why, "console: profile deployment refused; nothing recorded");
    Answer::Problem(code, None)
}

/// The create's body (module doc); `session` is the administrator's console session, the `con.job.created` actor's.
#[allow(clippy::too_many_lines)]
pub(crate) fn create_blocking(
    c: &Console,
    principal: &str,
    session: Option<[u8; 16]>,
    key: &str,
    body: &[u8],
) -> Answer {
    // the body's shapes, before anything is read
    let Some(req) = parse::<CreateBody>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let devices = &req.targets.devices;
    if devices.is_empty()
        || devices
            .iter()
            .any(|d| !NodeId::parse_text(d).is_ok_and(|n| n.to_text() == *d))
        || req
            .installs
            .iter()
            .any(|i| !jobs::artifact_text_ok(&i.artifact))
    {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    // one card, as an installation job (nv-stx3's ruling of 10 November 2026)
    let [device] = devices.as_slice() else {
        return refuse(err::ERR_UNSUPPORTED, "more than one device");
    };
    if req.installs.is_empty() || req.installs.len() > MAX_INSTALLS {
        return super::field_invalid("installs", "/installs".to_owned(), "1 to 32 installs");
    }
    for (i, a) in req.installs.iter().enumerate() {
        if req
            .installs
            .get(..i)
            .is_some_and(|before| before.iter().any(|b| b.artifact == a.artifact))
        {
            return super::field_invalid(
                "installs.artifact",
                format!("/installs/{i}/artifact"),
                "each artifact digest at most once",
            );
        }
    }
    let request_sha = hex(digest(&SHA256, body).as_ref());
    // the administrator's rights first: a refused caller learns nothing of the profiles or the cache
    if let Err(code) = jobs::rights(c, principal) {
        return refuse(code, "rights");
    }
    // a replay answers the profile its key created (SEAM-20 INV-ERR-14)
    let replay = c.store.read(|e: &Enrollment| {
        e.profiles
            .iter()
            .find(|p| p.created_by == principal && p.idempotency_key == key)
            .map(|p| (p.id.clone(), p.request_sha256 == request_sha))
    });
    match replay {
        Ok(Some((id, true))) => return answer_profile(201, c, &id),
        Ok(Some((_, false))) => return Answer::Problem(err::ERR_IDEMPOTENCY_KEY_REUSED, None),
        Ok(None) => {}
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
    // each member cached and installable (the codes a job's create gives)
    let kinds = c.store.read(|e: &Enrollment| {
        req.installs
            .iter()
            .map(|i| {
                e.cache
                    .iter()
                    .find(|x| x.artifact == i.artifact)
                    .map(|x| x.kind.clone())
            })
            .collect::<Vec<_>>()
    });
    let Ok(kinds) = kinds else {
        return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None);
    };
    let mut member_kinds = Vec::with_capacity(kinds.len());
    for k in kinds {
        let Some(k) = k else {
            return refuse(con::CON_ARTIFACT_UNVERIFIED, "a member is not cached");
        };
        if let Err(code) = jobs::action_for(Some(INSTALL), Some(&k), None) {
            return refuse(code, "a member is not installable");
        }
        member_kinds.push(k);
    }
    // the pinned set: every dependency a member's verified manifest declares is a member, by digest and kind
    let mut deps: Vec<Vec<usize>> = Vec::with_capacity(req.installs.len());
    for (i, m) in req.installs.iter().enumerate() {
        let declared = match super::import::cached_dependencies(c, &m.artifact) {
            Ok(d) => d,
            Err(code) => return refuse(code, "a member's manifest"),
        };
        let mut mine = Vec::with_capacity(declared.len());
        for d in declared {
            let found = req.installs.iter().enumerate().position(|(j, x)| {
                x.artifact == d.artifact_digest
                    && member_kinds.get(j).map(String::as_str) == Some(d.artifact_kind.as_str())
            });
            let Some(j) = found else {
                // nothing is auto-installed: a dependency outside the set refuses the whole profile
                tracing::info!(
                    f.artifact = %m.artifact,
                    f.missing = %d.artifact_digest,
                    f.missing_kind = d.artifact_kind.as_str(),
                    f.member = i,
                    "console: profile deployment refused: a dependency is not in the pinned set; nothing recorded"
                );
                return Answer::Problem(dep::DEP_DEPENDENCY_MISSING, None);
            };
            mine.push(j);
        }
        deps.push(mine);
    }
    let Some(order) = order(&deps) else {
        tracing::info!(
            "console: profile deployment refused: its dependencies form a cycle; nothing recorded"
        );
        return super::field_invalid(
            "installs",
            "/installs".to_owned(),
            "the members' dependencies form no cycle",
        );
    };
    let Ok(id) = DeploymentJobId::generate(&mut entropy()) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let id = id.to_text();
    let steps: Vec<ProfileStep> = order
        .iter()
        .filter_map(|&i| req.installs.get(i))
        .map(|m| ProfileStep {
            artifact: m.artifact.clone(),
            target_instance: m.target_instance.clone(),
            job: None,
        })
        .collect();
    // every step's job as an ordinary create builds it, in install order: any refusal refuses the profile; the first
    // step's is recorded now
    let mut first: Option<Prepared> = None;
    for (k, s) in steps.iter().enumerate() {
        let p = match jobs::prepare(
            c,
            principal,
            &step_key(&id, k),
            &step_body(&s.artifact, device, s.target_instance.as_deref()),
        ) {
            Ok(p) => p,
            Err(r) => {
                tracing::info!(
                    f.artifact = %s.artifact,
                    f.code = %code_name(r.code),
                    "console: profile deployment refused for a step's install job; nothing recorded"
                );
                return r.answer();
            }
        };
        if let Some(code) = p.refused {
            return refuse(code, "a step's artifact");
        }
        if k == 0 {
            first = Some(p);
        }
    }
    let Some(first) = first else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let now = now_ms();
    let mut profile = ProfileDeployment {
        id: id.clone(),
        device: device.clone(),
        steps,
        state: RUNNING.to_owned(),
        failed: None,
        created_by: principal.to_owned(),
        created_unix_ms: now,
        updated_unix_ms: now,
        revision: 1,
        idempotency_key: key.to_owned(),
        request_sha256: request_sha.clone(),
    };
    if let Some(s) = profile.steps.first_mut() {
        s.job = Some(first.job.id.clone());
    }
    let written = c.store.transact(|e: &Enrollment| {
        // a concurrent create under the same key won: answer its profile
        if let Some(p) = e
            .profiles
            .iter()
            .find(|p| p.created_by == principal && p.idempotency_key == key)
        {
            return if p.request_sha256 == request_sha {
                Ok((Vec::new(), p.id.clone()))
            } else {
                Err(err::ERR_IDEMPOTENCY_KEY_REUSED)
            };
        }
        if e.profiles.len() >= MAX_PROFILES {
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        // one batch: the profile, its first step's job, rollout and con.job.created record
        let mut recs = jobs::records(e, c, &first, session)?;
        recs.push(Rec::Profile(profile.clone()));
        Ok((recs, profile.id.clone()))
    });
    match written {
        Ok(id) => {
            tracing::info!(
                f.profile_deployment_id = %id,
                f.node_id = %device,
                f.steps = profile.steps.len(),
                f.deployment_job_id = %first.job.id,
                "console: profile deployment recorded"
            );
            answer_profile(201, c, &id)
        }
        Err(e) => store_answer(e, |code| Answer::Problem(code, None)),
    }
}

/// What the current step of a `running` profile calls for.
enum Next {
    /// Its job is still running: nothing.
    Wait,
    /// Start step `index`.
    Start(usize),
    /// Every step completed.
    Complete,
    /// The step's job ended unsuccessfully (or is gone): fail with its artifact and code.
    Fail(String, String),
}

/// What profile `p` calls for in `e` (module doc).
fn next(p: &ProfileDeployment, e: &Enrollment) -> Next {
    let Some((k, dj)) = p
        .steps
        .iter()
        .enumerate()
        .rev()
        .find_map(|(k, s)| s.job.as_deref().map(|dj| (k, dj)))
    else {
        return Next::Start(0);
    };
    let artifact = p
        .steps
        .get(k)
        .map(|s| s.artifact.clone())
        .unwrap_or_default();
    let Some(job) = e.jobs.iter().find(|j| j.id == dj) else {
        return Next::Fail(artifact, code_name(err::ERR_INTERNAL));
    };
    match job.state.as_str() {
        "created" | "running" => Next::Wait,
        "completed" if k + 1 == p.steps.len() => Next::Complete,
        "completed" => Next::Start(k + 1),
        // any other terminal state: the card's code from the job's rollout
        _ => {
            let code = e
                .rollouts
                .iter()
                .find(|r| r.job == dj)
                .and_then(|r| r.error_code.clone())
                .unwrap_or_else(|| code_name(err::ERR_INTERNAL));
            Next::Fail(artifact, code)
        }
    }
}

/// One sequencer pass over every `running` profile (module doc). Blocking: a step's job create re-hashes its artifact.
pub(crate) fn advance(c: &Console) {
    let running = c
        .store
        .read(|e: &Enrollment| {
            e.profiles
                .iter()
                .filter(|p| p.state == RUNNING)
                .map(|p| p.id.clone())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for id in running {
        advance_one(c, &id);
    }
}

fn advance_one(c: &Console, id: &str) {
    let Ok(Some((p, todo))) = c.store.read(|e: &Enrollment| {
        e.profiles
            .iter()
            .find(|p| p.id == id && p.state == RUNNING)
            .map(|p| (p.clone(), next(p, e)))
    }) else {
        return;
    };
    match todo {
        Next::Wait => {}
        Next::Complete => settle(c, &p, COMPLETED, None),
        Next::Fail(artifact, code) => {
            settle(c, &p, FAILED, Some(ProfileFailure { artifact, code }))
        }
        Next::Start(k) => start(c, &p, k),
    }
}

/// Writes `p` (still at its read revision) as `state`, with `failed` when it failed.
fn settle(c: &Console, p: &ProfileDeployment, state: &str, failed: Option<ProfileFailure>) {
    let written: Result<(), TxnError<()>> = c.store.transact(|e: &Enrollment| {
        let cur = e
            .profiles
            .iter()
            .find(|x| x.id == p.id && x.revision == p.revision && x.state == RUNNING)
            .ok_or(())?;
        let mut upd = cur.clone();
        upd.state = state.to_owned();
        upd.failed.clone_from(&failed);
        upd.revision = cur.revision.saturating_add(1);
        upd.updated_unix_ms = now_ms();
        Ok((vec![Rec::Profile(upd)], ()))
    });
    match written {
        Ok(()) => tracing::info!(
            f.profile_deployment_id = %p.id,
            f.state = state,
            f.artifact = failed.as_ref().map_or("", |f| f.artifact.as_str()),
            f.code = failed.as_ref().map_or("", |f| f.code.as_str()),
            "console: profile deployment settled"
        ),
        Err(TxnError::Refused(())) => {}
        Err(_) => tracing::warn!(
            f.profile_deployment_id = %p.id,
            "console: profile deployment not settled (store unavailable); the next pass retries"
        ),
    }
}

/// Starts step `k` of `p`: its job, built as an ordinary create in the creator's name, recorded with the profile's
/// step in one batch. A refused create fails the profile with its code; a job recorded `failed` (the artifact rule)
/// fails it in the same batch.
fn start(c: &Console, p: &ProfileDeployment, k: usize) {
    let Some(s) = p.steps.get(k) else {
        return;
    };
    let key = step_key(&p.id, k);
    let body = step_body(&s.artifact, &p.device, s.target_instance.as_deref());
    let prepared = match jobs::prepare(c, &p.created_by, &key, &body) {
        Ok(x) => x,
        Err(r) => {
            tracing::info!(
                f.profile_deployment_id = %p.id,
                f.artifact = %s.artifact,
                f.code = %code_name(r.code),
                "console: a profile step's install job was refused; the profile fails"
            );
            settle(
                c,
                p,
                FAILED,
                Some(ProfileFailure {
                    artifact: s.artifact.clone(),
                    code: code_name(r.code),
                }),
            );
            return;
        }
    };
    let written = c.store.transact(|e: &Enrollment| {
        let cur = e
            .profiles
            .iter()
            .find(|x| x.id == p.id && x.revision == p.revision && x.state == RUNNING)
            .ok_or(None)?;
        if cur.steps.get(k).is_none_or(|x| x.job.is_some()) {
            return Err(None);
        }
        // the step's job once: a job already under its key (a replay) is linked, never created again
        let (mut recs, dj) =
            match jobs::replayed(e, &p.created_by, &key, &prepared.job.request_sha256)
                .map_err(Some)?
            {
                Some(dj) => (Vec::new(), dj),
                None => (
                    jobs::records(e, c, &prepared, None).map_err(Some)?,
                    prepared.job.id.clone(),
                ),
            };
        let mut upd = cur.clone();
        if let Some(x) = upd.steps.get_mut(k) {
            x.job = Some(dj.clone());
        }
        // a job recorded failed by the artifact rule fails the profile in the same batch
        if let Some(code) = prepared.refused.filter(|_| !recs.is_empty()) {
            upd.state = FAILED.to_owned();
            upd.failed = Some(ProfileFailure {
                artifact: s.artifact.clone(),
                code: code_name(code),
            });
        }
        upd.revision = cur.revision.saturating_add(1);
        upd.updated_unix_ms = now_ms();
        recs.push(Rec::Profile(upd));
        Ok((recs, dj))
    });
    match written {
        Ok(dj) => tracing::info!(
            f.profile_deployment_id = %p.id,
            f.step = k,
            f.artifact = %s.artifact,
            f.deployment_job_id = %dj,
            "console: profile step started"
        ),
        // the profile moved on under another writer: the next pass reads it again
        Err(TxnError::Refused(None)) => {}
        // the job's create was refused under the store lock (the job bound, a key reused): the profile fails
        Err(TxnError::Refused(Some(code))) => settle(
            c,
            p,
            FAILED,
            Some(ProfileFailure {
                artifact: s.artifact.clone(),
                code: code_name(code),
            }),
        ),
        Err(_) => tracing::warn!(
            f.profile_deployment_id = %p.id,
            f.step = k,
            "console: a profile step's job was not recorded (store unavailable); the next pass retries"
        ),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // a test module; SEAM-01 §3.11

    use super::*;

    #[test]
    fn order_is_dependencies_first_with_ties_in_request_order_and_refuses_a_cycle() {
        // 0 depends on 1, 2 on nothing, 1 on 2: 2, 1, 0
        assert_eq!(order(&[vec![1], vec![2], vec![]]), Some(vec![2, 1, 0]));
        // no dependencies: request order
        assert_eq!(order(&[vec![], vec![], vec![]]), Some(vec![0, 1, 2]));
        // 0 depends on 2; 1 free: 1 first (request order among the free), then 2, then 0
        assert_eq!(order(&[vec![2], vec![], vec![]]), Some(vec![1, 2, 0]));
        assert_eq!(order(&[vec![1], vec![0]]), None);
        assert_eq!(order(&[vec![0]]), None);
    }

    #[test]
    fn profile_paths_parse_and_step_keys_are_stable_and_distinct() {
        assert_eq!(
            path(PROFILE_DEPLOYMENTS_PATH),
            Some(ProfilePath::Collection)
        );
        assert_eq!(
            path("/v1/system/profile-deployments/dj_x"),
            Some(ProfilePath::Item("dj_x"))
        );
        assert_eq!(path("/v1/system/profile-deployments/"), None);
        assert_eq!(path("/v1/system/profile-deployments/dj_x/y"), None);
        assert_eq!(path("/v1/system/profile-deploymentsx"), None);
        assert_eq!(step_key("dj_a", 0), step_key("dj_a", 0));
        assert_ne!(step_key("dj_a", 0), step_key("dj_a", 1));
        assert_ne!(step_key("dj_a", 0), step_key("dj_b", 0));
        let k = step_key("dj_a", 3);
        assert!(nv_stx_mgmt_api::package::idempotency(&k).is_ok(), "{k}");
    }
}
