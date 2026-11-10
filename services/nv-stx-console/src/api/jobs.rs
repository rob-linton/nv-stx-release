//! WP-D1-02 slice 1: the console's deployment jobs (SEAM-23 §3.18, §3.22 `S/deployment-jobs`). A job delivers one
//! cached package to one card over the card's channel ([`super::rollout`] runs it); it never installs or activates
//! anything (PDE §4 L91, INV-CON-22, -23).
//!
//! - `POST /v1/system/deployment-jobs` (`Idempotency-Key`, `console:jobs.run`), body
//!   `{"artifact": "sha256:…", "targets": {"devices": ["nd_…"]}, "action": "stage"}`: exactly one device and the
//!   `stage`, `core_upgrade` (WP-D1-02 task 6, SEAM-23 §3.19; with an optional `"drain": bool`, default `true`),
//!   `install`, `update` or `set_state` action (task 5, [`plugin_spec`]); groups, roles, several devices or another
//!   action are `ERR_UNSUPPORTED`. No `action` is `stage` (a core upgrade is always asked for by name). A
//!   `core_upgrade` of a cached artifact of another kind, or a plugin-installation action of a cached artifact that is
//!   not a `plugin` or `provider` (a `core` above all), is `MGT_FIELD_INVALID` with nothing recorded and nothing sent
//!   (INV-CON-31, SEAM-17 §3.14.2; [`action_for`]). A replay by the same administrator with the same body answers the
//!   same job; another body under the key is `ERR_IDEMPOTENCY_KEY_REUSED`.
//! - The plugin-installation actions carry what the card's call needs, frozen in the job ([`plugin_spec`]; anything
//!   else is `MGT_FIELD_INVALID`, with nothing recorded):
//!   - `install` and `update`: `"create"`, the card's v1 `InstallationCreate` (SEAM-17 owner ruling of 10 November
//!     2026: `{release: {artifact_digest}, target_instance, expected_generation, desired_state: "active"}`), checked
//!     with the card's own `InstallationCreate::check` (a member v1 does not serve, `initial_config` among them, is
//!     `ERR_UNSUPPORTED`), its `artifact_digest` the job's `artifact`. `expected_generation` is `"0"` for an
//!     `install` and at least `"1"` for an `update` (the card's activation writes `n + 1`, the job's
//!     `desired_generation`).
//!   - `set_state`: `"installation_id"` (`in_…`), `"desired_state"` (`enabled` or `disabled`; `removed` is a later
//!     slice, `ERR_UNSUPPORTED`) and `"expected_revision"` (the card's `If-Match`). The `artifact` is the
//!     installation's release, recorded only: nothing is delivered, and it need not be cached (disable never depends
//!     on the release, SEAM-17 INV-MGT-18).
//! - `GET /v1/system/deployment-jobs` and `GET …/{dj}` (`console:jobs.run`): the jobs, each with its per-card rollouts
//!   and their counts; `GET …/{dj}/devices` (`console:jobs.read`, a read): one job's per-card rollout states.
//!
//! Fail-closed create (the XO's rules of 9 November 2026), in order:
//! 1. **Rights.** The administrator holds `console:jobs.run` now (the router's gate and [`target_refusal`] again
//!    here): else `AUZ_DENIED`. The card is registered and neither removed nor revoked (`CON_TARGET_INELIGIBLE`), and
//!    its binding delegates every channel group the job uses ([`job_groups`]: `packages` to deliver a non-core
//!    artifact, `core_upgrade` for `core` and for every `core_upgrade` job, `installations` for `install`, `update`
//!    and `set_state`; `CON_ACTION_NOT_DELEGATED`). Any of these refuses the request with **no job recorded** and
//!    nothing sent.
//! 2. **Artifact** ([`artifact_refusal`]): a cache entry for the digest (`0xC00D`), its recorded precheck `verified`
//!    ([`precheck_refusal`]: no failed step; steps 2-4, 9-11 and 14 passed; steps 5-8 are the card's and never
//!    re-decided; the signature `verified`, or `not_required_development` on a PDK console with visibility
//!    `development`), and the cached file re-hashed to the entry's `stream_sha256` and size. A refusal here is
//!    **recorded**: the job `failed` and its card's rollout `failed` with the code (`CON_ARTIFACT_UNVERIFIED`,
//!    `CON_UNSIGNED_REJECTED` or `DEP_ARTIFACT_DIGEST_MISMATCH`), answered 201 with that job; no reserve or chunk ever
//!    reaches the card. Never `desired` or pending. A `set_state` job delivers no artifact and skips this rule.
//!
//! The executor re-runs both before its first call to the card (revalidation, INV-CON-24). The console's precheck is
//! never authority: the card runs its own full verification (INV-CON-20).
//!
//! A recorded job (`created` or `failed`) writes its C1 `con.job.created` record (SEAM-17 audit code 61, nv-stx3's
//! ruling of 9 November 2026) in the batch with the job and its rollout, so an unknown outcome reconciles by request ID.

use std::fs::File;
use std::io::{BufReader, Read};
use std::sync::Arc;

use aws_lc_rs::digest::{Context, SHA256, digest};
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_errors::{ErrorCode, auz, con, dep, err, mgt};
use nv_stx_mgmt_api::installation::{CreateRefusal, InstallationCreate};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_telemetry::audit::kinds::CON_JOB_CREATED;
use nv_stx_telemetry::audit::proto::ConJobCreated;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::{DeploymentJobId, InstallationId, NodeId, PrincipalId};
use serde::{Deserialize, Serialize};

use super::channel::{REMOVED, REVOKED};
use super::enroll::{json, now_ms, parse, store_answer};
use super::rollout::install::{DESIRED_STATES, INSTALL, SET_STATE, UPDATE};
use super::rollout::{RolloutState, code_name, group_of, hex};
use super::{Answer, Console, actions, audit, entropy};
use crate::store::{CacheEntry, DeploymentJob, DeviceRollout, Enrollment, ROLE_PDK, Rec};

/// The deployment jobs (SEAM-23 §3.22).
pub(crate) const DEPLOYMENT_JOBS_PATH: &str = "/v1/system/deployment-jobs";
/// `con.job.created`'s job kind for the `stage` action (the registry row's code 1).
const JOB_KIND_STAGE: u32 = 1;
/// `con.job.created`'s job kind for the `core_upgrade` action (code 2): the record names the operation the job runs.
const JOB_KIND_CORE_UPGRADE: u32 = 2;
/// `con.job.created`'s job kinds for the plugin-installation actions `install`, `update` and `set_state` (codes 3, 4
/// and 5, appended after `core_upgrade`).
const JOB_KIND_INSTALL: u32 = 3;
const JOB_KIND_UPDATE: u32 = 4;
const JOB_KIND_SET_STATE: u32 = 5;

/// The `con.job.created` job kind of `action` (SEAM-18 INV-TEL-43: the record names the operation the job runs).
fn job_kind(action: &str) -> u32 {
    match action {
        CORE_UPGRADE => JOB_KIND_CORE_UPGRADE,
        "install" => JOB_KIND_INSTALL,
        "update" => JOB_KIND_UPDATE,
        "set_state" => JOB_KIND_SET_STATE,
        _ => JOB_KIND_STAGE,
    }
}
/// Jobs the console keeps (no retention policy yet): more is `ERR_LIMIT_EXCEEDED`.
const MAX_JOBS: usize = 1024;
/// The precheck steps that must have passed (SEAM-19 §3.15 steps the console evaluates whatever its trust policy).
const MUST_PASS: [u8; 7] = [2, 3, 4, 9, 10, 11, 14];
/// Steps 12-13 read the trust policy: passed, or not evaluated when the console has none (the card decides them).
const TRUST_STEPS: [u8; 2] = [12, 13];
/// The card's own steps (5-8): never decided here.
const CARD_STEPS: [u8; 4] = [5, 6, 7, 8];

/// Which job route a path names.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum JobPath<'a> {
    Collection,
    Item(&'a str),
    Devices(&'a str),
}

/// The job route `target` names, if any.
pub(crate) fn path(target: &str) -> Option<JobPath<'_>> {
    let rest = target.strip_prefix(DEPLOYMENT_JOBS_PATH)?;
    if rest.is_empty() {
        return Some(JobPath::Collection);
    }
    let rest = rest.strip_prefix('/')?;
    match rest.split_once('/') {
        None if !rest.is_empty() => Some(JobPath::Item(rest)),
        Some((dj, "devices")) if !dj.is_empty() => Some(JobPath::Devices(dj)),
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    artifact: String,
    targets: Targets,
    #[serde(default)]
    action: Option<String>,
    /// `core_upgrade` only (SEAM-23 §3.18.1 `CoreUpgrade { drain }`); default `true`.
    #[serde(default)]
    drain: Option<bool>,
    /// `install` and `update` only: the card's v1 `InstallationCreate` (SEAM-23 §3.18.1 `Install { create }`).
    #[serde(default)]
    create: Option<serde_json::Value>,
    /// `set_state` only: the card's installation, its new `desired_state` and the revision it is pinned to.
    #[serde(default)]
    installation_id: Option<String>,
    #[serde(default)]
    desired_state: Option<String>,
    #[serde(default)]
    expected_revision: Option<String>,
}

/// The actions this console runs (SEAM-23 §3.18.1 `JobAction`, snake case).
const STAGE: &str = "stage";
const CORE_UPGRADE: &str = super::rollout::upgrade::ACTION;
/// The artifact kinds `/plugin-installations` may reference (SEAM-17 §3.14.2).
const INSTALLABLE_KINDS: [&str; 2] = ["plugin", "provider"];
/// The longest `expected_revision` a `set_state` job takes (it travels as request key 10, the card's `If-Match`).
const MAX_REVISION_BYTES: usize = 128;

/// The action a create runs and why one is refused before anything is recorded (SEAM-23 INV-CON-31, SEAM-17
/// INV-MGT-16): the requested `action` (absent: `stage`, as before; a core upgrade is always asked for by name)
/// against the cached artifact's `kind` (`None` when the digest is not cached).
/// - `core_upgrade` takes only a `core` artifact, and a plugin-installation action (`install`, `update`, `set_state`)
///   only a `plugin` or `provider` one: `MGT_FIELD_INVALID` (SEAM-17 §3.15's refusal of a non-core `artifact_kind`,
///   §3.14.2's of a non-installable one), checked before any other rule so the reason is the kind.
/// - Any other action is `ERR_UNSUPPORTED`.
/// - `drain` belongs to `core_upgrade` only: `MGT_FIELD_INVALID` beside another action.
pub(crate) fn action_for(
    action: Option<&str>,
    kind: Option<&str>,
    drain: Option<bool>,
) -> Result<&'static str, ErrorCode> {
    let action = match action {
        None => STAGE,
        Some(a) if a == STAGE => STAGE,
        Some(a) if a == CORE_UPGRADE => {
            // a cached artifact of another kind is never a core upgrade (an uncached one is recorded failed later)
            if kind.is_some_and(|k| k != "core") {
                return Err(mgt::MGT_FIELD_INVALID);
            }
            CORE_UPGRADE
        }
        Some(a) if [INSTALL, UPDATE, SET_STATE].contains(&a) => {
            // SEAM-23 INV-CON-31: a core never goes through plugin installation (nor any non-installable kind)
            if kind.is_some_and(|k| !INSTALLABLE_KINDS.contains(&k)) {
                return Err(mgt::MGT_FIELD_INVALID);
            }
            match a {
                INSTALL => INSTALL,
                UPDATE => UPDATE,
                _ => SET_STATE,
            }
        }
        Some(_) => return Err(err::ERR_UNSUPPORTED),
    };
    if drain.is_some() && action != CORE_UPGRADE {
        return Err(mgt::MGT_FIELD_INVALID);
    }
    Ok(action)
}

/// What a plugin-installation job freezes for the card's call (module doc).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PluginSpec {
    pub(crate) target_instance: Option<String>,
    pub(crate) expected_generation: Option<u64>,
    pub(crate) installation_id: Option<String>,
    pub(crate) desired_state: Option<String>,
    pub(crate) expected_revision: Option<String>,
}

/// The frozen spec of an `action` job, or why the request is refused with nothing recorded (module doc). The members
/// of another action are refused, never ignored.
fn plugin_spec(req: &CreateBody, action: &str) -> Result<PluginSpec, ErrorCode> {
    let set_state_members = req.installation_id.is_some()
        || req.desired_state.is_some()
        || req.expected_revision.is_some();
    match action {
        INSTALL | UPDATE => {
            if set_state_members {
                return Err(mgt::MGT_FIELD_INVALID);
            }
            let create = req.create.clone().ok_or(mgt::MGT_FIELD_INVALID)?;
            // the card's own type and checks: the console never sends a body the card's v1 contract refuses
            let create: InstallationCreate =
                serde_json::from_value(create).map_err(|_| mgt::MGT_FIELD_INVALID)?;
            match create.check() {
                Ok(()) => {}
                Err(CreateRefusal::Unsupported(_)) => return Err(err::ERR_UNSUPPORTED),
                Err(CreateRefusal::Field(_)) => return Err(mgt::MGT_FIELD_INVALID),
            }
            let n = create.expected_generation.get();
            if create.release.artifact_digest.to_string() != req.artifact
                || (action == INSTALL) != (n == 0)
            {
                return Err(mgt::MGT_FIELD_INVALID);
            }
            Ok(PluginSpec {
                target_instance: Some(create.target_instance),
                expected_generation: Some(n),
                ..PluginSpec::default()
            })
        }
        SET_STATE => {
            if req.create.is_some() {
                return Err(mgt::MGT_FIELD_INVALID);
            }
            let id = req
                .installation_id
                .as_deref()
                .and_then(|i| InstallationId::parse_text(i).ok())
                .map(|i| i.to_text())
                .filter(|i| Some(i.as_str()) == req.installation_id.as_deref())
                .ok_or(mgt::MGT_FIELD_INVALID)?;
            let desired = match req.desired_state.as_deref() {
                Some(d) if DESIRED_STATES.contains(&d) => d.to_owned(),
                // removal is DELETE with a teardown query: a later slice
                Some("removed") => return Err(err::ERR_UNSUPPORTED),
                _ => return Err(mgt::MGT_FIELD_INVALID),
            };
            // request key 10 is non-empty, header-safe text
            let revision = req
                .expected_revision
                .clone()
                .filter(|r| {
                    !r.is_empty()
                        && r.len() <= MAX_REVISION_BYTES
                        && r.bytes().all(|b| b.is_ascii_graphic())
                })
                .ok_or(mgt::MGT_FIELD_INVALID)?;
            Ok(PluginSpec {
                installation_id: Some(id),
                desired_state: Some(desired),
                expected_revision: Some(revision),
                ..PluginSpec::default()
            })
        }
        _ => {
            if req.create.is_some() || set_state_members {
                return Err(mgt::MGT_FIELD_INVALID);
            }
            Ok(PluginSpec::default())
        }
    }
}

/// Every channel group a job of `action` on an artifact of `kind` uses on the card: the kind's upload group to deliver
/// it (`stage`, `install`, `update`; `core_upgrade` always `core_upgrade`), and `installations` for the
/// plugin-installation actions (`set_state` delivers nothing, so that group only).
pub(crate) fn job_groups(action: &str, kind: &str) -> Vec<ActionGroup> {
    match action {
        CORE_UPGRADE => vec![ActionGroup::CoreUpgrade],
        SET_STATE => vec![ActionGroup::Installations],
        INSTALL | UPDATE => vec![group_of(kind), ActionGroup::Installations],
        _ => vec![group_of(kind)],
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Targets {
    #[serde(default)]
    devices: Vec<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    roles: Vec<String>,
}

/// Why `principal` may not act on `node` for an artifact of `kind` now, or `None`: the role holds `console:jobs.run`,
/// the card is registered, neither removed nor revoked, and delegates the kind's group. Reads only.
pub(crate) fn target_refusal(
    c: &Console,
    principal: &str,
    node: &str,
    kind: &str,
) -> Option<ErrorCode> {
    target_refusal_groups(c, principal, node, &[group_of(kind)])
}

/// [`target_refusal`] for an explicit set of channel `groups`, every one of which the card's binding must delegate.
pub(crate) fn target_refusal_groups(
    c: &Console,
    principal: &str,
    node: &str,
    groups: &[ActionGroup],
) -> Option<ErrorCode> {
    let Ok(p) = PrincipalId::parse_text(principal) else {
        return Some(auz::AUZ_DENIED);
    };
    let need = actions::required("POST", DEPLOYMENT_JOBS_PATH);
    match c.store.admin_role(p) {
        Ok(Some(role)) if actions::holds(role, need) => {}
        Ok(_) => return Some(auz::AUZ_DENIED),
        Err(_) => return Some(auz::AUZ_DEPENDENCY_UNAVAILABLE),
    }
    let verdict = c.store.read(|e: &Enrollment| match e.device(node) {
        None => Some(con::CON_TARGET_INELIGIBLE),
        Some(d) if d.state == REMOVED || d.state == REVOKED => Some(con::CON_TARGET_INELIGIBLE),
        Some(d) if !groups.iter().all(|g| d.delegates(g.name())) => {
            Some(con::CON_ACTION_NOT_DELEGATED)
        }
        Some(_) => None,
    });
    verdict.unwrap_or(Some(auz::AUZ_DEPENDENCY_UNAVAILABLE))
}

/// Why `e`'s recorded precheck is not `verified` for this console's role, or `None` (module doc, rule 2).
pub(crate) fn precheck_refusal(e: &CacheEntry, pdk: bool) -> Option<ErrorCode> {
    let result = |n: u8| {
        e.precheck
            .steps
            .iter()
            .find(|s| s.step == n)
            .map(|s| s.result.as_str())
    };
    let steps_ok = !e.precheck.steps.iter().any(|s| s.result == "fail")
        && MUST_PASS.iter().all(|n| result(*n) == Some("pass"))
        && TRUST_STEPS
            .iter()
            .all(|n| matches!(result(*n), Some("pass" | "not_evaluated")))
        && CARD_STEPS.iter().all(|n| result(*n).is_some());
    if !steps_ok {
        return Some(con::CON_ARTIFACT_UNVERIFIED);
    }
    let development = e.precheck.signature_status == "not_required_development"
        || e.precheck.development_only
        || e.visibility == "development";
    if !pdk && development {
        return Some(con::CON_UNSIGNED_REJECTED);
    }
    match e.precheck.signature_status.as_str() {
        "verified" => None,
        "not_required_development" if pdk && e.visibility == "development" => None,
        _ => Some(con::CON_ARTIFACT_UNVERIFIED),
    }
}

/// The cache entry of `artifact` whose precheck is `verified` and whose cached file re-hashes to it, or the refusal's
/// code (module doc, rule 2). Blocking: reads the whole file once.
pub(crate) fn artifact_refusal(c: &Console, artifact: &str) -> Result<CacheEntry, ErrorCode> {
    let entry = c
        .store
        .read(|e: &Enrollment| e.cache.iter().find(|x| x.artifact == artifact).cloned())
        .map_err(|_| auz::AUZ_DEPENDENCY_UNAVAILABLE)?
        .ok_or(con::CON_ARTIFACT_UNVERIFIED)?;
    if let Some(code) = precheck_refusal(&entry, c.store.identity().role == ROLE_PDK) {
        return Err(code);
    }
    let path = c
        .packages
        .cache_file(&entry.artifact)
        .ok_or(con::CON_ARTIFACT_UNVERIFIED)?;
    let file = File::open(&path).map_err(|_| con::CON_ARTIFACT_UNVERIFIED)?;
    let mut rd = BufReader::new(file);
    let mut ctx = Context::new(&SHA256);
    let mut n = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let k = rd
            .read(&mut buf)
            .map_err(|_| con::CON_ARTIFACT_UNVERIFIED)?;
        if k == 0 {
            break;
        }
        ctx.update(buf.get(..k).unwrap_or_default());
        n = n.saturating_add(u64::try_from(k).unwrap_or(u64::MAX));
    }
    if n != entry.size || hex(ctx.finish().as_ref()) != entry.stream_sha256 {
        tracing::warn!(
            f.artifact = %entry.artifact,
            f.size = n,
            "console: the cached package bytes do not hash to their entry; not sent"
        );
        return Err(dep::DEP_ARTIFACT_DIGEST_MISMATCH);
    }
    Ok(entry)
}

/// The `/{dj}` and `/devices` views of one card's rollout.
#[derive(Debug, Serialize)]
struct RolloutView<'a> {
    node_id: &'a str,
    state: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upload_id: Option<&'a str>,
    attempt: u16,
    verified_bytes: u64,
    updated_at: Option<Rfc3339Millis>,
    /// `core_upgrade`: the card's `CoreUpgrade` operation (`op_…`), once planned.
    #[serde(skip_serializing_if = "Option::is_none")]
    upgrade_id: Option<&'a str>,
    /// `core_upgrade`: the loaded core the card reported after its restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    loaded_digest: Option<&'a str>,
    /// `core_upgrade`: when the card's channel went away after the start (the reconnect timeout runs from here).
    #[serde(skip_serializing_if = "Option::is_none")]
    disconnected_at: Option<Rfc3339Millis>,
    /// `install`, `update`, `set_state`: the card's installation and its operation, once the card answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    installation_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_id: Option<&'a str>,
    /// `install`, `update`: the installation generation the card reported active.
    #[serde(skip_serializing_if = "Option::is_none")]
    effective_generation: Option<u64>,
    /// The warning codes of the card's answer (INV-CON-50).
    #[serde(skip_serializing_if = "no_warnings")]
    warnings: &'a [String],
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference to the field
fn no_warnings(w: &&[String]) -> bool {
    w.is_empty()
}

fn rollout_view(r: &DeviceRollout) -> RolloutView<'_> {
    RolloutView {
        node_id: &r.node_id,
        state: &r.state,
        wait_reason: r.wait_reason.as_deref(),
        error_code: r.error_code.as_deref(),
        upload_id: r.upload_id.as_deref(),
        attempt: r.attempt,
        verified_bytes: r.verified_bytes,
        updated_at: Rfc3339Millis::from_unix_millis(r.updated_unix_ms),
        upgrade_id: r.upgrade_id.as_deref(),
        loaded_digest: r.loaded_digest.as_deref(),
        disconnected_at: r
            .disconnected_unix_ms
            .and_then(Rfc3339Millis::from_unix_millis),
        installation_id: r.installation_id.as_deref(),
        operation_id: r.operation_id.as_deref(),
        effective_generation: r.effective_generation,
        warnings: &r.warnings,
    }
}

/// A job's view: its frozen spec, state, per-state counts and per-card rollouts.
#[derive(Debug, Serialize)]
struct JobView<'a> {
    deployment_job_id: &'a str,
    artifact: &'a str,
    artifact_kind: &'a str,
    action: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    drain: Option<bool>,
    /// The plugin-installation spec (module doc), the members of the job's action only.
    #[serde(skip_serializing_if = "Option::is_none")]
    target_instance: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    installation_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    desired_state: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_revision: Option<&'a str>,
    targets: &'a [String],
    desired_generation: u64,
    state: &'a str,
    revision: u64,
    created_by: &'a str,
    created_at: Option<Rfc3339Millis>,
    counts: std::collections::BTreeMap<&'a str, u32>,
    devices: Vec<RolloutView<'a>>,
}

fn job_view<'a>(j: &'a DeploymentJob, rollouts: &'a [DeviceRollout]) -> JobView<'a> {
    let mine: Vec<&DeviceRollout> = rollouts.iter().filter(|r| r.job == j.id).collect();
    let mut counts = std::collections::BTreeMap::new();
    for r in &mine {
        *counts.entry(r.state.as_str()).or_insert(0u32) += 1;
    }
    JobView {
        deployment_job_id: &j.id,
        artifact: &j.artifact,
        artifact_kind: &j.artifact_kind,
        action: &j.action,
        drain: j.drain,
        target_instance: j.target_instance.as_deref(),
        expected_generation: j.expected_generation,
        installation_id: j.installation_id.as_deref(),
        desired_state: j.desired_state.as_deref(),
        expected_revision: j.expected_revision.as_deref(),
        targets: &j.targets,
        desired_generation: j.desired_generation,
        state: &j.state,
        revision: j.revision,
        created_by: &j.created_by,
        created_at: Rfc3339Millis::from_unix_millis(j.created_unix_ms),
        counts,
        devices: mine.into_iter().map(rollout_view).collect(),
    }
}

fn answer_job(status: u16, c: &Console, dj: &str) -> Answer {
    c.store
        .read(|e: &Enrollment| {
            e.jobs
                .iter()
                .find(|j| j.id == dj)
                .map_or(Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None), |j| {
                    json(status, &job_view(j, &e.rollouts))
                })
        })
        .unwrap_or(Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None))
}

/// `POST S/deployment-jobs` (module doc) by `principal` in its console session `session` under `key`.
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

/// The create's body; `session` is the administrator's console session, the `con.job.created` actor's `session_id`.
#[allow(clippy::too_many_lines)]
pub(crate) fn create_blocking(
    c: &Console,
    principal: &str,
    session: Option<[u8; 16]>,
    key: &str,
    body: &[u8],
) -> Answer {
    let Some(req) = parse::<CreateBody>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let artifact_ok = req.artifact.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if !artifact_ok
        || req
            .targets
            .devices
            .iter()
            .any(|d| !NodeId::parse_text(d).is_ok_and(|n| n.to_text() == *d))
    {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    // this slice: one device, the stage or core_upgrade action (several cards, selectors and the other actions are
    // later slices)
    let [node] = req.targets.devices.as_slice() else {
        return Answer::Problem(
            if req.targets.devices.is_empty()
                && req.targets.groups.is_empty()
                && req.targets.roles.is_empty()
            {
                err::ERR_MALFORMED_MESSAGE
            } else {
                err::ERR_UNSUPPORTED
            },
            None,
        );
    };
    if !req.targets.groups.is_empty() || !req.targets.roles.is_empty() {
        return Answer::Problem(err::ERR_UNSUPPORTED, None);
    }
    let request_sha = hex(digest(&SHA256, body).as_ref());
    // rule 1, the administrator's rights first: a refused caller learns nothing of the jobs or the cache
    let need = actions::required("POST", DEPLOYMENT_JOBS_PATH);
    match PrincipalId::parse_text(principal).map(|p| c.store.admin_role(p)) {
        Ok(Ok(Some(role))) if actions::holds(role, need) => {}
        Ok(Err(_)) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
        _ => return Answer::Problem(auz::AUZ_DENIED, None),
    }
    // a replay answers the job its key created (SEAM-20 INV-ERR-14)
    let replay = c.store.read(|e: &Enrollment| {
        e.jobs
            .iter()
            .find(|j| j.created_by == principal && j.idempotency_key == key)
            .map(|j| (j.id.clone(), j.request_sha256 == request_sha))
    });
    match replay {
        Ok(Some((dj, true))) => return answer_job(201, c, &dj),
        Ok(Some((_, false))) => return Answer::Problem(err::ERR_IDEMPOTENCY_KEY_REUSED, None),
        Ok(None) => {}
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
    // the kind (for the card's group) comes from the entry when there is one; no entry is refused below, recorded
    let kind = c
        .store
        .read(|e: &Enrollment| {
            e.cache
                .iter()
                .find(|x| x.artifact == req.artifact)
                .map(|x| x.kind.clone())
        })
        .ok()
        .flatten();
    // the action against the kind (INV-CON-31): refused with nothing recorded and nothing sent
    let action = match action_for(req.action.as_deref(), kind.as_deref(), req.drain) {
        Ok(a) => a,
        Err(code) => {
            tracing::info!(
                f.node_id = %node,
                f.artifact = %req.artifact,
                f.action = req.action.as_deref().unwrap_or(""),
                f.kind = kind.as_deref().unwrap_or(""),
                f.code = %code_name(code),
                "console: deployment job refused for its action; nothing recorded"
            );
            return Answer::Problem(code, None);
        }
    };
    // what a plugin-installation action freezes for the card's call: refused with nothing recorded and nothing sent
    let spec = match plugin_spec(&req, action) {
        Ok(s) => s,
        Err(code) => {
            tracing::info!(
                f.node_id = %node,
                f.action = action,
                f.code = %code_name(code),
                "console: deployment job refused for its installation spec; nothing recorded"
            );
            return Answer::Problem(code, None);
        }
    };
    // a core upgrade's card check is the core_upgrade group's, also for a digest the cache does not hold
    let groups = job_groups(action, kind.as_deref().unwrap_or(""));
    // rule 1, the card: refused with nothing recorded and nothing sent
    if let Some(code) = target_refusal_groups(c, principal, node, &groups) {
        tracing::info!(
            f.node_id = %node,
            f.code = %code_name(code),
            "console: deployment job refused; nothing recorded"
        );
        return Answer::Problem(code, None);
    }
    // rule 2, the artifact: refused and recorded failed, nothing sent (set_state delivers nothing)
    let verdict = if action == SET_STATE {
        Ok(())
    } else {
        artifact_refusal(c, &req.artifact).map(|_| ())
    };
    let Ok(dj_id) = DeploymentJobId::generate(&mut entropy()) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let Ok(actor) = PrincipalId::parse_text(principal) else {
        return Answer::Problem(auz::AUZ_DENIED, None);
    };
    let dj = dj_id.to_text();
    let now = now_ms();
    let (job_state, rollout_state, code) = match &verdict {
        Ok(_) => ("created", RolloutState::Desired, None),
        Err(code) => ("failed", RolloutState::Failed, Some(code_name(*code))),
    };
    let job = DeploymentJob {
        id: dj.clone(),
        artifact: req.artifact.clone(),
        artifact_kind: kind.unwrap_or_default(),
        action: action.to_owned(),
        drain: (action == CORE_UPGRADE).then(|| req.drain.unwrap_or(true)),
        // install and update: the generation the card's activation writes, n + 1 (check() bounds n below 2^53 - 1)
        desired_generation: spec.expected_generation.map_or(1, |n| n.saturating_add(1)),
        target_instance: spec.target_instance,
        expected_generation: spec.expected_generation,
        installation_id: spec.installation_id,
        desired_state: spec.desired_state,
        expected_revision: spec.expected_revision,
        targets: vec![node.clone()],
        state: job_state.to_owned(),
        revision: 1,
        created_by: principal.to_owned(),
        created_unix_ms: now,
        idempotency_key: key.to_owned(),
        request_sha256: request_sha.clone(),
    };
    let rollout = DeviceRollout {
        job: dj.clone(),
        node_id: node.clone(),
        state: rollout_state.name().to_owned(),
        wait_reason: None,
        error_code: code.clone(),
        upload_id: None,
        attempt: 1,
        verified_bytes: 0,
        updated_unix_ms: now,
        staged_unix_ms: None,
        upgrade_id: None,
        upgrade_started: false,
        loaded_digest: None,
        disconnected_unix_ms: None,
        installation_id: None,
        operation_id: None,
        effective_generation: None,
        warnings: Vec::new(),
    };
    let written = c.store.transact(|e: &Enrollment| {
        // a concurrent create under the same key won: answer its job
        if let Some(j) = e
            .jobs
            .iter()
            .find(|j| j.created_by == principal && j.idempotency_key == key)
        {
            return if j.request_sha256 == request_sha {
                Ok((Vec::new(), j.id.clone()))
            } else {
                Err(err::ERR_IDEMPOTENCY_KEY_REUSED)
            };
        }
        if e.jobs.len() >= MAX_JOBS {
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        // con.job.created (audit code 61), recorded `created` or `failed` (then denied with the artifact's code); target
        // the console, details the job, its kind (1 stage) and its card count
        let record = audit::record(
            e,
            c.store.console_id_bytes(),
            now,
            &audit::Draft {
                kind: CON_JOB_CREATED,
                action: audit::ACTION_DEPLOYMENT_JOBS_CREATE,
                who: audit::Who::Admin {
                    principal: *actor.as_bytes(),
                    session,
                },
                what: audit::What::Console,
                refused: verdict.as_ref().err().copied(),
                details: Some(Details::ConJobCreated(ConJobCreated {
                    job_id: dj_id.as_bytes().to_vec(),
                    // SEAM-18 INV-TEL-43: the record names the operation the job runs
                    job_kind: job_kind(&job.action),
                    device_count: u32::try_from(job.targets.len())
                        .map_err(|_| err::ERR_INTERNAL)?,
                })),
            },
        )?;
        Ok((
            vec![Rec::Job(job.clone()), Rec::Rollout(rollout.clone()), record],
            dj.clone(),
        ))
    });
    match written {
        Ok(id) => {
            tracing::info!(
                f.deployment_job_id = %id,
                f.node_id = %node,
                f.artifact = %req.artifact,
                f.state = job_state,
                f.code = code.as_deref().unwrap_or(""),
                "console: deployment job recorded"
            );
            answer_job(201, c, &id)
        }
        Err(e) => store_answer(e, |code| Answer::Problem(code, None)),
    }
}

/// `GET S/deployment-jobs`.
pub(super) fn list(c: &Console) -> Answer {
    c.store
        .read(|e: &Enrollment| {
            let items: Vec<JobView<'_>> = e.jobs.iter().map(|j| job_view(j, &e.rollouts)).collect();
            json(200, &serde_json::json!({ "items": items }))
        })
        .unwrap_or(Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None))
}

/// `GET S/deployment-jobs/{dj}`; an unknown or malformed ID is the concealed 404.
pub(super) fn get(c: &Console, dj: &str) -> Answer {
    if DeploymentJobId::parse_text(dj).is_err() {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    answer_job(200, c, dj)
}

/// `GET S/deployment-jobs/{dj}/devices`: the job's per-card rollout states.
pub(super) fn devices(c: &Console, dj: &str) -> Answer {
    if DeploymentJobId::parse_text(dj).is_err() {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    c.store
        .read(|e: &Enrollment| {
            if !e.jobs.iter().any(|j| j.id == dj) {
                return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
            }
            let items: Vec<RolloutView<'_>> = e
                .rollouts
                .iter()
                .filter(|r| r.job == dj)
                .map(rollout_view)
                .collect();
            json(200, &serde_json::json!({ "items": items }))
        })
        .unwrap_or(Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None))
}

#[cfg(test)]
mod tests;
