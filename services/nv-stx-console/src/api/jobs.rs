//! WP-D1-02 slice 1: the console's deployment jobs (SEAM-23 §3.18, §3.22 `S/deployment-jobs`). A job delivers one
//! cached package to one card over the card's channel ([`super::rollout`] runs it); it never installs or activates
//! anything (PDE §4 L91, INV-CON-22, -23).
//!
//! - `POST /v1/system/deployment-jobs` (`Idempotency-Key`, `console:jobs.run`), body
//!   `{"artifact": "sha256:…", "targets": {"devices": ["nd_…"], "groups": ["gp_…"], "roles": ["storage"]},
//!   "action": "stage"}` with the `stage` or `core_upgrade` action (WP-D1-02 task 6, SEAM-23 §3.19; with an optional
//!   `"drain": bool`, default `true`) and an optional `"rollout": {"group_size": n}`, or the `install`, `update` or
//!   `set_state` action (task 5, [`plugin_spec`]) on exactly one device and no group or role (else `ERR_UNSUPPORTED`,
//!   nv-stx3's ruling of 10 November 2026), or (S1.10 slice 2, WP-D0-10 task 8) the `service_upgrade` action on
//!   exactly one device and no group or role (else `ERR_UNSUPPORTED`; [`super::rollout::service_upgrade`]); another
//!   action is `ERR_UNSUPPORTED`. No `action` is `stage` (a core upgrade is always asked for by name). A
//!   `core_upgrade` of a cached artifact of another kind, a plugin-installation action of a cached artifact that is not
//!   a `plugin` or `provider` (a `core` above all), or a `service_upgrade` of a cached artifact that is not a
//!   `native-dependency`, `data-service` or `third-party-runtime`, is `MGT_FIELD_INVALID` with nothing recorded and nothing sent (INV-CON-31, SEAM-17 §3.14.2,
//!   §3.12; [`action_for`]). A replay
//!   by the same administrator with the same body answers the same job; another body under the key is
//!   `ERR_IDEMPOTENCY_KEY_REUSED`.
//! - The plugin-installation actions carry what the card's call needs, frozen in the job ([`plugin_spec`]; anything
//!   else is `MGT_FIELD_INVALID`, with nothing recorded):
//!   - `install` and `update`: `"create"`, the card's v1 `InstallationCreate` (SEAM-17 owner ruling of 10 November
//!     2026: `{release: {artifact_digest}, target_instance, expected_generation, desired_state: "active"}`), checked
//!     with the card's own `InstallationCreate::check` (a member v1 does not serve, `initial_config` among them, is
//!     `ERR_UNSUPPORTED`), its `artifact_digest` the job's `artifact`. `target_instance` follows the card's two forms
//!     (S2.7 3e B1): required for a provider release (and an uncached digest), absent for a cached `plugin` release,
//!     which the card installs by the plugin form (a plugin naming an instance is `MGT_FIELD_INVALID`, as the card
//!     refuses it). An `update` of a cached `plugin` is `ERR_UNSUPPORTED`: the card serves a plugin at generation 0
//!     only, with no update route. `expected_generation` is `"0"` for an
//!     `install` and at least `"1"` for an `update` (the card's activation writes `n + 1`, the job's
//!     `desired_generation`).
//!   - `set_state`: `"installation_id"` (`in_…`), `"desired_state"` (`enabled` or `disabled`; `removed` is a later
//!     slice, `ERR_UNSUPPORTED`) and `"expected_revision"` (the card's `If-Match`). The `artifact` is the
//!     installation's release, recorded only: nothing is delivered, and it need not be cached (disable never depends
//!     on the release, SEAM-17 INV-MGT-18).
//! - `GET /v1/system/deployment-jobs` and `GET …/{dj}` (`console:jobs.run`): the jobs, each with its per-card rollouts
//!   and their counts, its `excluded` targets and `target_warnings` (each `[]` when none) and its `offline_safety`
//!   verdict (absent for `stage`);
//!   `GET …/{dj}/devices` (`console:jobs.read`, a read): one job's per-card rollout states.
//!
//! Target resolution at create (SEAM-23 §3.18.1; WP-D3-29 task 6, nv-stx3's rulings R1-R6 of 10 November 2026,
//! [`resolve`]): the listed devices in request order, then the current members of each listed `S/device-groups`
//! group in request order (each group's members in node order), deduplicated. An unknown group is `MGT_FIELD_INVALID`
//! (`targets.groups`) with nothing recorded. Each resolved card is then checked as rule 1's card check below; an
//! ineligible card is **excluded** with its reason (`target_ineligible` or `action_not_delegated`) and listed in the
//! job (INV-CON-45). A request naming exactly one device and no group keeps the one-card rule: an ineligible card
//! refuses the request with its code. Otherwise no eligible card is `CON_TARGET_INELIGIBLE` and more than one is
//! `ERR_UNSUPPORTED` (several cards per job is WP-D4-16), each with nothing recorded; one eligible card gets the job.
//!
//! Role eligibility (WP-D3-29 t6b; SEAM-23 owner rulings RE-1..RE-7 of 10 November 2026). `targets.roles` takes SEAM-11
//! `DeploymentRole` text forms (another spelling is `MGT_FIELD_INVALID`, `targets.roles`, nothing recorded) and adds,
//! after the devices and groups, the registered cards whose last HELLO reported a role-assignment source
//! (`role_assignment`) and one of those roles, in node order. After the card checks, a card for an artifact kind that
//! needs a role ([`roles_for`]: `core` and `profile` need none, nor does any `core_upgrade` job) is checked against
//! the roles its last HELLO reported, keyed off the explicit `role_assignment` only ([`role_verdict`]): with a source
//! and a role that may execute the kind it is eligible; with a source and no such role it is excluded
//! `role_ineligible` (a one-card request is refused `CON_TARGET_INELIGIBLE`, nothing recorded); with no source it
//! stays eligible and the job lists it in `target_warnings` (`roles_unreported`), never in `excluded` too. Both lists
//! are frozen at create. The executor's revalidation does not re-check roles (§3.18.1 names no role check).
//!
//! `rollout.group_size` (SEAM-23 §3.18.1 `RolloutPolicy`): below 1 is `MGT_FIELD_INVALID`, and so is any value above 1
//! for a `core_upgrade` job (it affects active roles: rejected, never reduced, INV-CON-27). A `stage` job takes 1 only
//! (one card per job; a larger group is `ERR_UNSUPPORTED`, never accepted and ignored). Nothing about it is recorded.
//! A `core_upgrade` job, and a `service_upgrade` job of a `data-service` (it activates a role; OQ-D0-17) or of a
//! `third-party-runtime` (it restarts a TiKV or PD member; OQ-D0-17 (B) slice 4), records `offline_safety:
//! not_applicable` (§3.18.3: the console has no cluster association); each takes `group_size` 1 only.
//!
//! Fail-closed create (the XO's rules of 9 November 2026), in order:
//! 1. **Rights.** The administrator holds `console:jobs.run` now (the router's gate and again here): else
//!    `AUZ_DENIED`, for the whole request whatever its targets. The card is registered and neither removed nor revoked
//!    (`CON_TARGET_INELIGIBLE`), and its binding delegates every channel group the job uses ([`job_groups`]:
//!    `packages` to deliver a non-core artifact, `core_upgrade` for `core` and for every `core_upgrade` and
//!    `service_upgrade` job, `installations` for `install`, `update` and `set_state`; `CON_ACTION_NOT_DELEGATED`)
//!    ([`device_refusal`]). A
//!    refusal refuses the request with **no job recorded** and nothing sent; a resolved card that fails the card
//!    checks is excluded instead (target resolution above).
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
//!
//! WP-D1-02 task 8: the create is split so a profile deployment ([`super::profile`]) builds each step's `install` job
//! with exactly these checks: [`prepare`] (shapes, rights, then every rule after the replay, nothing recorded) and
//! [`records`] (the job, its rollout and its C1 record, for the caller's batch).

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
use nv_stx_types::ArtifactKind;
use nv_stx_types::id::{DeploymentJobId, InstallationId, NodeId, PrincipalId};
use nv_stx_types::topology::DeploymentRole;
use serde::{Deserialize, Serialize};

use super::channel::{REMOVED, REVOKED};
use super::enroll::{json, now_ms, parse, store_answer};
use super::rollout::install::{DESIRED_STATES, INSTALL, SET_STATE, UPDATE};
use super::rollout::{RolloutState, code_name, group_of, hex};
use super::{Answer, Console, actions, audit, entropy};
use crate::store::{
    CacheEntry, DeploymentJob, DeviceRollout, Enrollment, ExcludedTarget, ROLE_PDK, Rec,
    RegisteredDevice, TargetWarning,
};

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
/// `con.job.created`'s job kind for the `service_upgrade` action (code 6, appended after `set_state`).
const JOB_KIND_SERVICE_UPGRADE: u32 = 6;

/// The `con.job.created` job kind of `action` (SEAM-18 INV-TEL-43: the record names the operation the job runs).
fn job_kind(action: &str) -> u32 {
    match action {
        CORE_UPGRADE => JOB_KIND_CORE_UPGRADE,
        "install" => JOB_KIND_INSTALL,
        "update" => JOB_KIND_UPDATE,
        "set_state" => JOB_KIND_SET_STATE,
        SERVICE_UPGRADE => JOB_KIND_SERVICE_UPGRADE,
        _ => JOB_KIND_STAGE,
    }
}
/// Jobs the console keeps (no retention policy yet): more is `ERR_LIMIT_EXCEEDED`.
const MAX_JOBS: usize = 1024;
/// The most entries a job lists in `excluded`, and separately in `target_warnings`. A longer list keeps its first
/// entries in resolution order and records the total, so `excluded_truncated` and `excluded_total` (and their
/// `target_warnings_` pair) say how many are not listed. Two full lists of the longest entries keep the job record
/// near 40 KiB, inside one 64 KiB journal frame (`nv_stx_journal::frame::MAX_PAYLOAD`); an uncapped list overflowed it
/// at about 900 entries.
pub(crate) const MAX_LISTED_TARGETS: usize = 256;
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
    /// SEAM-23 §3.18.1 `RolloutPolicy`: only `group_size` so far (module doc).
    #[serde(default)]
    rollout: Option<RolloutBody>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RolloutBody {
    #[serde(default)]
    group_size: Option<u16>,
}

/// `offline_safety` of a job whose action affects active roles on a console with no cluster association (§3.18.3).
const OFFLINE_SAFETY_NOT_APPLICABLE: &str = "not_applicable";

/// SEAM-23 INV-CON-27: whether `action` on an artifact of `kind` affects active roles: a core upgrade, a
/// `data-service` service upgrade, which activates the storage role's release (SEAM-19 INV-DEP-21; OQ-D0-17), and a
/// `third-party-runtime` service upgrade, which restarts one TiKV or PD metadata member (OQ-D0-17 (B) slice 4). A
/// native-dependency is only installed, never activated, so it affects none.
fn affects_active_roles(action: &str, kind: Option<&str>) -> bool {
    action == CORE_UPGRADE
        || (action == SERVICE_UPGRADE
            && (kind == Some(ArtifactKind::DataService.as_str())
                || kind == Some(ArtifactKind::ThirdPartyRuntime.as_str())))
}
/// The exclusion reasons (SEAM-23 INV-CON-45): the card checks' codes, by name.
const EXCLUDED_TARGET_INELIGIBLE: &str = "target_ineligible";
const EXCLUDED_ACTION_NOT_DELEGATED: &str = "action_not_delegated";
/// RE-3: the card reported a role-assignment source and none of its roles may execute the artifact's kind.
const EXCLUDED_ROLE_INELIGIBLE: &str = "role_ineligible";
/// RE-3: the target-warning reason of an eligible card that never reported a role-assignment source.
const WARNING_ROLES_UNREPORTED: &str = "roles_unreported";

/// The exclusion reason of a card check's refusal, or `None` for a refusal that is not the card's (the store
/// unavailable): that one refuses the whole request.
fn exclusion_reason(code: ErrorCode) -> Option<&'static str> {
    if code == con::CON_TARGET_INELIGIBLE {
        Some(EXCLUDED_TARGET_INELIGIBLE)
    } else if code == con::CON_ACTION_NOT_DELEGATED {
        Some(EXCLUDED_ACTION_NOT_DELEGATED)
    } else {
        None
    }
}

/// The create's targets resolved (module doc, R1, RE-4): `devices` in request order, then the current members of each
/// of `groups` in request order (each group's members in node order), then the registered cards whose last HELLO
/// reported a role-assignment source and one of `roles` (in node order), each card once. `None` when a group is not a
/// live group of this console.
pub(crate) fn resolve(
    e: &Enrollment,
    devices: &[String],
    groups: &[String],
    roles: &[DeploymentRole],
) -> Option<Vec<String>> {
    // linear in the request and the registry, never quadratic, because it runs under the store lock: a set of the
    // cards already resolved, and each listed group resolved once however often the request repeats it
    // (task 6 review MED-cap-1)
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut add = |n: String| {
        if seen.insert(n.clone()) {
            out.push(n);
        }
    };
    for d in devices {
        add(d.clone());
    }
    let mut seen_groups: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for gp in groups {
        e.device_group(gp)?;
        if !seen_groups.insert(gp.as_str()) {
            continue;
        }
        for m in e.device_group_members(gp) {
            add(m);
        }
    }
    if !roles.is_empty() {
        // RE-4: selection by the explicit source only (never by a non-empty list without one); selection, never
        // authority: each card is still checked below
        let mut matched: Vec<String> = e
            .devices
            .iter()
            .filter(|d| {
                d.role_assignment
                    && d.observed_roles
                        .iter()
                        .any(|r| roles.iter().any(|want| want.as_str() == r))
            })
            .map(|d| d.node_id.clone())
            .collect();
        matched.sort();
        for m in matched {
            add(m);
        }
    }
    Some(out)
}

/// The SEAM-11 `DeploymentRole`s that may execute an artifact of `kind` (SEAM-23 owner ruling RE-2, 10 November
/// 2026), or `None` when any card may take it (no role needed). `management-service` runs on the card hosting the
/// verifier (SEAM-11 `verifier`, code 9; RE-2 as amended by the owner, 10 November 2026). The match is exhaustive, so a
/// new `ArtifactKind` must be classified here before this crate builds.
pub(crate) const fn roles_for(kind: ArtifactKind) -> Option<&'static [DeploymentRole]> {
    match kind {
        ArtifactKind::Core | ArtifactKind::Profile => None,
        ArtifactKind::DataService => Some(&[DeploymentRole::Ingress, DeploymentRole::Storage]),
        ArtifactKind::KmsService => Some(&[DeploymentRole::Kms]),
        ArtifactKind::ManagementService => Some(&[DeploymentRole::Verifier]),
        ArtifactKind::Provider
        | ArtifactKind::Plugin
        | ArtifactKind::NativeDependency
        | ArtifactKind::ThirdPartyRuntime => {
            Some(&[DeploymentRole::Storage, DeploymentRole::Ingress])
        }
    }
}

/// One resolved card's verdict at create (module doc): the card checks of rule 1, then RE-3's role check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CardVerdict {
    /// Eligible; its roles were checked, or the kind needs none.
    Eligible,
    /// Eligible, but the card never reported a role-assignment source, so its roles could not be checked
    /// (`target_warnings`, `roles_unreported`).
    RolesUnreported,
    /// Not eligible: the code a one-card request is refused with, and the exclusion reason (`None` for a refusal that
    /// is not the card's, which refuses the whole request).
    Refused(ErrorCode, Option<&'static str>),
}

/// RE-3: the role half of a card's verdict for an artifact needing one of `allowed` (`None`: no role needed). Keys off
/// the card's explicit `role_assignment` only, never off a non-empty `observed_roles`.
pub(crate) fn role_verdict(
    d: &RegisteredDevice,
    allowed: Option<&[DeploymentRole]>,
) -> CardVerdict {
    let Some(allowed) = allowed else {
        return CardVerdict::Eligible;
    };
    // SEAM-23 INV-CON-45: only the explicit role-assignment source makes the roles a fact to exclude on (RE-3)
    if !d.role_assignment {
        return CardVerdict::RolesUnreported;
    }
    if d.observed_roles
        .iter()
        .any(|r| allowed.iter().any(|a| a.as_str() == r))
    {
        CardVerdict::Eligible
    } else {
        CardVerdict::Refused(con::CON_TARGET_INELIGIBLE, Some(EXCLUDED_ROLE_INELIGIBLE))
    }
}

/// The verdict on the registered card `d` (`None`: not registered) for a job using the channel `groups`
/// ([`job_groups`]) on an artifact whose role class is `allowed`: the card checks first ([`device_refusal_of`]), then
/// the roles ([`role_verdict`]).
pub(crate) fn card_verdict(
    d: Option<&RegisteredDevice>,
    groups: &[ActionGroup],
    allowed: Option<&[DeploymentRole]>,
) -> CardVerdict {
    if let Some(code) = device_refusal_of(d, groups) {
        return CardVerdict::Refused(code, exclusion_reason(code));
    }
    match d {
        Some(d) => role_verdict(d, allowed),
        None => CardVerdict::Refused(con::CON_TARGET_INELIGIBLE, Some(EXCLUDED_TARGET_INELIGIBLE)),
    }
}

/// [`card_verdict`] for each of `nodes`, in order. Linear in `nodes` and the registry, because it runs under the store
/// lock: one id-to-card index per call instead of a registry scan per card (MED-1 of the MED-cap-1 review). The index
/// keeps a node's first card, as [`Enrollment::device`] does.
pub(crate) fn card_verdicts(
    e: &Enrollment,
    nodes: Vec<String>,
    groups: &[ActionGroup],
    allowed: Option<&[DeploymentRole]>,
) -> Vec<(String, CardVerdict)> {
    let mut by_id: std::collections::HashMap<&str, &RegisteredDevice> =
        std::collections::HashMap::with_capacity(e.devices.len());
    for d in &e.devices {
        by_id.entry(d.node_id.as_str()).or_insert(d);
    }
    nodes
        .into_iter()
        .map(|n| {
            let verdict = card_verdict(by_id.get(n.as_str()).copied(), groups, allowed);
            (n, verdict)
        })
        .collect()
}

/// The actions this console runs (SEAM-23 §3.18.1 `JobAction`, snake case).
const STAGE: &str = "stage";
const CORE_UPGRADE: &str = super::rollout::upgrade::ACTION;
const SERVICE_UPGRADE: &str = super::rollout::service_upgrade::ACTION;
/// The artifact kinds `/plugin-installations` may reference (SEAM-17 §3.14.2).
const INSTALLABLE_KINDS: [&str; 2] = [PLUGIN_KIND, "provider"];
/// The kind the card installs by the plugin form, with no `target_instance` (S2.7 3e B1; [`plugin_spec`]).
const PLUGIN_KIND: &str = "plugin";
/// The actions that run on exactly one device and no group or role (nv-stx3's ruling of 10 November 2026 for the
/// plugin-installation actions; the brief of S1.10 slice 2 for `service_upgrade`).
const ONE_CARD_ACTIONS: [&str; 4] = [INSTALL, UPDATE, SET_STATE, SERVICE_UPGRADE];
/// The longest `expected_revision` a `set_state` job takes (it travels as request key 10, the card's `If-Match`).
const MAX_REVISION_BYTES: usize = 128;

/// The action a create runs and why one is refused before anything is recorded (SEAM-23 INV-CON-31, SEAM-17
/// INV-MGT-16): the requested `action` (absent: `stage`, as before; a core upgrade is always asked for by name)
/// against the cached artifact's `kind` (`None` when the digest is not cached).
/// - `core_upgrade` takes only a `core` artifact, a plugin-installation action (`install`, `update`, `set_state`)
///   only a `plugin` or `provider` one, and `service_upgrade` only a `native-dependency` or `data-service` one (the
///   kinds the card serves there): `MGT_FIELD_INVALID`
///   (SEAM-17 §3.15's refusal of a non-core `artifact_kind`, §3.14.2's of a non-installable one, §3.12's of a kind
///   `S/service-upgrades` does not serve), checked before any other rule so the reason is the kind.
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
        Some(a) if a == SERVICE_UPGRADE => {
            // SEAM-23 INV-CON-31: only a kind the card serves on S/service-upgrades goes through it (native-dependency,
            // data-service, third-party-runtime; OQ-D0-17). An uncached digest is recorded failed later, as for
            // core_upgrade
            let served = super::rollout::service_upgrade::KINDS;
            if kind.is_some_and(|k| !served.iter().any(|s| s.as_str() == k)) {
                return Err(mgt::MGT_FIELD_INVALID);
            }
            SERVICE_UPGRADE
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

/// The frozen spec of an `action` job for a cached artifact of `kind` (`None`: not cached), or why the request is
/// refused with nothing recorded (module doc). The members of another action are refused, never ignored.
fn plugin_spec(
    req: &CreateBody,
    action: &str,
    kind: Option<&str>,
) -> Result<PluginSpec, ErrorCode> {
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
            // EX-D0-04: the rollout's create carries no settings (`rollout::install` sends none), so a spec with
            // initial_config is refused rather than its settings silently dropped
            if create.initial_config.is_some() {
                return Err(err::ERR_UNSUPPORTED);
            }
            let n = create.expected_generation.get();
            if create.release.artifact_digest.to_string() != req.artifact
                || (action == INSTALL) != (n == 0)
            {
                return Err(mgt::MGT_FIELD_INVALID);
            }
            // the card's two forms (S2.7 3e B1, nv-stx3's SEAM-17 ruling of 15 November 2026; agent
            // `mgmt/installations.rs`): a plugin release installs by the plugin form, with no target_instance, and the
            // card refuses one that names an instance; a provider release (and an uncached digest, which is recorded
            // failed before any call) names its hosted instance
            let target_instance = if kind == Some(PLUGIN_KIND) {
                if create.target_instance.is_some() {
                    return Err(mgt::MGT_FIELD_INVALID);
                }
                // the card serves a plugin at generation 0 only (agent `accept_plugin`: no generation chain, any other
                // expected generation is DEP_GENERATION_CONFLICT; no plugin update route): an update is refused here,
                // nothing recorded, rather than recorded and failed on the card (XO S2.6 MAJOR M1, 17 Nov)
                if action == UPDATE {
                    tracing::info!(
                        f.artifact = %req.artifact,
                        "console: plugin update refused: the card serves no plugin update yet; nothing recorded"
                    );
                    return Err(err::ERR_UNSUPPORTED);
                }
                None
            } else {
                Some(create.target_instance.ok_or(mgt::MGT_FIELD_INVALID)?)
            };
            Ok(PluginSpec {
                target_instance,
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
/// it (`stage`, `install`, `update`, `service_upgrade`; `core_upgrade` always `core_upgrade`), `installations` for the
/// plugin-installation actions (`set_state` delivers nothing, so that group only), and `core_upgrade` for the
/// `service_upgrade` action's plan, start and read (the card's group for `S/service-upgrades`).
pub(crate) fn job_groups(action: &str, kind: &str) -> Vec<ActionGroup> {
    match action {
        CORE_UPGRADE => vec![ActionGroup::CoreUpgrade],
        SERVICE_UPGRADE => vec![group_of(kind), ActionGroup::CoreUpgrade],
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
    c.store
        .read(|e: &Enrollment| device_refusal(e, node, groups))
        .unwrap_or(Some(auz::AUZ_DEPENDENCY_UNAVAILABLE))
}

/// Why `node` may not take a job using the channel `groups` in `e`, or `None`: the card is registered, neither removed
/// nor revoked (`CON_TARGET_INELIGIBLE`), and its binding delegates every one of `groups` (`CON_ACTION_NOT_DELEGATED`;
/// `installations` for the plugin-installation actions, [`job_groups`]). The card half of [`target_refusal_groups`],
/// without the administrator's right.
pub(crate) fn device_refusal(
    e: &Enrollment,
    node: &str,
    groups: &[ActionGroup],
) -> Option<ErrorCode> {
    device_refusal_of(e.device(node), groups)
}

/// [`device_refusal`] for the registered card `d` (`None`: not registered).
pub(crate) fn device_refusal_of(
    d: Option<&RegisteredDevice>,
    groups: &[ActionGroup],
) -> Option<ErrorCode> {
    match d {
        None => Some(con::CON_TARGET_INELIGIBLE),
        Some(d) if d.state == REMOVED || d.state == REVOKED => Some(con::CON_TARGET_INELIGIBLE),
        Some(d) if !groups.iter().all(|g| d.delegates(g.name())) => {
            Some(con::CON_ACTION_NOT_DELEGATED)
        }
        Some(_) => None,
    }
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
    /// The resolved targets excluded at create, with their reasons (`[]` when none; INV-CON-45).
    excluded: &'a [ExcludedTarget],
    /// Whether `excluded` lists fewer than all of them (at most [`MAX_LISTED_TARGETS`]), and how many there are.
    excluded_truncated: bool,
    excluded_total: u64,
    /// The eligible targets whose roles could not be checked at create, with their reasons (`[]` when none; RE-3).
    target_warnings: &'a [TargetWarning],
    target_warnings_truncated: bool,
    target_warnings_total: u64,
    /// The offline-safety verdict recorded at create (`not_applicable`), absent for `stage` (INV-CON-27).
    #[serde(skip_serializing_if = "Option::is_none")]
    offline_safety: Option<&'a str>,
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
        excluded: &j.excluded,
        excluded_truncated: listed_total(j.excluded.len(), j.excluded_total).0,
        excluded_total: listed_total(j.excluded.len(), j.excluded_total).1,
        target_warnings: &j.target_warnings,
        target_warnings_truncated: listed_total(j.target_warnings.len(), j.target_warnings_total).0,
        target_warnings_total: listed_total(j.target_warnings.len(), j.target_warnings_total).1,
        offline_safety: j.offline_safety.as_deref(),
        desired_generation: j.desired_generation,
        state: &j.state,
        revision: j.revision,
        created_by: &j.created_by,
        created_at: Rfc3339Millis::from_unix_millis(j.created_unix_ms),
        counts,
        devices: mine.into_iter().map(rollout_view).collect(),
    }
}

/// A capped list's (truncated, total): the recorded total when it was written (only above the listed count), else
/// the listed count.
fn listed_total(listed: usize, recorded: u64) -> (bool, u64) {
    let listed = u64::try_from(listed).unwrap_or(u64::MAX);
    (recorded > listed, recorded.max(listed))
}

/// Appends `entry` to a list capped at [`MAX_LISTED_TARGETS`], counting it either way.
fn push_capped<T>(list: &mut Vec<T>, total: &mut u64, entry: T) {
    *total += 1;
    if list.len() < MAX_LISTED_TARGETS {
        list.push(entry);
    }
}

/// The total a capped list records: 0 (left out) while the list holds every entry.
fn recorded_total<T>(list: &[T], total: u64) -> u64 {
    if u64::try_from(list.len()).unwrap_or(u64::MAX) < total {
        total
    } else {
        0
    }
}

/// A `D/deployments` view (S2.6, WP-D1-06 task 6): the job's own view and the development session that created it.
#[derive(Debug, Serialize)]
struct DevJobView<'a> {
    session_id: &'a str,
    #[serde(flatten)]
    job: JobView<'a>,
}

/// Whether `j` was created by the `D/deployments` of the session `ds`.
fn of_session(j: &DeploymentJob, ds: &str) -> bool {
    j.dev_session.as_deref() == Some(ds)
}

/// `D/deployments/{dj}` (and a create's answer): the job `dj` with its session, only when the session `ds` created it.
/// A job of another session, a job created through `S/deployment-jobs` or a profile, and an unknown `dj` are all the
/// concealed 404.
pub(crate) fn answer_dev_job(status: u16, c: &Console, ds: &str, dj: &str) -> Answer {
    c.store
        .read(|e: &Enrollment| {
            e.jobs
                .iter()
                .find(|j| j.id == dj && of_session(j, ds))
                .map_or(Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None), |j| {
                    json(
                        status,
                        &DevJobView {
                            session_id: ds,
                            job: job_view(j, &e.rollouts),
                        },
                    )
                })
        })
        .unwrap_or(Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None))
}

/// `GET D/deployments`: the jobs the session `ds` created, in creation order; an unknown session is the concealed 404.
pub(crate) fn dev_list(c: &Console, ds: &str) -> Answer {
    c.store
        .read(|e: &Enrollment| {
            if e.session(ds).is_none() {
                return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
            }
            let items: Vec<DevJobView<'_>> = e
                .jobs
                .iter()
                .filter(|j| of_session(j, ds))
                .map(|j| DevJobView {
                    session_id: ds,
                    job: job_view(j, &e.rollouts),
                })
                .collect();
            json(200, &serde_json::json!({ "items": items }))
        })
        .unwrap_or(Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None))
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

/// Whether `a` is an artifact digest's text form, `sha256:` and 64 lowercase hex digits.
pub(crate) fn artifact_text_ok(a: &str) -> bool {
    a.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A create refused with nothing recorded: its code, and for a 422 `MGT_FIELD_INVALID` the one field it names (field,
/// pointer, constraint).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) code: ErrorCode,
    field: Option<(&'static str, &'static str, &'static str)>,
}

impl Refusal {
    const fn of(code: ErrorCode) -> Self {
        Self { code, field: None }
    }

    const fn field(field: &'static str, pointer: &'static str, constraint: &'static str) -> Self {
        Self {
            code: mgt::MGT_FIELD_INVALID,
            field: Some((field, pointer, constraint)),
        }
    }

    /// The problem the refusal answers.
    pub(crate) fn answer(&self) -> Answer {
        match self.field {
            Some((field, pointer, constraint)) => {
                super::field_invalid(field, pointer.to_owned(), constraint)
            }
            None => Answer::Problem(self.code, None),
        }
    }
}

/// A create checked against every rule after the replay and built, ready to record in one batch ([`records`]): the
/// job, its card's rollout, and rule 2's refusal when the job is recorded `failed`.
#[derive(Debug)]
pub(crate) struct Prepared {
    pub(crate) job: DeploymentJob,
    rollout: DeviceRollout,
    /// Rule 2's code: the job and its rollout are recorded `failed` with it.
    pub(crate) refused: Option<ErrorCode>,
    dj_id: DeploymentJobId,
    actor: PrincipalId,
}

/// The create's body parsed and its shapes checked (the artifact digest, each device a canonical `nd_…`, at least one
/// target), before anything is read: `ERR_MALFORMED_MESSAGE` otherwise.
fn checked(body: &[u8]) -> Result<CreateBody, ErrorCode> {
    let req = parse::<CreateBody>(body).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    if !artifact_text_ok(&req.artifact)
        || req
            .targets
            .devices
            .iter()
            .any(|d| !NodeId::parse_text(d).is_ok_and(|n| n.to_text() == *d))
    {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let targets = &req.targets;
    if targets.devices.is_empty() && targets.groups.is_empty() && targets.roles.is_empty() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    Ok(req)
}

/// Rule 1's administrator half: `principal` holds `console:jobs.run` now (`AUZ_DENIED`, or
/// `AUZ_DEPENDENCY_UNAVAILABLE` when its role cannot be read).
pub(crate) fn rights(c: &Console, principal: &str) -> Result<(), ErrorCode> {
    let need = actions::required("POST", DEPLOYMENT_JOBS_PATH);
    match PrincipalId::parse_text(principal).map(|p| c.store.admin_role(p)) {
        Ok(Ok(Some(role))) if actions::holds(role, need) => Ok(()),
        Ok(Err(_)) => Err(auz::AUZ_DEPENDENCY_UNAVAILABLE),
        _ => Err(auz::AUZ_DENIED),
    }
}

/// The job `principal` created under `key`, if any (SEAM-20 INV-ERR-14): `Ok(Some(dj))` when its body was the one
/// whose SHA-256 is `request_sha`, `ERR_IDEMPOTENCY_KEY_REUSED` for another body.
pub(crate) fn replayed(
    e: &Enrollment,
    principal: &str,
    key: &str,
    request_sha: &str,
) -> Result<Option<String>, ErrorCode> {
    match e
        .jobs
        .iter()
        .find(|j| j.created_by == principal && j.idempotency_key == key)
    {
        Some(j) if j.request_sha256 == request_sha => Ok(Some(j.id.clone())),
        Some(_) => Err(err::ERR_IDEMPOTENCY_KEY_REUSED),
        None => Ok(None),
    }
}

/// The job `POST S/deployment-jobs` would record for `body` by `principal` under `key`, nothing recorded: the body's
/// shapes, the administrator's rights, then every rule after the replay ([`build`]). WP-D1-02 task 8: a profile
/// deployment's install jobs are built here, so each meets exactly an ordinary create's checks.
///
/// # Errors
/// The refusal an ordinary create would answer with nothing recorded.
pub(crate) fn prepare(
    c: &Console,
    principal: &str,
    key: &str,
    body: &[u8],
) -> Result<Prepared, Refusal> {
    let req = checked(body).map_err(Refusal::of)?;
    rights(c, principal).map_err(Refusal::of)?;
    build(c, principal, key, &req, hex(digest(&SHA256, body).as_ref()))
}

/// The batch that records `p` (a job's create): its job, its rollout and its C1 `con.job.created` record by
/// `principal` in its console `session` (`None`: created for a profile deployment's step, by its sequencer). At most
/// [`MAX_JOBS`] jobs (`ERR_LIMIT_EXCEEDED`).
pub(crate) fn records(
    e: &Enrollment,
    c: &Console,
    p: &Prepared,
    session: Option<[u8; 16]>,
) -> Result<Vec<Rec>, ErrorCode> {
    if e.jobs.len() >= MAX_JOBS {
        return Err(err::ERR_LIMIT_EXCEEDED);
    }
    // con.job.created (audit code 61), recorded `created` or `failed` (then denied with the artifact's code); target the
    // console, details the job, its kind (1 stage) and its card count
    let record = audit::record(
        e,
        c.store.console_id_bytes(),
        p.job.created_unix_ms,
        &audit::Draft {
            kind: CON_JOB_CREATED,
            action: audit::ACTION_DEPLOYMENT_JOBS_CREATE,
            who: audit::Who::Admin {
                principal: *p.actor.as_bytes(),
                session,
            },
            what: audit::What::Console,
            refused: p.refused,
            details: Some(Details::ConJobCreated(ConJobCreated {
                job_id: p.dj_id.as_bytes().to_vec(),
                // SEAM-18 INV-TEL-43: the record names the operation the job runs
                job_kind: job_kind(&p.job.action),
                device_count: u32::try_from(p.job.targets.len()).map_err(|_| err::ERR_INTERNAL)?,
            })),
        },
    )?;
    Ok(vec![
        Rec::Job(p.job.clone()),
        Rec::Rollout(p.rollout.clone()),
        record,
    ])
}

/// The create's body; `session` is the administrator's console session, the `con.job.created` actor's `session_id`.
pub(crate) fn create_blocking(
    c: &Console,
    principal: &str,
    session: Option<[u8; 16]>,
    key: &str,
    body: &[u8],
) -> Answer {
    let req = match checked(body) {
        Ok(r) => r,
        Err(code) => return Answer::Problem(code, None),
    };
    let request_sha = hex(digest(&SHA256, body).as_ref());
    // rule 1, the administrator's rights first: a refused caller learns nothing of the jobs or the cache
    if let Err(code) = rights(c, principal) {
        return Refusal::of(code).answer();
    }
    // a replay answers the job its key created (SEAM-20 INV-ERR-14)
    match c
        .store
        .read(|e: &Enrollment| replayed(e, principal, key, &request_sha))
    {
        Ok(Ok(Some(dj))) => return answer_job(201, c, &dj),
        Ok(Err(code)) => return Answer::Problem(code, None),
        Ok(Ok(None)) => {}
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
    let p = match build(c, principal, key, &req, request_sha) {
        Ok(p) => p,
        Err(r) => return r.answer(),
    };
    let written = c.store.transact(|e: &Enrollment| {
        // a concurrent create under the same key won: answer its job
        if let Some(dj) = replayed(e, principal, key, &p.job.request_sha256)? {
            return Ok((Vec::new(), dj));
        }
        Ok((records(e, c, &p, session)?, p.job.id.clone()))
    });
    match written {
        Ok(id) => {
            tracing::info!(
                f.deployment_job_id = %id,
                f.node_id = %p.rollout.node_id,
                f.artifact = %p.job.artifact,
                f.state = %p.job.state,
                f.code = p.rollout.error_code.as_deref().unwrap_or(""),
                f.excluded = listed_total(p.job.excluded.len(), p.job.excluded_total).1,
                f.target_warnings =
                    listed_total(p.job.target_warnings.len(), p.job.target_warnings_total).1,
                "console: deployment job recorded"
            );
            answer_job(201, c, &id)
        }
        Err(e) => store_answer(e, |code| Answer::Problem(code, None)),
    }
}

/// Every create rule after the replay (module doc), for the checked `req` by `principal` under `key` whose body's
/// SHA-256 is `request_sha`: the action, the spec, the rollout policy, the targets and the cards (refused with nothing
/// recorded), then rule 2 (recorded `failed`). Reads only.
#[allow(clippy::too_many_lines)]
fn build(
    c: &Console,
    principal: &str,
    key: &str,
    req: &CreateBody,
    request_sha: String,
) -> Result<Prepared, Refusal> {
    let targets = &req.targets;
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
                f.artifact = %req.artifact,
                f.action = req.action.as_deref().unwrap_or(""),
                f.kind = kind.as_deref().unwrap_or(""),
                f.code = %code_name(code),
                "console: deployment job refused for its action; nothing recorded"
            );
            return Err(Refusal::of(code));
        }
    };
    let one_card =
        targets.devices.len() == 1 && targets.groups.is_empty() && targets.roles.is_empty();
    // the plugin-installation actions stay single-device (nv-stx3's ruling of 10 November 2026), and so does
    // service_upgrade: a group, a role or several devices is refused with nothing recorded
    if ONE_CARD_ACTIONS.contains(&action) && !one_card {
        tracing::info!(
            f.action = action,
            "console: single-device job names more than one device; nothing recorded"
        );
        return Err(Refusal::of(err::ERR_UNSUPPORTED));
    }
    // what a plugin-installation action freezes for the card's call: refused with nothing recorded and nothing sent
    let spec = match plugin_spec(req, action, kind.as_deref()) {
        Ok(s) => s,
        Err(code) => {
            tracing::info!(
                f.action = action,
                f.code = %code_name(code),
                "console: deployment job refused for its installation spec; nothing recorded"
            );
            return Err(Refusal::of(code));
        }
    };
    if let Some(n) = req.rollout.as_ref().and_then(|r| r.group_size) {
        // SEAM-23 INV-CON-27: an action that affects active roles runs one card at a time; a larger group is
        // rejected, never reduced
        if n == 0 || (n > 1 && affects_active_roles(action, kind.as_deref())) {
            tracing::info!(
                f.group_size = n,
                f.action = action,
                "console: deployment job refused for its rollout group size; nothing recorded"
            );
            return Err(Refusal::field(
                "rollout.group_size",
                "/rollout/group_size",
                "at least 1; exactly 1 for an action that affects active roles (core_upgrade, a data-service service_upgrade)",
            ));
        }
        // one card per job: a stage group size above 1 is refused, never accepted and ignored
        if n > 1 {
            return Err(Refusal::of(err::ERR_UNSUPPORTED));
        }
    }
    // every channel group the job uses on the card; a core upgrade's is the core_upgrade group's, also for a digest the
    // cache does not hold
    let groups = job_groups(action, kind.as_deref().unwrap_or(""));
    // RE-4: role selectors are SEAM-11 DeploymentRole text forms; another spelling refuses with nothing recorded
    let Ok(roles) = targets
        .roles
        .iter()
        .map(|r| r.parse::<DeploymentRole>())
        .collect::<Result<Vec<_>, _>>()
    else {
        tracing::info!(
            f.roles = targets.roles.len(),
            "console: deployment job names an unknown role; nothing recorded"
        );
        return Err(Refusal::field(
            "targets.roles",
            "/targets/roles",
            "SEAM-11 DeploymentRole text forms (ingress, storage, kms, ...)",
        ));
    };
    // RE-2: the roles that may execute the artifact; none for a core upgrade, and none checked for a kind the cache
    // does not name (no entry, or an unknown kind: the artifact rule below records that job failed)
    // (none for set_state either: it delivers nothing, and disabling never depends on the release, SEAM-17 INV-MGT-18)
    let allowed = if action == CORE_UPGRADE || action == SET_STATE {
        None
    } else {
        kind.as_deref()
            .and_then(|k| k.parse::<ArtifactKind>().ok())
            .and_then(roles_for)
    };
    // target resolution and rule 1, the cards (module doc): refused with nothing recorded and nothing sent, or one
    // eligible card with the others excluded
    let resolved = c.store.read(|e: &Enrollment| {
        resolve(e, &targets.devices, &targets.groups, &roles)
            .map(|all| card_verdicts(e, all, &groups, allowed))
    });
    let resolved = match resolved {
        Ok(Some(r)) => r,
        Ok(None) => {
            tracing::info!(
                f.groups = targets.groups.len(),
                "console: deployment job names an unknown device group; nothing recorded"
            );
            return Err(Refusal::field(
                "targets.groups",
                "/targets/groups",
                "the IDs of live device groups of this console",
            ));
        }
        Err(_) => return Err(Refusal::of(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
    };
    let mut eligible: Vec<String> = Vec::new();
    let mut excluded: Vec<ExcludedTarget> = Vec::new();
    let mut target_warnings: Vec<TargetWarning> = Vec::new();
    // both lists keep their first MAX_LISTED_TARGETS entries and count all of them (one journal frame per record)
    let (mut excluded_total, mut target_warnings_total) = (0u64, 0u64);
    for (n, verdict) in resolved {
        let (code, reason) = match verdict {
            CardVerdict::Eligible => {
                eligible.push(n);
                continue;
            }
            // SEAM-23 INV-CON-45: a card whose roles could not be checked (no role-assignment source) stays eligible
            // and is listed with the reason, never in `excluded` as well (RE-3)
            CardVerdict::RolesUnreported => {
                push_capped(
                    &mut target_warnings,
                    &mut target_warnings_total,
                    TargetWarning {
                        device: n.clone(),
                        reason: WARNING_ROLES_UNREPORTED.to_owned(),
                    },
                );
                eligible.push(n);
                continue;
            }
            CardVerdict::Refused(code, reason) => (code, reason),
        };
        match reason {
            // SEAM-23 INV-CON-45: an ineligible card of a resolved set is listed with its reason, never dropped
            // (`role_ineligible` included: a card with a source whose roles may not execute the kind, RE-3)
            Some(reason) if !one_card => push_capped(
                &mut excluded,
                &mut excluded_total,
                ExcludedTarget {
                    device: n,
                    reason: reason.to_owned(),
                },
            ),
            _ => {
                tracing::info!(
                    f.node_id = %n,
                    f.code = %code_name(code),
                    "console: deployment job refused; nothing recorded"
                );
                return Err(Refusal::of(code));
            }
        }
    }
    let node = match eligible.as_slice() {
        [one] => one.clone(),
        none_or_many => {
            let code = if none_or_many.is_empty() {
                con::CON_TARGET_INELIGIBLE
            } else {
                // several cards per job is WP-D4-16's fanout: the executor runs one card
                err::ERR_UNSUPPORTED
            };
            tracing::info!(
                f.eligible = none_or_many.len(),
                f.excluded = excluded_total,
                f.code = %code_name(code),
                "console: deployment job refused for its resolved targets; nothing recorded"
            );
            return Err(Refusal::of(code));
        }
    };
    // rule 2, the artifact: refused and recorded failed, nothing sent (set_state delivers nothing)
    let verdict = if action == SET_STATE {
        Ok(())
    } else {
        artifact_refusal(c, &req.artifact).map(|_| ())
    };
    let Ok(dj_id) = DeploymentJobId::generate(&mut entropy()) else {
        return Err(Refusal::of(err::ERR_INTERNAL));
    };
    let Ok(actor) = PrincipalId::parse_text(principal) else {
        return Err(Refusal::of(auz::AUZ_DENIED));
    };
    let dj = dj_id.to_text();
    let now = now_ms();
    let (job_state, rollout_state, code) = match &verdict {
        Ok(_) => ("created", RolloutState::Desired, None),
        Err(code) => ("failed", RolloutState::Failed, Some(code_name(*code))),
    };
    let active_roles = affects_active_roles(action, kind.as_deref());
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
        request_sha256: request_sha,
        excluded_total: recorded_total(&excluded, excluded_total),
        target_warnings_total: recorded_total(&target_warnings, target_warnings_total),
        excluded,
        // SEAM-23 INV-CON-27: a core upgrade or a data-service activation affects active roles; with no cluster
        // association (this console has none, §3.18.3) the offline-safety check is NotApplicable and recorded as
        // such, never treated as Safe
        offline_safety: active_roles.then(|| OFFLINE_SAFETY_NOT_APPLICABLE.to_owned()),
        target_warnings,
        // set by D/deployments only (super::dev::create_deployment), after these same rules
        dev_session: None,
    };
    let rollout = DeviceRollout {
        job: dj,
        node_id: node,
        state: rollout_state.name().to_owned(),
        wait_reason: None,
        error_code: code,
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
    Ok(Prepared {
        job,
        rollout,
        refused: verdict.err(),
        dj_id,
        actor,
    })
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
