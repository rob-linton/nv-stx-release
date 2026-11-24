//! `/v1/system/service-upgrades` for `native-dependency` (SEAM-17 §3.12; SEAM-19 §3.19; S2.2 task 7b): the plan
//! (`POST`), its `/start` and the view (`GET /{upgrade_id}`). The list and `/cancel` stay Reserved rows
//! (`ERR_FEATURE_PLANNED`).
//!
//! The SEAM-19 joint ruling of the owner nv-stx and the co-owner nv-stx3 (accepted by the XO, 12 November 2026): a
//! native-dependency service upgrade is `InstallRelease` only. Of §3.19's per-node steps, (1) staged + verified and the
//! `InstallRelease` half of (4) run; (2), (3), the `InstallUnit`/`ActivateGeneration` half of (4), (5), (6) and (7) do
//! not apply; (8) reports the installed release. The result is `installed`, never `activated`: a dependent provider
//! binds the release at its own `ActivateGeneration` (nv-stx-helper `install.rs`, step 4 of that verb).
//!
//! - **Who.** An unrestricted `node.admin` session on `agent.mgmt` (SEAM-14 INV-AUZ-13), or a console channel request
//!   that passed SEAM-23 §3.12 as the binding's console delegate under group `core_upgrade` (SEAM-17 §3.12; the
//!   plan, the start and the view only: the list and `/cancel` stay non-delegable). Both reach [`serve`]. The
//!   administrator sees and starts every service upgrade; the delegate (never `admin`) only one its own binding
//!   planned (the operation's `initiated_by`, [`visible`]): another principal's (a node administrator's or another
//!   binding's) and an unknown one take the same path to the same concealed 404 (SEAM-17 INV-MGT-09), and a corrupt
//!   one it may not see is that 404 too. Its plan's operation has origin `console_channel` and its audit records the
//!   console channel.
//! - **Record.** One `0x0040` operation of kind `service_upgrade` per upgrade (its ID the `upgrade_id`), whose `target`
//!   is the staged artifact it installs (`/v1/system/plugin-packages/staged/<digest>`). Its states: `queued` is
//!   planned, `running` and `awaiting_reconciliation` installing, `succeeded` installed, `failed` failed.
//! - **Plan.** `Idempotency-Key` from the head; the strict `ServiceUpgradePlanRequest`; the kind
//!   ([`kind_refusal`]): only `native-dependency` is served, `core`, `plugin` and `provider` are `validation_failed`
//!   (`MGT_FIELD_INVALID` on `artifact_kind`, their own routes), every other service kind `ERR_UNSUPPORTED`. Then
//!   under one hold of the store, the mode and the journal ([`PackageHost::install_txn`]): a replay of the key (the
//!   `0x0042` store, so a restart keeps it), the staged artifact (served, of kind `native-dependency`, else
//!   `MGT_FIELD_INVALID` on `staged_artifact_digest`; eligible now, else `DEP_DEV_ONLY_ARTIFACT`), then one batch of
//!   the operation (`queued`, rev 1), its `0x0042` record and its `dep.upgrade.planned` audit record (action 85) before
//!   the 201.
//! - **Start.** An empty body (or `{}`); the upgrade must be planned (`ERR_FAILED_PREREQUISITE`), the node's epoch the
//!   plan's (`DEP_MODE_EPOCH_STALE`) and its artifact still served and eligible. One batch of the `running` rev, its
//!   `0x0042` record and `dep.upgrade.started` (action 86), then the 202, then one helper `InstallRelease` of the
//!   artifact on a worker thread, bound to the persisted epoch and to the `running` record's seq. Its outcome is one
//!   more rev: `succeeded`, or `failed` with the helper's registered code; no result in time is
//!   `awaiting_reconciliation`. The outcome writes no audit record (like a core upgrade's completion; residual).
//! - **Restart** ([`resume`]): at agent start every service upgrade left `running` or `awaiting_reconciliation` gets
//!   its `InstallRelease` again. That is a reconciliation, not a blind retry (SEAM-20 INV-ERR-13): the helper verifies
//!   an installed tree against the manifest, answers Executed on a match and never overwrites one.
//! - **View** ([`view`]): the operation's latest rev, the staged record's name, release ID and statuses, and for an
//!   installed upgrade the path `InstallRelease` wrote. The `ETag` is the operation's revision.
//! - **Warning** ([`Answered`]): a service upgrade is a plugin/provider change (MVP §20 "Plugin changes"; SEAM-17 owner
//!   ruling of 13 November 2026), so the plan's 201 and the start's 202, and their replays, carry the
//!   plugin-installation routes' warning (`installation::plugin_change_warning`, MVP §20 L1456 verbatim) for every
//!   kind served (today `native-dependency`), with no confirmation step (SEAM-17 INV-MGT-21). The view (`GET`)
//!   carries none. The card is the one judge of that text: it serves only views that pass
//!   `ServiceUpgradeView::check_served`, and the console copies whatever warnings it receives (SEAM-23 INV-CON-50).
//! - **Pin** ([`pins`]): a service upgrade that has not failed keeps its staged artifact: removing it is
//!   `EXT_PACKAGE_REFERENCED` (`super::staged_remove`), since a dependent's `ActivateGeneration` reads the
//!   dependency's staged manifest.
//!
//! **data-service: the storage role's first admission without an agent restart** (storage admission PR2; the XO's
//! q134, no operator step), **and since S4.22 the lb role's** (the XO's option (b); the SEAM-19 co-owner's condition
//! (d), 17 November 2026). The same plan, start and view, with these differences:
//! - **The role.** Storage and the lb share the kind `data-service`, so a data-service never means storage: the role
//!   is read from the staged artifact's kept manifest ([`data_role`], the bytes the verifier admitted, re-hashed
//!   against the digest), whose `units[]` must list exactly one of `nv-stx-storage.service` and `nv-stx-lb.service`.
//!   Neither or both is refused before any write (the plan `MGT_FIELD_INVALID` on `staged_artifact_digest`, the start
//!   `ERR_FAILED_PREREQUISITE`). Every rule below then applies to that role's launcher only: a storage release is
//!   activated by the storage launcher, an lb release by the lb launcher (`mgmt::lb_launch`), never the other; the
//!   helper's `ActivateGeneration` checks the role's unit in the manifest again.
//! - **Who may.** Only a storage card: `lifecycle::serve` attaches the storage launcher to the store
//!   (`PackageHost::set_storage_launcher`) once the launcher's own start has returned (`StorageLauncher::run_at_start`),
//!   so no admission's launch lands inside that start's. Only the first admission: nv-stx-storage.service must be reported not
//!   active (`StorageLauncher::first_admission`, systemd's view). Without a launcher, or with the unit active or its
//!   state unknown, the plan and the start are `ERR_FAILED_PREREQUISITE` after the replay and staged-artifact checks
//!   and before any journal write ([`storage_gate`]): nothing is journalled or queued, and a running storage is never
//!   stopped or restarted. A live data-service upgrade (SEAM-19 §3.19 Drain/Resume) is out of scope.
//! - **Start's outcome.** After `InstallRelease` is Executed, the worker calls `StorageLauncher::admit`, which checks
//!   the unit again under the launcher's operation lock, then runs `super::super::role_launch::activate`: the role's
//!   `Stop` (a no-op on a stopped unit), `activating` journalled, `ActivateGeneration { target: Role(Storage) }`,
//!   `active` or `failed` journalled, then the launch with a fresh token. The operation's last rev is `succeeded`
//!   only after `active` is journalled, and the view shows that as `activated` (SEAM-19 INV-DEP-21: an install is never
//!   reported as an activation; a data-service upgrade is never `installed`). A refused admission is `failed`
//!   `ERR_FAILED_PREREQUISITE`, a failed activation `failed` `DEP_HELPER_REFUSED` (the helper's detail is logged), and
//!   an unknown one (`activating` left standing) `awaiting_reconciliation`.
//! - **Restart** ([`resume_activations`], run by `lifecycle::serve` after the storage launcher's start has reconciled
//!   an interrupted activation): an unsettled data-service upgrade settles from the storage role's `RoleActivation`
//!   records journalled since its `running` rev, when there are any: `active` of its release is `succeeded`, `failed`
//!   of it is `failed`, `activating` stays unsettled, another release's is `failed` `ERR_FAILED_PREREQUISITE`. With none,
//!   the activation never began, and the job runs again from `InstallRelease` (the gate included).
//!
//! **third-party-runtime: the roll of one TiKV store or PD member** (OQ-D0-17 (B); SEAM-19 §3.19). Its plan runs
//! [`tpr_gate`] where a data-service plan runs its role gate: the member (`nv-stx-pd.service` or `nv-stx-tikv.service`,
//! exactly one, from the kept manifest; else `MGT_FIELD_INVALID` on `staged_artifact_digest`), then PD's view from the
//! CP-019 broker in storage (`storage.broker.local`'s scope-free meta-health read; the agent holds no meta-plane
//! credential) and the verdict (`super::roll_safety`). Not quorum-safe, or unknown (no broker, no answer, a refusal, no
//! single local member), is `DEP_ROLL_QUORUM_UNSAFE`, after the replay and staged-artifact checks and before any
//! write; on a 1 PD + 1 TiKV node every plan is refused by construction. A quorum-safe plan is journalled (slice 3). Its
//! start's job is `super::meta_roll`'s: `InstallRelease`, the gate read again immediately before the drain, the drain,
//! the boundary journalled, the activation, the restart, readiness and the resume, journal first, so [`resume`] picks
//! it up at the next agent start. Its `succeeded` rev is shown `activated`. `/cancel` stays a Reserved route, so it is
//! refused before and after the install/restart boundary. **TPR first install** (`super::meta_first`): on a node with
//! no existing-install signal for the member, the plan is a first install instead (no broker, no drain), a mixed state
//! is `ERR_FAILED_PREREQUISITE`, and a live member keeps the roll gate.

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroU64;
use std::str::FromStr;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::helper::{self, HelperAction, HelperRequest, Outcome};
use nv_stx_config::role_activation::{self, ActivationState};
use nv_stx_config::staged_artifact::{self as staged_rec, CodeTable, StagedArtifactRecord};
use nv_stx_errors::{ErrorCode, dep, err, registry};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::installation::plugin_change_warning;
use nv_stx_mgmt_api::meta::{
    AuthorityScopeWire, Link, ParentRef, ResourceKind, ResourceMeta, Revision, Rfc3339Millis,
};
use nv_stx_mgmt_api::operation::{
    self as mop, OperationKind, OperationRecord, OperationState, Origin,
};
use nv_stx_mgmt_api::package::STAGED_PATH;
use nv_stx_mgmt_api::service_upgrade::{
    SERVICE_UPGRADE_KIND, SERVICE_UPGRADES_PATH, ServiceRelease, ServiceUpgradePlanRequest,
    ServiceUpgradeState, ServiceUpgradeView, installed_path,
};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{NodeId, OperationId, PrincipalId, RequestId};
use nv_stx_types::topology::ServiceRole;
use nv_stx_types::{ArtifactDigest, ArtifactKind};
use tokio::io::AsyncRead;

use super::{InstallTxn, PackageHost, eligible, idempotency_key, roll_safety};
use crate::journal::store::PersistPhase;
use crate::mgmt::idempotency::{self as idem, Prior};
use crate::mgmt::listener::OsEntropy;
use crate::mgmt::local::{ClaimHost, MAX_BODY_BYTES, Refusal, request_reconcile};
use crate::mgmt::operations as ops;
use crate::mgmt::role_launch::Activated;
use crate::mgmt::session::{Answer, Head, read_body};
use crate::mgmt::upgrade_audit::{self, Origin as AuditOrigin, ServiceStep, UpgradeActor};
use nv_stx_topology::meta_quorum::Verdict;

/// The plan's operation name (route registry `system.service_upgrades.create`), its idempotency binding's operation.
const CREATE_OPERATION: &str = "system.service_upgrades.create";
/// The start's operation name (`system.service_upgrades.start`).
const START_OPERATION: &str = "system.service_upgrades.start";
/// The text a view shows for a release or status whose staged record is gone.
const UNAVAILABLE: &str = "unavailable";

/// Whether `method` and `target` are one of this module's served routes. The list (`GET` of the collection) and
/// `/cancel` are not: they fall through to their Reserved rows.
pub(crate) fn is_route(method: &str, target: &str) -> bool {
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    let Some(rest) = path.strip_prefix(SERVICE_UPGRADES_PATH) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    matches!(
        (method, parts.as_slice()),
        ("POST", [""]) | ("POST", ["", _, "start"]) | ("GET", ["", _])
    )
}

/// The target of a service upgrade's operation: the staged artifact it installs.
pub(crate) fn staged_target(digest: &ArtifactDigest) -> String {
    format!("{STAGED_PATH}/{digest}")
}

/// The staged artifact a service upgrade's target names.
fn digest_of_target(target: &str) -> Option<ArtifactDigest> {
    let text = target.strip_prefix(STAGED_PATH)?.strip_prefix('/')?;
    ArtifactDigest::from_str(text).ok()
}

/// The routes on `agent.mgmt`: an unrestricted `node.admin` session (SEAM-14 INV-AUZ-13).
pub(crate) async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &nv_stx_auth::session::VerifiedSession,
    host: &ClaimHost,
    request: &RequestId,
) -> Answer {
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    // SEAM-17 INV-MGT-34: no packages store is an error, never a silent success
    let Some(p) = host.packages.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let by = UpgradeActor {
        principal: session.principal_id,
        origin: AuditOrigin::Node,
        request: *request,
    };
    serve(s, head, &by, true, p).await
}

/// The routes for `by`, once authorized: the local route's `node.admin` session ([`route`], `admin`) or the console
/// channel's delegate of a binding that delegates `core_upgrade` (`console::dispatch`; never `admin`: it sees and
/// starts only an upgrade it planned).
pub(crate) async fn serve<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    by: &UpgradeActor,
    admin: bool,
    p: &Arc<PackageHost>,
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    let path = head
        .target
        .split_once('?')
        .map_or(head.target.as_str(), |(p, _)| p)
        .to_owned();
    let rest = path.strip_prefix(SERVICE_UPGRADES_PATH).unwrap_or_default();
    let parts: Vec<&str> = rest.split('/').collect();
    let id = |t: &str| OperationId::parse_text(t).ok();
    match (head.method.as_str(), parts.as_slice()) {
        ("POST", [""]) => {
            // SEAM-17 INV-MGT-10: the key is read from the head, before the body
            let key = match idempotency_key(&head) {
                Ok(k) => k,
                Err(r) => return refuse(r),
            };
            match read_body(s, &head, MAX_BODY_BYTES).await {
                Ok(body) => plan(p, by, &key, &body).await,
                Err(r) => refuse(r),
            }
        }
        ("POST", ["", u, "start"]) => {
            let key = match idempotency_key(&head) {
                Ok(k) => k,
                Err(r) => return refuse(r),
            };
            let body = match read_body(s, &head, MAX_BODY_BYTES).await {
                Ok(b) => b,
                Err(r) => return refuse(r),
            };
            match id(u) {
                Some(u) => start(p, by, admin, &key, u, &body),
                None => refuse(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
            }
        }
        ("GET", ["", u]) => match id(u) {
            Some(u) => get(p, by.principal, admin, &u, &by.request),
            None => refuse(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
        },
        // SEAM-20 INV-ERR-06: an unknown route is the concealed not_found
        _ => refuse(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
    }
}

/// `unsupported_feature` naming `field` (the installation create's form, SEAM-17 owner ruling of 10 November 2026).
fn unsupported(field: &'static str) -> Refusal {
    Refusal::Problem {
        code: err::ERR_UNSUPPORTED,
        status: None,
        field: Some(field),
        reconcile: None,
    }
}

/// Why an `artifact_kind` is not this route's (SEAM-17 §3.12, the joint ruling): `None` for `native-dependency`,
/// (storage admission PR2) `data-service` and (OQ-D0-17 (B) slice 1) `third-party-runtime`, which goes on to its
/// safety gate ([`tpr_gate`]). `core` has `/v1/system/upgrades` and `plugin`/`provider` the installation routes, so
/// they are `validation_failed`; the other service kinds belong here but are not served, so they are
/// `unsupported_feature`.
fn kind_refusal(kind: ArtifactKind) -> Option<Refusal> {
    match kind {
        ArtifactKind::NativeDependency
        | ArtifactKind::DataService
        | ArtifactKind::ThirdPartyRuntime => None,
        ArtifactKind::Core | ArtifactKind::Plugin | ArtifactKind::Provider => {
            Some(Refusal::field("artifact_kind"))
        }
        ArtifactKind::KmsService | ArtifactKind::ManagementService | ArtifactKind::Profile => {
            Some(unsupported("artifact_kind"))
        }
    }
}

/// The gate of a third-party-runtime release `digest` (OQ-D0-17 (B) slice 1; SEAM-19 §3.19 step (2)), read before the
/// store's hold (it waits for the broker) and applied under it after the replay and staged-artifact checks, so nothing is
/// journalled or started on any answer. The target member comes from the kept manifest
/// ([`roll_safety::roll_target`]; neither or both units is `MGT_FIELD_INVALID` on `staged_artifact_digest`), the
/// verdict from PD's view through the CP-019 broker on a blocking thread ([`roll_safety::assess`]). `Unsafe` and
/// `Unknown` are `DEP_ROLL_QUORUM_UNSAFE` (unknown counts as unsafe, SEAM-11's `SafetyReport` rule); `Safe` is `None`:
/// the plan is journalled, and the roll (slice 3, `super::meta_roll`) reads the gate again immediately before its drain.
/// TPR first install: with the host facts attached, the mode is inferred first (`super::meta_first::infer`): a clean
/// host is a first install (for TiKV only once PD is active), a mixed state `ERR_FAILED_PREREQUISITE`, and only a
/// live member reaches the quorum gate.
async fn tpr_gate(p: &PackageHost, digest: &ArtifactDigest) -> Option<Refusal> {
    let target = match roll_safety::roll_target(p, digest) {
        Ok(t) => t,
        Err(why) => {
            tracing::warn!(f.artifact = %digest, reason = %why,
                "service upgrade: third-party-runtime refused before any write (no single member)");
            return Some(Refusal::field("staged_artifact_digest"));
        }
    };
    // TPR first install: the mode is inferred from this node's own facts (`super::meta_first`, module doc
    // "Inference"); a live member goes on to the roll gate below, unchanged
    if let Some(host) = p.meta_host() {
        let s = super::meta_first::signals(p, host.clone(), target).await;
        match super::meta_first::infer(&s) {
            super::meta_first::Inferred::FirstInstall => {
                if target == nv_stx_topology::meta_quorum::MetaRollTarget::Tikv {
                    // asks systemd, as the data-service gate does before the hold
                    if let Err(why) = super::meta_first::pd_ready(p, host.as_ref()) {
                        tracing::warn!(f.artifact = %digest, member = ?target, reason = %why,
                            "service upgrade: third-party-runtime first install refused before any write (PD first)");
                        return Some(Refusal::problem(err::ERR_FAILED_PREREQUISITE));
                    }
                }
                tracing::info!(f.artifact = %digest, member = ?target,
                    "service upgrade: third-party-runtime first install (no existing-install signal on this node)");
                return None;
            }
            super::meta_first::Inferred::Mixed(why) => {
                tracing::warn!(f.artifact = %digest, member = ?target, reason = %why,
                    "service upgrade: third-party-runtime refused before any write (neither a clean host nor a live member)");
                return Some(Refusal::problem(err::ERR_FAILED_PREREQUISITE));
            }
            super::meta_first::Inferred::LiveMember => {}
        }
    }
    let broker = p.broker();
    let verdict = tokio::task::spawn_blocking(move || {
        roll_safety::assess(broker.as_ref(), target, roll_safety::local_addrs)
    })
    .await
    .unwrap_or_else(|e| Verdict::Unknown(format!("the gate's thread failed: {e}")));
    match verdict {
        Verdict::Safe => {
            tracing::info!(f.artifact = %digest, member = ?target,
                "service upgrade: third-party-runtime roll is quorum-safe at plan");
            None
        }
        Verdict::Unsafe(why) | Verdict::Unknown(why) => {
            tracing::warn!(f.artifact = %digest, member = ?target, reason = %why,
                "service upgrade: third-party-runtime refused before any write (the roll is not quorum-safe)");
            Some(Refusal::problem(dep::DEP_ROLL_QUORUM_UNSAFE))
        }
    }
}

/// The storage role's unit, which a storage release's manifest lists (the helper's `ROLE_UNITS` row).
const STORAGE_UNIT: &str = crate::mgmt::storage_launch::STORAGE_UNIT;
/// The lb role's unit, which an lb release's manifest lists.
const LB_UNIT: &str = crate::mgmt::lb_launch::LB_UNIT;

/// The role a data-service release is activated as (module doc, "data-service: the role"): storage and the lb share
/// the kind (S4.22), so the role is read from the staged artifact's kept manifest (`PackageHost::kept_units`: the bytes
/// the verifier admitted, re-hashed against the digest), whose `units[]` must name exactly one of the two role units.
/// The helper's `ActivateGeneration` checks the same list again before it acts.
///
/// # Errors
/// The manifest is unreadable, or names neither role's unit or both (the text names why): refused, never guessed.
pub(crate) fn data_role(p: &PackageHost, digest: &ArtifactDigest) -> Result<ServiceRole, String> {
    let Some(units) = p.kept_units(digest) else {
        return Err("the release's kept manifest is missing or does not hash to its digest".into());
    };
    let storage = units.iter().any(|u| u == STORAGE_UNIT);
    let lb = units.iter().any(|u| u == LB_UNIT);
    match (storage, lb) {
        (true, false) => Ok(ServiceRole::Storage),
        (false, true) => Ok(ServiceRole::Lb),
        (true, true) => Err(format!(
            "the release lists both {STORAGE_UNIT} and {LB_UNIT}: its role is ambiguous"
        )),
        (false, false) => Err(format!(
            "the release lists neither {STORAGE_UNIT} nor {LB_UNIT}: it is no data-service role's release"
        )),
    }
}

/// Whether a data-service upgrade of `role` may be planned or started now (module doc, "data-service"): the role's
/// launcher is attached and its unit is reported not active. Read before the store's hold for a plan (it asks
/// systemd), applied under it after the replay check. The text names why not.
fn role_gate(p: &PackageHost, role: ServiceRole) -> Result<(), String> {
    match role {
        ServiceRole::Storage => p.storage_launcher().map_or_else(
            || {
                Err("no storage launcher is attached (not a storage card, or the agent's start of storage has not \
                     returned yet), so no storage release is admitted now"
                    .to_owned())
            },
            |l| l.first_admission(),
        ),
        ServiceRole::Lb => p.lb_launcher().map_or_else(
            || {
                Err("no lb launcher is attached (not an lb card, or the agent's start of the lb has not returned \
                     yet), so no lb release is admitted now"
                    .to_owned())
            },
            |l| l.first_admission(),
        ),
        other => Err(format!("{other:?} is not a data-service role")),
    }
}

/// The gate of a data-service release `digest` ([`data_role`], then [`role_gate`]): `Err` carries the refusal.
fn data_gate(p: &PackageHost, digest: &ArtifactDigest) -> Result<ServiceRole, Refusal> {
    let role = data_role(p, digest).map_err(|why| {
        tracing::warn!(f.artifact = %digest, reason = %why,
            "service upgrade: data-service refused before any write (no single role)");
        Refusal::field("staged_artifact_digest")
    })?;
    role_gate(p, role).map_err(|why| gate_refusal(&why, digest, role))?;
    Ok(role)
}

/// The refusal of a data-service plan or start the gate closed ([`role_gate`]), logged with why.
fn gate_refusal(why: &str, digest: &ArtifactDigest, role: ServiceRole) -> Refusal {
    tracing::warn!(f.artifact = %digest, role = ?role, reason = %why,
        "service upgrade: data-service refused before any write (the role's first admission only)");
    Refusal::problem(err::ERR_FAILED_PREREQUISITE)
}

/// The kind of the staged artifact `digest`: its served record's, else its last `0x8030` record's in `frames` (a
/// removed artifact's), else `native-dependency` (the only kind served before data-service).
fn kind_of(
    staged: Option<&StagedArtifactRecord>,
    frames: &[Frame],
    digest: &ArtifactDigest,
) -> ArtifactKind {
    if let Some(r) = staged {
        return r.kind;
    }
    frames
        .iter()
        .rev()
        .filter(|f| f.record_type == staged_rec::RECORD_TYPE)
        .find_map(|f| {
            staged_rec::decode(&f.payload, f.payload_version)
                .ok()
                .filter(|r| r.artifact == digest.0)
                .map(|r| r.kind)
        })
        .unwrap_or(ArtifactKind::NativeDependency)
}

/// The plan body: each member read first, so a refusal names it; then the strict request.
fn read_plan(body: &[u8]) -> Result<ServiceUpgradePlanRequest, Refusal> {
    let raw: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| Refusal::problem(nv_stx_errors::mgt::MGT_FIELD_INVALID))?;
    let Some(k) = raw.get("artifact_kind") else {
        return Err(Refusal::field("artifact_kind"));
    };
    let kind: ArtifactKind =
        serde_json::from_value(k.clone()).map_err(|_| Refusal::field("artifact_kind"))?;
    if let Some(r) = kind_refusal(kind) {
        return Err(r);
    }
    match raw.get("staged_artifact_digest") {
        Some(d) if serde_json::from_value::<ArtifactDigest>(d.clone()).is_ok() => {}
        _ => return Err(Refusal::field("staged_artifact_digest")),
    }
    serde_json::from_value(raw).map_err(|_| Refusal::problem(nv_stx_errors::mgt::MGT_FIELD_INVALID))
}

/// The node of the journal `t` holds.
fn node_of(t: &InstallTxn<'_>) -> Result<([u8; 16], NodeId), ErrorCode> {
    let node = t.journal.node_id().ok_or(err::ERR_INTERNAL)?;
    Ok((
        node,
        NodeId::from_bytes(node).map_err(|_| err::ERR_INTERNAL)?,
    ))
}

/// Every decodable `0x0040` record of `id` in `frames`, in journal order.
fn history(frames: &[Frame], id: &OperationId) -> Vec<(u64, OperationRecord)> {
    frames
        .iter()
        .filter(|f| f.record_type == mop::RECORD_TYPE)
        .filter_map(|f| {
            mop::decode_operation_record(&f.payload, f.payload_version)
                .ok()
                .filter(|r| r.operation_id == *id)
                .map(|r| (f.seq, r))
        })
        .collect()
}

/// Whether `principal` may see and start service upgrade `r` (SEAM-17 INV-MGT-09): `admin` (the `agent.mgmt`
/// administrator) sees every one, the console delegate only one it planned. Every rev keeps the plan's
/// `initiated_by`.
fn visible(r: &OperationRecord, principal: PrincipalId, admin: bool) -> bool {
    admin || r.initiated_by == principal
}

/// The answer to a corrupt operation (S6-R18 amended, `PackageHost::operation`'s rule): the defined error to one who
/// may see it (its last decodable rev's initiator, or `admin`), else the concealed 404 an absent one gets.
fn corrupt_answer(
    initiator: Option<PrincipalId>,
    principal: PrincipalId,
    admin: bool,
) -> ErrorCode {
    if admin || initiator == Some(principal) {
        err::ERR_INTERNAL
    } else {
        err::ERR_CONCEALED_NOT_FOUND
    }
}

/// The operation record's origin of a request from `o`.
const fn operation_origin(o: AuditOrigin) -> Origin {
    match o {
        AuditOrigin::Node => Origin::HttpNode,
        AuditOrigin::Channel => Origin::ConsoleChannel,
    }
}

/// Whether a service upgrade that has not failed (or been cancelled) names `digest`: the staged artifact stays.
pub(crate) fn pins(frames: &[Frame], digest: &[u8; 32]) -> bool {
    let target = staged_target(&ArtifactDigest(*digest));
    let mut latest: BTreeMap<OperationId, OperationState> = BTreeMap::new();
    for f in frames.iter().filter(|f| f.record_type == mop::RECORD_TYPE) {
        if let Ok(r) = mop::decode_operation_record(&f.payload, f.payload_version)
            && r.kind == OperationKind::ServiceUpgrade
            && r.target == target
        {
            latest.insert(r.operation_id, r.state);
        }
    }
    latest
        .values()
        .any(|s| !matches!(s, OperationState::Failed | OperationState::Cancelled))
}

/// Whether a service upgrade of `digest` has succeeded (its latest rev is `succeeded`): the helper installed the
/// release (S4.13 slice 2, R34 (2): the agent's admitted-native document names only a release a succeeded service
/// upgrade installed).
pub(crate) fn installed(frames: &[Frame], digest: &[u8; 32]) -> bool {
    let target = staged_target(&ArtifactDigest(*digest));
    let mut latest: BTreeMap<OperationId, OperationState> = BTreeMap::new();
    for f in frames.iter().filter(|f| f.record_type == mop::RECORD_TYPE) {
        if let Ok(r) = mop::decode_operation_record(&f.payload, f.payload_version)
            && r.kind == OperationKind::ServiceUpgrade
            && r.target == target
        {
            latest.insert(r.operation_id, r.state);
        }
    }
    latest.values().any(|s| *s == OperationState::Succeeded)
}

/// The view's state of an operation state of an upgrade of `kind`: `succeeded` is a native-dependency's `installed`
/// and a data-service's `activated` (the worker writes it only after the storage role's `active` record; SEAM-19
/// INV-DEP-21).
fn state_of(s: OperationState, kind: ArtifactKind) -> ServiceUpgradeState {
    match s {
        OperationState::Queued => ServiceUpgradeState::Planned,
        OperationState::Running
        | OperationState::Cancelling
        | OperationState::AwaitingReconciliation => ServiceUpgradeState::Installing,
        OperationState::Succeeded
            if matches!(
                kind,
                ArtifactKind::DataService | ArtifactKind::ThirdPartyRuntime
            ) =>
        {
            ServiceUpgradeState::Activated
        }
        OperationState::Succeeded => ServiceUpgradeState::Installed,
        OperationState::Failed | OperationState::Cancelled => ServiceUpgradeState::Failed,
    }
}

/// The problem document a failed view's `failure` carries for `code`.
fn problem_of(code: ErrorCode, request: &RequestId) -> Option<nv_stx_mgmt_api::Problem> {
    let (_, body) = crate::mgmt::local::problem_body_reconciled(
        code,
        None,
        None,
        &request.to_text(),
        None,
        None,
        None,
    )?;
    serde_json::from_slice(&body).ok()
}

/// What a rendered view answers (module doc, "Warning").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answered {
    /// `GET /{upgrade_id}`: no warning; (TPR first install) the member unit's enable status read live before the
    /// store's hold ([`member_enabled_of`]), shown only on a third-party-runtime upgrade that ended `activated`.
    View(Option<bool>),
    /// The plan's 201 or the start's 202, first or replayed: the plugin-change warning.
    Change,
}

/// The view of rev `op` of a service upgrade of `kind` on `node`, with its staged record `staged` (when still served),
/// as the `answered` route serves it, checked by `ServiceUpgradeView::check` before it is served.
fn view(
    op: &OperationRecord,
    kind: ArtifactKind,
    staged: Option<&StagedArtifactRecord>,
    node: &NodeId,
    request: &RequestId,
    answered: Answered,
) -> Result<ServiceUpgradeView, ErrorCode> {
    let id = op.operation_id.to_text();
    let digest = digest_of_target(&op.target).ok_or(err::ERR_INTERNAL)?;
    let artifact_kind = kind;
    let state = state_of(op.state, artifact_kind);
    let node_text = node.to_text();
    let kind = |k: &str| ResourceKind::new(k).map_err(|_| err::ERR_INTERNAL);
    let at = |ms: u64| Rfc3339Millis::from_unix_millis(ms).ok_or(err::ERR_INTERNAL);
    let (name, release_id) = staged.map_or_else(
        || (UNAVAILABLE.to_owned(), UNAVAILABLE.to_owned()),
        |s| (s.name.clone(), s.release_id.clone()),
    );
    let (signature_status, provenance_status) = staged.map_or_else(
        || (UNAVAILABLE.to_owned(), UNAVAILABLE.to_owned()),
        |s| {
            (
                s.signature_status.as_str().to_owned(),
                s.provenance_status.as_str().to_owned(),
            )
        },
    );
    let failure = match state {
        ServiceUpgradeState::Failed => {
            let code = op
                .error_detail_code
                .as_deref()
                .and_then(registry::lookup_name)
                .map_or(dep::DEP_HELPER_REFUSED, registry::CodeEntry::code);
            Some(problem_of(code, request).ok_or(err::ERR_INTERNAL)?)
        }
        _ => None,
    };
    let v = ServiceUpgradeView {
        meta: ResourceMeta {
            id: id.clone(),
            kind: kind(SERVICE_UPGRADE_KIND)?,
            parents: vec![ParentRef {
                kind: kind("node")?,
                id: node_text.clone(),
            }],
            authority_scope: AuthorityScopeWire::Node,
            authority_id: node_text,
            revision: Revision::new(NonZeroU64::new(op.rev).ok_or(err::ERR_INTERNAL)?),
            lifecycle_state: state.as_str().to_owned(),
            created_at: at(op.accepted_unix_ms)?,
            updated_at: at(op.finished_unix_ms.unwrap_or(op.accepted_unix_ms))?,
            display_name: None,
            links: vec![
                Link::new("self", format!("{SERVICE_UPGRADES_PATH}/{id}"))
                    .map_err(|_| err::ERR_INTERNAL)?,
            ],
            permitted_actions: Vec::new(),
        },
        upgrade_id: op.operation_id,
        request: ServiceUpgradePlanRequest {
            artifact_kind,
            staged_artifact_digest: digest,
        },
        state,
        installed_path: (state == ServiceUpgradeState::Installed)
            .then(|| installed_path(&name, &release_id)),
        release: ServiceRelease {
            name,
            release_id,
            artifact_digest: digest,
        },
        failure,
        signature_status,
        provenance_status,
        // SEAM-17 INV-MGT-21: every plugin/provider change answer carries the MVP §20 L1456 warning, the installation
        // routes' own value, with nothing to confirm; the view is no change and carries none
        warnings: match answered {
            Answered::Change => vec![plugin_change_warning()],
            Answered::View(_) => Vec::new(),
        },
        // read live, never journalled: only a third-party-runtime upgrade that ended activated has a member to show
        member_enabled: match answered {
            Answered::View(enabled)
                if artifact_kind == ArtifactKind::ThirdPartyRuntime
                    && state == ServiceUpgradeState::Activated =>
            {
                enabled
            }
            _ => None,
        },
    };
    // the card's own rules, the warning rule included: a reader no longer judges the warnings (SEAM-23 INV-CON-50)
    if let Err(e) = v.check_served() {
        tracing::error!(f.upgrade_id = %id, rule = ?e, "service upgrade: the view breaks a SEAM-17 rule; not served");
        return Err(err::ERR_INTERNAL);
    }
    Ok(v)
}

/// The JSON body and entity tag of [`view`].
fn rendered(
    op: &OperationRecord,
    kind: ArtifactKind,
    staged: Option<&StagedArtifactRecord>,
    node: &NodeId,
    request: &RequestId,
    answered: Answered,
) -> Result<(Vec<u8>, String), ErrorCode> {
    let v = view(op, kind, staged, node, request, answered)?;
    let body = serde_json::to_vec(&v).map_err(|_| err::ERR_INTERNAL)?;
    Ok((body, v.meta.revision.etag()))
}

/// A replay's renderer of a body over 1 KiB: the view of the rev the recorded entity tag names, as it was answered
/// (only the plan and the start replay, so with the plugin-change warning).
fn replay_body(
    frames: &[Frame],
    staged: &HashMap<[u8; 32], StagedArtifactRecord>,
    node: &NodeId,
    request: &RequestId,
    link: &str,
    etag: Option<&str>,
) -> Option<Vec<u8>> {
    let id = OperationId::parse_text(
        link.strip_prefix(SERVICE_UPGRADES_PATH)?
            .strip_prefix('/')?,
    )
    .ok()?;
    let rev: u64 = etag?.strip_prefix("\"r")?.strip_suffix('"')?.parse().ok()?;
    let (_, op) = history(frames, &id)
        .into_iter()
        .find(|(_, r)| r.rev == rev)?;
    let digest = digest_of_target(&op.target)?;
    let rec = staged.get(&digest.0);
    rendered(
        &op,
        kind_of(rec, frames, &digest),
        rec,
        node,
        request,
        Answered::Change,
    )
    .ok()
    .map(|(b, _)| b)
}

/// What a plan or a start decided under the store's hold.
enum Decided {
    /// Answered: a refusal or a replay.
    Answer(Answer),
    /// Journalled: the answer, and for a start the worker's job.
    Accepted(Answer, Option<Job>),
}

/// One helper request a started upgrade (or a restart) makes.
#[derive(Debug, Clone, Copy)]
pub(super) struct Job {
    pub(super) upgrade_id: OperationId,
    pub(super) node: NodeId,
    pub(super) artifact: ArtifactDigest,
    pub(super) epoch: DevelopmentEpoch,
    /// The seq of the operation's latest record (`running` for a fresh start): the request's `journal_seq`.
    pub(super) seq: u64,
    /// The staged artifact's kind: a data-service is activated after its install (module doc, "data-service").
    pub(super) kind: ArtifactKind,
    /// A data-service's role ([`data_role`]): the launcher that activates it; `None` for another kind, or a resumed
    /// data-service whose role cannot be read now (its activation is then refused).
    pub(super) role: Option<ServiceRole>,
    /// The seq of the operation's first `running` record: a data-service activation's `RoleActivation` records come
    /// after it ([`resume_activations`]).
    pub(super) since: u64,
    /// Asked again at the agent's start: a data-service job first settles from the journal ([`settled_activation`]).
    pub(super) resumed: bool,
}

/// A replay's body renderer: (frames, link, entity tag) to the body, `None` when it cannot be rendered.
type Render<'a> = &'a dyn Fn(&[Frame], &str, Option<&str>) -> Option<Vec<u8>>;

/// The idempotency check of a mutation: `Ok(None)` runs it, `Ok(Some(answer))` answers a replay or a conflict.
fn prior_answer(
    p: &PackageHost,
    t: &InstallTxn<'_>,
    node: [u8; 16],
    b: &idem::Binding,
    render: Render<'_>,
) -> Result<Option<Answer>, ErrorCode> {
    // SEAM-17 INV-MGT-10: the same key and body replay the first answer, across restarts; another body is a conflict
    // and nothing runs
    match idem::prior(
        &p.idem_decoded,
        t.journal.frames(),
        b,
        &p.retention.at(Some(node)),
    )? {
        Prior::Fresh => Ok(None),
        Prior::Replay(r) => Ok(Some(idem::replay(&r, t.journal.frames(), render))),
        Prior::Conflict => Err(err::ERR_IDEMPOTENCY_KEY_REUSED),
    }
}

/// Appends `op`, its idempotency record for `answer` and its audit record in one batch (SEAM-17 INV-MGT-07), then
/// applies `op` to the store; the seq of `op`'s frame.
#[allow(clippy::too_many_arguments)]
fn commit(
    p: &PackageHost,
    t: &mut InstallTxn<'_>,
    node: [u8; 16],
    by: &UpgradeActor,
    b: &idem::Binding,
    op: &OperationRecord,
    answer: (u16, &[u8], &str),
    started: bool,
) -> Result<u64, Refusal> {
    let code = Refusal::problem;
    let (status, body, tag) = answer;
    let digest = digest_of_target(&op.target).ok_or_else(|| code(err::ERR_INTERNAL))?;
    let ns =
        crate::mgmt::claim_audit::unix_ns(t.now_unix_ms).ok_or_else(|| code(err::ERR_INTERNAL))?;
    let step = ServiceStep {
        upgrade_id: *op.operation_id.as_bytes(),
        to_digest: digest.0,
        started,
    };
    let audit = upgrade_audit::service_audit_record(node, ns, by, step, t.mode).map_err(|e| {
        tracing::warn!(error = %e, "service upgrade: no audit record");
        code(err::ERR_INTERNAL)
    })?;
    let audit_ref = idem::audit_ref(&audit).ok_or_else(|| code(err::ERR_INTERNAL))?;
    let link = format!("{SERVICE_UPGRADES_PATH}/{}", op.operation_id.to_text());
    let outcome = idem::Outcome {
        status,
        body,
        link: &link,
        etag: Some(tag),
        resource_id: Some(*op.operation_id.as_bytes()),
    };
    // the boot clock at the terminal outcome: the record's stamp, and the clock the last check runs at
    let at = p.retention.at(Some(node));
    let record = idem::record(b, &outcome, audit_ref, t.now_unix_ms, at.boot).map_err(code)?;
    // Per SEAM-20 §3.16, under the append's lock, the key is still unrecorded and the capacity holds
    idem::admit(&p.idem_decoded, t.journal.frames(), b, &at, record.2.len())
        .map_err(|e| code(e.code()))?;
    let entry = ops::entry(op).map_err(|_| code(err::ERR_INTERNAL))?;
    // SEAM-17 INV-MGT-07: the operation's rev, its idempotency record and its audit record are one fdatasync'd batch,
    // before the 2xx; SEAM-19 INV-DEP-09: one change is one batch
    if let Err(e) = t.journal.append_batch(&[entry, record, audit]) {
        tracing::warn!(error = %e, f.upgrade_id = %op.operation_id.to_text(), "service upgrade: the batch was not journalled");
        let c = e.code(PersistPhase::Append);
        // SEAM-20 INV-ERR-13: the batch may be durable; its audit record holds this request's ID
        if c == err::ERR_OUTCOME_UNKNOWN {
            return Err(Refusal::outcome_unknown(request_reconcile(&by.request)));
        }
        return Err(code(c));
    }
    t.ops.apply(op.clone());
    // the batch's only 0x0040 frame is now the newest
    t.journal
        .frames()
        .iter()
        .rev()
        .find(|f| f.record_type == mop::RECORD_TYPE)
        .map(|f| f.seq)
        .ok_or_else(|| code(err::ERR_INTERNAL))
}

/// Runs `f` under the store's hold; an error code is its problem.
fn decide(p: &PackageHost, f: impl FnOnce(InstallTxn<'_>) -> Result<Decided, Refusal>) -> Decided {
    match p.install_txn(|t| Ok(f(t))) {
        Ok(Ok(d)) => d,
        Ok(Err(r)) => Decided::Answer(Answer::Refused(r)),
        Err(c) => Decided::Answer(Answer::Refused(Refusal::problem(c))),
    }
}

async fn plan(p: &PackageHost, by: &UpgradeActor, key: &str, body: &[u8]) -> Answer {
    let req = match read_plan(body) {
        Ok(r) => r,
        Err(r) => return Answer::Refused(r),
    };
    // read before the store's hold: it reads the kept manifest and asks systemd (module doc, "data-service")
    let gate = (req.artifact_kind == ArtifactKind::DataService)
        .then(|| data_gate(p, &req.staged_artifact_digest));
    // OQ-D0-17 (B) slice 1: a third-party-runtime member's safety gate, read before the hold too (it asks the broker)
    let tpr = if req.artifact_kind == ArtifactKind::ThirdPartyRuntime {
        Some(tpr_gate(p, &req.staged_artifact_digest).await)
    } else {
        None
    };
    let decided = decide(p, |mut t| {
        let code = Refusal::problem;
        // S6-R18b: an unreadable store is never appended to
        if t.ops.unreadable() {
            return Err(code(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
        let (node, node_id) = node_of(&t).map_err(code)?;
        let b = idem::Binding::new(
            node,
            by.principal,
            key,
            CREATE_OPERATION,
            SERVICE_UPGRADES_PATH,
            None,
            idem::body_digest(body),
        )
        .map_err(code)?;
        let staged = t.staged;
        let render = |f: &[Frame], link: &str, etag: Option<&str>| {
            replay_body(f, staged, &node_id, &by.request, link, etag)
        };
        if let Some(a) = prior_answer(p, &t, node, &b, &render).map_err(code)? {
            return Ok(Decided::Answer(a));
        }
        // the staged artifact: served and of this route's kind (MGT_FIELD_INVALID), eligible now (DEP_DEV_ONLY_ARTIFACT)
        let rec = match staged.get(&req.staged_artifact_digest.0) {
            Some(r) if r.kind == req.artifact_kind => r,
            _ => return Err(Refusal::field("staged_artifact_digest")),
        };
        // SEAM-19 INV-DEP-14: a development-verified artifact is never usable outside its development epoch
        if !eligible(rec.mode, rec.development_epoch, Some(t.mode)) {
            return Err(code(dep::DEP_DEV_ONLY_ARTIFACT));
        }
        // SEAM-19 INV-DEP-21: a data-service is planned only for its one role's first admission (storage or lb), on a
        // card of that role whose unit is not running; refused before any write
        if let Some(Err(r)) = gate {
            return Err(r);
        }
        // OQ-D0-17 (B) slice 1, SEAM-19 §3.19 step (2): a third-party-runtime member is planned only when restarting it
        // keeps PD's and TiKV's quorums (unknown is unsafe); refused before any write
        if let Some(Some(r)) = tpr {
            return Err(r);
        }
        // nv-stx ruling (a): the ID comes only from the agent's entropy
        let upgrade_id = OperationId::generate(&mut OsEntropy(SystemRandom::new()))
            .map_err(|_| code(err::ERR_INTERNAL))?;
        let op = OperationRecord {
            operation_id: upgrade_id,
            kind: OperationKind::ServiceUpgrade,
            state: OperationState::Queued,
            target: staged_target(&req.staged_artifact_digest),
            initiated_by: by.principal,
            origin: operation_origin(by.origin),
            idempotency_key: Some(key.to_owned()),
            development_epoch: t.mode.epoch,
            accepted_unix_ms: t.now_unix_ms,
            finished_unix_ms: None,
            error_detail_code: None,
            rev: 1,
        };
        // the answer is rendered before the batch, so its idempotency record is in the same batch as the change
        let (view_body, tag) = rendered(
            &op,
            rec.kind,
            Some(rec),
            &node_id,
            &by.request,
            Answered::Change,
        )
        .map_err(code)?;
        commit(p, &mut t, node, by, &b, &op, (201, &view_body, &tag), false)?;
        Ok(Decided::Accepted(Answer::Tagged(201, view_body, tag), None))
    });
    match decided {
        Decided::Answer(a) | Decided::Accepted(a, _) => a,
    }
}

fn start(
    p: &Arc<PackageHost>,
    by: &UpgradeActor,
    admin: bool,
    key: &str,
    id: OperationId,
    body: &[u8],
) -> Answer {
    // the start takes no member: an empty body or `{}`
    let empty = body.is_empty()
        || serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(body)
            .is_ok_and(|m| m.is_empty());
    if !empty {
        return Answer::Refused(Refusal::problem(nv_stx_errors::mgt::MGT_FIELD_INVALID));
    }
    // read before the store's hold (each asks systemd), applied to a data-service only, the gate of its one role
    // (module doc, "data-service")
    let storage_gate = role_gate(p, ServiceRole::Storage);
    let lb_gate = role_gate(p, ServiceRole::Lb);
    let decided = decide(p, |mut t| {
        let code = Refusal::problem;
        if t.ops.unreadable() {
            return Err(code(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
        let (node, node_id) = node_of(&t).map_err(code)?;
        let target = format!("{SERVICE_UPGRADES_PATH}/{}/start", id.to_text());
        let b = idem::Binding::new(
            node,
            by.principal,
            key,
            START_OPERATION,
            &target,
            None,
            idem::body_digest(body),
        )
        .map_err(code)?;
        let staged = t.staged;
        let render = |f: &[Frame], link: &str, etag: Option<&str>| {
            replay_body(f, staged, &node_id, &by.request, link, etag)
        };
        if let Some(a) = prior_answer(p, &t, node, &b, &render).map_err(code)? {
            return Ok(Decided::Answer(a));
        }
        // SEAM-17 INV-MGT-32: a corrupt operation is never appended to (and is the concealed 404 to one who may not
        // see it)
        if let Some(initiator) = t.ops.corrupt_initiator(&id) {
            return Err(code(corrupt_answer(initiator, by.principal, admin)));
        }
        // SEAM-17 INV-MGT-09: the delegate starts only an upgrade it planned; another principal's is the absent one's
        // concealed 404
        let Some(prev) = t
            .ops
            .get(&id)
            .filter(|r| r.kind == OperationKind::ServiceUpgrade && visible(r, by.principal, admin))
            .cloned()
        else {
            return Err(code(err::ERR_CONCEALED_NOT_FOUND));
        };
        if prev.state != OperationState::Queued {
            return Err(code(err::ERR_FAILED_PREREQUISITE));
        }
        // SEAM-19 INV-DEP-14: the plan was made under its epoch; another epoch fences it
        if t.mode.epoch != prev.development_epoch {
            return Err(code(dep::DEP_MODE_EPOCH_STALE));
        }
        let digest = digest_of_target(&prev.target).ok_or_else(|| code(err::ERR_INTERNAL))?;
        let Some(rec) = staged.get(&digest.0) else {
            return Err(code(err::ERR_FAILED_PREREQUISITE));
        };
        if !eligible(rec.mode, rec.development_epoch, Some(t.mode)) {
            return Err(code(dep::DEP_DEV_ONLY_ARTIFACT));
        }
        // SEAM-19 INV-DEP-21: a data-service starts only as its one role's first admission (storage or lb), on a card
        // of that role whose unit is not running (nothing journalled, nothing queued, a running role never stopped)
        let role = if rec.kind == ArtifactKind::DataService {
            let role = data_role(p, &digest).map_err(|why| {
                tracing::warn!(f.artifact = %digest, reason = %why,
                    "service upgrade: data-service start refused before any write (no single role)");
                code(err::ERR_FAILED_PREREQUISITE)
            })?;
            let gate = match role {
                ServiceRole::Storage => &storage_gate,
                _ => &lb_gate,
            };
            if let Err(why) = gate {
                return Err(gate_refusal(why, &digest, role));
            }
            Some(role)
        } else if rec.kind == ArtifactKind::ThirdPartyRuntime {
            // OQ-D0-17 (B) slice 3: the member from the kept manifest; the roll's own gate runs before its drain
            let target = roll_safety::roll_target(p, &digest).map_err(|why| {
                tracing::warn!(f.artifact = %digest, reason = %why,
                    "service upgrade: third-party-runtime start refused before any write (no single member)");
                code(err::ERR_FAILED_PREREQUISITE)
            })?;
            // pilot review HIGH-2 (a): one metadata member roll at a time on this node. Another third-party-runtime
            // upgrade still running or awaiting reconciliation has a worker that drains, restarts and resumes (its
            // abort would also undo this one's drain), so this start is refused before anything is journalled or
            // spawned, as the data-service gate refuses a role's second admission
            let frames = t.journal.frames();
            if let Some(other) = t.ops.newest().into_iter().find(|r| {
                r.operation_id != id
                    && r.kind == OperationKind::ServiceUpgrade
                    && matches!(
                        r.state,
                        OperationState::Running | OperationState::AwaitingReconciliation
                    )
                    && digest_of_target(&r.target).is_some_and(|d| {
                        kind_of(staged.get(&d.0), frames, &d) == ArtifactKind::ThirdPartyRuntime
                    })
            }) {
                tracing::warn!(f.artifact = %digest, f.upgrade_id = %id.to_text(),
                    f.other_upgrade_id = %other.operation_id.to_text(), state = ?other.state,
                    "service upgrade: third-party-runtime start refused before any write (another metadata member roll is unsettled on this node)");
                return Err(code(err::ERR_FAILED_PREREQUISITE));
            }
            Some(super::meta_roll::role_of(target))
        } else {
            None
        };
        let op = ops::next(&prev, OperationState::Running, None, t.now_unix_ms);
        let (view_body, tag) = rendered(
            &op,
            rec.kind,
            Some(rec),
            &node_id,
            &by.request,
            Answered::Change,
        )
        .map_err(code)?;
        let seq = commit(p, &mut t, node, by, &b, &op, (202, &view_body, &tag), true)?;
        let job = Job {
            upgrade_id: id,
            node: node_id,
            artifact: digest,
            epoch: t.mode.epoch,
            seq,
            kind: rec.kind,
            role,
            since: seq,
            resumed: false,
        };
        Ok(Decided::Accepted(
            Answer::Tagged(202, view_body, tag),
            Some(job),
        ))
    });
    match decided {
        Decided::Answer(a) => a,
        Decided::Accepted(a, job) => {
            if let Some(job) = job {
                spawn(p, vec![job]);
            }
            a
        }
    }
}

/// (TPR first install) The view's `member_enabled` of upgrade `id`: for a third-party-runtime upgrade `principal` may
/// see that ended `succeeded` (shown `activated`), whether its member unit (the compiled name its kept manifest
/// selects) is enabled, read live through the host facts (`meta_first::MetaHost::unit_enabled`, bounded by
/// `meta_first::IS_ENABLED_BOUND`). Read before the store's hold, which is taken only for the short peek; `None` for
/// every other upgrade, without host facts, or when systemd does not answer.
fn member_enabled_of(
    p: &PackageHost,
    principal: PrincipalId,
    admin: bool,
    id: &OperationId,
) -> Option<bool> {
    let host = p.meta_host()?;
    let digest = p
        .install_txn(|t| {
            let frames = t.journal.frames();
            Ok(history(frames, id)
                .pop()
                .filter(|(_, r)| {
                    r.kind == OperationKind::ServiceUpgrade
                        && r.state == OperationState::Succeeded
                        && visible(r, principal, admin)
                })
                .and_then(|(_, r)| digest_of_target(&r.target))
                .filter(|d| {
                    kind_of(t.staged.get(&d.0), frames, d) == ArtifactKind::ThirdPartyRuntime
                }))
        })
        .ok()
        .flatten()?;
    let unit = match roll_safety::roll_target(p, &digest).ok()? {
        nv_stx_topology::meta_quorum::MetaRollTarget::Pd => roll_safety::PD_UNIT,
        nv_stx_topology::meta_quorum::MetaRollTarget::Tikv => roll_safety::TIKV_UNIT,
    };
    host.unit_enabled(unit)
}

fn get(
    p: &PackageHost,
    principal: PrincipalId,
    admin: bool,
    id: &OperationId,
    request: &RequestId,
) -> Answer {
    let member_enabled = member_enabled_of(p, principal, admin, id);
    let decided = decide(p, |t| {
        let code = Refusal::problem;
        if t.ops.unreadable() {
            return Err(code(err::ERR_INTERNAL));
        }
        if let Some(initiator) = t.ops.corrupt_initiator(id) {
            return Err(code(corrupt_answer(initiator, principal, admin)));
        }
        let (_, node_id) = node_of(&t).map_err(code)?;
        // the journal, not the kept store: a settled upgrade the store has trimmed is still served. SEAM-17
        // INV-MGT-09: the delegate reads only an upgrade it planned; another principal's is the absent one's 404
        let Some((_, op)) = history(t.journal.frames(), id).pop().filter(|(_, r)| {
            r.kind == OperationKind::ServiceUpgrade && visible(r, principal, admin)
        }) else {
            return Err(code(err::ERR_CONCEALED_NOT_FOUND));
        };
        let digest = digest_of_target(&op.target).ok_or_else(|| code(err::ERR_INTERNAL))?;
        let rec = t.staged.get(&digest.0);
        let (body, tag) = rendered(
            &op,
            kind_of(rec, t.journal.frames(), &digest),
            rec,
            &node_id,
            request,
            Answered::View(member_enabled),
        )
        .map_err(code)?;
        Ok(Decided::Answer(Answer::Tagged(200, body, tag)))
    });
    match decided {
        Decided::Answer(a) | Decided::Accepted(a, _) => a,
    }
}

/// What one helper request came to.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    Executed,
    /// (TPR) A metadata member's job ended activated, with the status of its unit's enable (enabled, or NOT enabled:
    /// it will not return after a reboot), which the settle record names; journalled as `succeeded`, as Executed.
    Activated(String),
    /// Refused or failed, with the registered SEAM-20 code name to journal.
    Refused(String),
    /// No result within the wait: the outcome is unknown.
    Unknown,
}

pub(super) fn name(code: ErrorCode) -> String {
    code.name().unwrap_or("ERR_INTERNAL").to_owned()
}

/// Runs `jobs` one after another on their own thread; a thread that cannot start leaves them to the next start.
fn spawn(p: &Arc<PackageHost>, jobs: Vec<Job>) {
    if jobs.is_empty() {
        return;
    }
    let host = Arc::clone(p);
    let spawned = std::thread::Builder::new()
        .name("nv-stx-svc-upgrade".to_owned())
        .spawn(move || {
            for job in &jobs {
                let step = run_job(&host, job);
                finish(&host, job, &step);
            }
        });
    if spawned.is_err() {
        tracing::error!(
            "service upgrade: no worker thread; the upgrade stays installing until the next start"
        );
    }
}

/// What `job` came to: `InstallRelease` ([`ask`]), then for a data-service the storage role's admission
/// ([`admit`]); a resumed data-service job first settles from the journal when its activation already ran
/// ([`settled_activation`]).
fn run_job(p: &PackageHost, job: &Job) -> Step {
    // OQ-D0-17 (B) slice 3: a metadata member's roll, fresh or resumed from its journalled phase
    if job.kind == ArtifactKind::ThirdPartyRuntime {
        return super::meta_roll::run_job(p, job);
    }
    if job.kind == ArtifactKind::DataService
        && job.resumed
        && let Some(step) = settled_activation(p, job)
    {
        return step;
    }
    let step = ask(p, job);
    if job.kind == ArtifactKind::DataService && step == Step::Executed {
        admit(p, job)
    } else {
        step
    }
}

/// The admission of the installed data-service release of `job` by its role's launcher (module doc, "data-service"):
/// storage's for a storage release, the lb's for an lb release, never the other; `succeeded` (the view's `activated`)
/// only once `active` is journalled (SEAM-19 INV-DEP-21).
fn admit(p: &PackageHost, job: &Job) -> Step {
    let id = job.upgrade_id.to_text();
    let role = job.role;
    let outcome = match role {
        Some(ServiceRole::Storage) => p.storage_launcher().map(|l| l.admit(job.artifact)),
        Some(ServiceRole::Lb) => p.lb_launcher().map(|l| l.admit(job.artifact)),
        _ => None,
    };
    let Some(outcome) = outcome else {
        tracing::warn!(f.upgrade_id = %id, role = ?role,
            "service upgrade: no launcher of the release's role; the data-service is installed, not activated");
        return Step::Refused(name(err::ERR_FAILED_PREREQUISITE));
    };
    match outcome {
        Activated::Active(launched) => {
            tracing::info!(f.upgrade_id = %id, f.artifact = %job.artifact, role = ?role, launched = ?launched,
                "service upgrade: the role is activated (active journalled) and launched");
            Step::Executed
        }
        Activated::Refused(why) => {
            tracing::warn!(f.upgrade_id = %id, role = ?role, reason = %why,
                "service upgrade: the role's admission was refused; nothing journalled");
            Step::Refused(name(err::ERR_FAILED_PREREQUISITE))
        }
        Activated::Failed(detail, relaunched) => {
            tracing::warn!(f.upgrade_id = %id, role = ?role, detail = %detail, relaunched = ?relaunched,
                "service upgrade: the helper refused the role's activation; failed journalled");
            Step::Refused(name(dep::DEP_HELPER_REFUSED))
        }
        Activated::Unknown(why) => {
            tracing::error!(f.upgrade_id = %id, role = ?role, reason = %why,
                "service upgrade: the role's activation outcome is unknown; reconciled at the next agent start");
            Step::Unknown
        }
    }
}

/// The outcome of a resumed data-service `job` from its role's `RoleActivation` records journalled after its
/// first `running` rev (module doc, "Restart"): `None` when there are none (the activation never began, so the job
/// runs again).
fn settled_activation(p: &PackageHost, job: &Job) -> Option<Step> {
    // a release whose role cannot be read settles from no record: it runs again and its admission is refused
    let role = job.role?;
    let latest = p
        .install_txn(|t| {
            let mut latest: Option<(ArtifactDigest, ActivationState)> = None;
            for f in t.journal.frames() {
                if f.seq <= job.since || f.record_type != role_activation::RECORD_TYPE {
                    continue;
                }
                // an undecodable record: the storage launcher's start failed closed on the same fold
                let r = role_activation::decode(&f.payload, f.payload_version)
                    .map_err(|_| err::ERR_INTERNAL)?;
                if r.role == role {
                    latest = Some((r.artifact, r.state));
                }
            }
            Ok(latest)
        })
        .ok()?;
    let id = job.upgrade_id.to_text();
    let step = match latest? {
        (a, ActivationState::Active) if a == job.artifact => Step::Executed,
        (a, ActivationState::Failed) if a == job.artifact => {
            Step::Refused(name(dep::DEP_HELPER_REFUSED))
        }
        (a, ActivationState::Activating) if a == job.artifact => Step::Unknown,
        (a, state) => {
            tracing::warn!(f.upgrade_id = %id, f.artifact = %job.artifact, f.role_release = %a, f.role_state = state.name(),
                role = ?role, "service upgrade: another activation of the role followed this one; it is not settled as activated");
            Step::Refused(name(err::ERR_FAILED_PREREQUISITE))
        }
    };
    tracing::info!(f.upgrade_id = %id, outcome = ?step, "service upgrade: the data-service settles from the journal at start");
    Some(step)
}

/// Queues `InstallRelease` of `job` and waits for its result (one request in the helper queue at a time). A failed
/// submit is a refusal only when the request provably never reached the helper; otherwise the outcome is unknown.
fn ask(p: &PackageHost, job: &Job) -> Step {
    let action = HelperAction::InstallRelease {
        artifact: job.artifact,
    };
    ask_action(p, job, job.seq, action)
}

/// Queues `action` for `job`, bound to the journal record at `seq` and the job's epoch, and waits for its result
/// ([`ask`]'s rules: a refusal only when provably refused or never taken, otherwise unknown).
pub(super) fn ask_action(p: &PackageHost, job: &Job, seq: u64, action: HelperAction) -> Step {
    ask_action_detail(p, job, seq, action).0
}

/// [`ask_action`], with the helper's detail of an Executed answer (empty for every other answer): a metadata member's
/// activation names there whether its unit was enabled (`super::meta_first::activate_and_enable`).
pub(super) fn ask_action_detail(
    p: &PackageHost,
    job: &Job,
    seq: u64,
    action: HelperAction,
) -> (Step, String) {
    let (queue, results, wait) = p.helper();
    let Ok(request_id) = OperationId::generate(&mut OsEntropy(SystemRandom::new())) else {
        return (Step::Refused(name(err::ERR_INTERNAL)), String::new());
    };
    let verb = action.verb();
    let req = HelperRequest {
        request_id,
        node_id: job.node,
        journal_seq: seq,
        expected_development_epoch: job.epoch,
        action,
    };
    let id = job.upgrade_id.to_text();
    tracing::info!(f.upgrade_id = %id, f.verb = verb, f.journal_seq = seq, "service upgrade: helper request");
    let mut executed = String::new();
    let step = match helper::submit(queue, results, &req, wait) {
        Ok(Some((Outcome::Executed, _, detail))) => {
            executed = detail;
            Step::Executed
        }
        Ok(Some((Outcome::Refused, code, _))) => {
            // the record carries a registered code only: the helper's, else its generic refusal
            let code = code
                .filter(|c| registry::lookup_name(c).is_some())
                .unwrap_or_else(|| name(dep::DEP_HELPER_REFUSED));
            tracing::warn!(f.upgrade_id = %id, f.verb = verb, f.dep_code = %code, "service upgrade: the helper refused the request");
            Step::Refused(code)
        }
        Ok(None) => {
            tracing::warn!(f.upgrade_id = %id, f.request_id = %request_id, "service upgrade: no helper result in time; the outcome is unknown");
            Step::Unknown
        }
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            tracing::error!(f.upgrade_id = %id, f.request_id = %request_id, "service upgrade: the helper's result file is not a result; the outcome is unknown");
            Step::Unknown
        }
        Err(e) => {
            // SEAM-20 INV-ERR-13: a refusal only if the request is provably not with the helper (never queued, or
            // withdrawn now); a request the helper may have taken leaves the outcome unknown
            let not_with_helper = match std::fs::remove_file(queue.join(req.file_name())) {
                Ok(()) => true,
                Err(r) => {
                    r.kind() == std::io::ErrorKind::NotFound
                        && e.kind() == std::io::ErrorKind::NotFound
                }
            };
            tracing::error!(f.upgrade_id = %id, error = %e, not_with_helper, "service upgrade: the helper request failed");
            if not_with_helper {
                Step::Refused(name(dep::DEP_HELPER_REFUSED))
            } else {
                Step::Unknown
            }
        }
    };
    (step, executed)
}

/// Journals the outcome of `job` as the operation's next rev: `succeeded`, `failed` with the code, or (once)
/// `awaiting_reconciliation`. No audit record (module doc).
fn finish(p: &PackageHost, job: &Job, step: &Step) {
    let done = p.install_txn(|t| {
        let Some(prev) = t
            .ops
            .get(&job.upgrade_id)
            .filter(|r| r.kind == OperationKind::ServiceUpgrade && !r.state.is_terminal())
            .cloned()
        else {
            return Err(err::ERR_FAILED_PREREQUISITE);
        };
        let op = match step {
            Step::Executed | Step::Activated(_) => {
                ops::next(&prev, OperationState::Succeeded, None, t.now_unix_ms)
            }
            Step::Refused(code) => ops::next(
                &prev,
                OperationState::Failed,
                Some(code.as_str()),
                t.now_unix_ms,
            ),
            Step::Unknown if prev.state == OperationState::AwaitingReconciliation => {
                return Ok(prev.state);
            }
            Step::Unknown => ops::next(
                &prev,
                OperationState::AwaitingReconciliation,
                None,
                t.now_unix_ms,
            ),
        };
        let entry = ops::entry(&op).map_err(|_| err::ERR_INTERNAL)?;
        t.journal
            .append_batch(&[entry])
            .map_err(|e| e.code(PersistPhase::Append))?;
        let state = op.state;
        t.ops.apply(op);
        Ok(state)
    });
    match done {
        Ok(state) => match step {
            // TPR: the member is active, but its unit was not enabled: it will not return after a reboot
            Step::Activated(enable) if enable.contains(super::meta_first::NOT_ENABLED) => {
                tracing::warn!(f.upgrade_id = %job.upgrade_id.to_text(), f.artifact = %job.artifact, state = ?state,
                    f.enable = %enable, "service upgrade settled");
            }
            Step::Activated(enable) => {
                tracing::info!(f.upgrade_id = %job.upgrade_id.to_text(), f.artifact = %job.artifact, state = ?state,
                    f.enable = %enable, "service upgrade settled");
            }
            _ => {
                tracing::info!(f.upgrade_id = %job.upgrade_id.to_text(), f.artifact = %job.artifact, state = ?state, outcome = ?step, "service upgrade settled");
            }
        },
        Err(code) => {
            tracing::error!(f.upgrade_id = %job.upgrade_id.to_text(), f.code = code.name().unwrap_or("?"), outcome = ?step, "service upgrade: the outcome was not journalled; the next start asks again");
        }
    }
}

/// At agent start: every native-dependency service upgrade left `running` or `awaiting_reconciliation` asks for its
/// `InstallRelease` again (module doc, "Restart"), bound to its latest record's seq and its plan's epoch, on one worker
/// thread. A data-service one is [`resume_activations`]'s.
pub(crate) fn resume(p: &Arc<PackageHost>) {
    resume_where(p, |k, _| {
        !matches!(
            k,
            ArtifactKind::DataService | ArtifactKind::ThirdPartyRuntime
        )
    });
}

/// At agent start, once the CP-019 broker client is attached (OQ-D0-17 (B) slice 3): every third-party-runtime
/// service upgrade left `running` or `awaiting_reconciliation` resumes its roll from its journalled phase
/// (`super::meta_roll`), re-deriving PD's state through the broker.
pub(crate) fn resume_meta_rolls(p: &Arc<PackageHost>) {
    resume_where(p, |k, _| k == ArtifactKind::ThirdPartyRuntime);
}

/// The newest `failed` TiKV member roll of this node, while no third-party-runtime upgrade is unsettled (`running` or
/// `awaiting_reconciliation`, whose own resume settles the store): the roll whose store
/// [`super::meta_roll::reconcile_left_scheduler`] may resume. `None` when there is none or the store cannot be read.
pub(super) fn failed_tikv_roll(p: &PackageHost) -> Option<OperationId> {
    let found = p.install_txn(|t| {
        let frames = t.journal.frames();
        let mut failed = None;
        // newest first
        for r in t.ops.newest() {
            if r.kind != OperationKind::ServiceUpgrade {
                continue;
            }
            let Some(artifact) = digest_of_target(&r.target) else {
                continue;
            };
            if kind_of(t.staged.get(&artifact.0), frames, &artifact)
                != ArtifactKind::ThirdPartyRuntime
            {
                continue;
            }
            match r.state {
                OperationState::Running | OperationState::AwaitingReconciliation => {
                    return Ok(None);
                }
                OperationState::Failed
                    if failed.is_none()
                        && roll_safety::roll_target(p, &artifact).ok()
                            == Some(nv_stx_topology::meta_quorum::MetaRollTarget::Tikv) =>
                {
                    failed = Some(r.operation_id);
                }
                _ => {}
            }
        }
        Ok(failed)
    });
    found.ok().flatten()
}

/// At agent start, once `role`'s launcher's start has reconciled an interrupted activation of the role (or at once on
/// a node with no launcher of the role): every data-service service upgrade of a `role` release ([`data_role`]) left
/// `running` or `awaiting_reconciliation` settles from the journal, or runs again when its activation never began
/// (module doc, "data-service", "Restart"). One whose role cannot be read now is the storage resume's, as every
/// data-service upgrade was before the lb shared the kind (S4.22); its admission is then refused.
pub(crate) fn resume_activations(p: &Arc<PackageHost>, role: ServiceRole) {
    resume_where(p, |k, r| {
        k == ArtifactKind::DataService && r.unwrap_or(ServiceRole::Storage) == role
    });
}

/// The unsettled service upgrades whose staged artifact's kind and data-service role `take` accepts, asked again on
/// one worker thread.
fn resume_where(p: &Arc<PackageHost>, take: impl Fn(ArtifactKind, Option<ServiceRole>) -> bool) {
    let jobs = p.install_txn(|t| {
        let (_, node) = node_of(&t)?;
        let frames = t.journal.frames();
        let mut jobs = Vec::new();
        for r in t.ops.newest() {
            if r.kind != OperationKind::ServiceUpgrade
                || !matches!(
                    r.state,
                    OperationState::Running | OperationState::AwaitingReconciliation
                )
            {
                continue;
            }
            let revs = history(frames, &r.operation_id);
            let (Some(artifact), Some((seq, _))) = (digest_of_target(&r.target), revs.last())
            else {
                tracing::error!(f.upgrade_id = %r.operation_id.to_text(), "service upgrade: an unsettled upgrade names no artifact; not resumed");
                continue;
            };
            let kind = kind_of(t.staged.get(&artifact.0), frames, &artifact);
            let role = match kind {
                ArtifactKind::DataService => data_role(p, &artifact).ok(),
                ArtifactKind::ThirdPartyRuntime => roll_safety::roll_target(p, &artifact)
                    .ok()
                    .map(super::meta_roll::role_of),
                _ => None,
            };
            if !take(kind, role) {
                continue;
            }
            let since = revs
                .iter()
                .find(|(_, rev)| rev.state == OperationState::Running)
                .map_or(*seq, |(s, _)| *s);
            jobs.push(Job {
                upgrade_id: r.operation_id,
                node,
                artifact,
                epoch: r.development_epoch,
                seq: *seq,
                kind,
                role,
                since,
                resumed: true,
            });
        }
        Ok(jobs)
    });
    match jobs {
        Ok(jobs) => {
            if !jobs.is_empty() {
                tracing::info!(
                    count = jobs.len(),
                    "service upgrade: unsettled upgrades ask the helper again"
                );
            }
            spawn(p, jobs);
        }
        Err(code) => {
            tracing::error!(
                f.code = code.name().unwrap_or("?"),
                "service upgrade: the store could not be read at start; nothing resumed"
            );
        }
    }
}
