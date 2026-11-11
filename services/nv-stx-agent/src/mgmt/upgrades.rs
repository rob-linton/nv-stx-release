//! The core-upgrade routes on `agent.mgmt` and over the console channel (SEAM-17 §3.15; SEAM-23 §3.12 step 10, group
//! `core_upgrade`; WP-D1-03 T6a): `POST /v1/system/upgrades` (plan), `POST /v1/system/upgrades/{upgrade_id}/start` and
//! `GET /v1/system/upgrades/{upgrade_id}`. The list stays a Reserved row (`ERR_FEATURE_PLANNED`).
//!
//! - **Who.** An unrestricted `node.admin` session on `agent.mgmt`, or a channel request that passed SEAM-23 §3.12 as
//!   the binding's console delegate under `core_upgrade`. Both reach [`serve`].
//! - **Plan.** `Idempotency-Key` first (from the head); then `expected_config_generation` must be present, before any
//!   other member is read (XO ruling on SEAM-17, 9 November 2026: an explicit `"0"` is "no config applied yet");
//!   then the strict `UpgradePlanRequest` and `validate()` (`MGT_FIELD_INVALID` with the field); then the staged
//!   artifact must be a served, verified `core` (`MGT_FIELD_INVALID`, field `staged_artifact_digest`; a
//!   development artifact outside its epoch is `DEP_DEV_ONLY_ARTIFACT`). The plan is #1473's
//!   (`PackageHost::plan_core_upgrade`): its expected values against the node's (`ERR_REVISION_CONFLICT`) and the six
//!   checks; a failing one is its code, with nothing journalled. An all-pass plan journals one `0x8041` `planned`
//!   record and its `dep.upgrade.planned` audit record (action 77) in one batch: 201 with the view.
//! - **Start.** An empty body (or `{}`); #1473's start path for the planned record (`start_planned_upgrade`): the
//!   `started` record and its `dep.upgrade.started` audit record (action 78) in one batch, then 202 with the view and
//!   exactly one updater request queued.
//! - **Audit** (WP-D0-10 task 2; `crate::mgmt::upgrade_audit`): the actor is the caller's principal, the origin
//!   `agent.mgmt` or the console channel; a refusal and a replay write no record.
//! - **Replays** (SEAM-20 §3.17): an accepted plan or start is kept by (principal, key); the same key and route and
//!   body answer it again (`Idempotent-Replayed`), anything else under that key is `ERR_IDEMPOTENCY_KEY_REUSED`. A
//!   refusal is not kept. A restart forgets them (SEAM-17 INV-MGT-10's host-journal record is owed).
//! - **View.** The latest record of the ID after a reconciliation pass (`PackageHost::reconcile_upgrades`), so a
//!   `committing` upgrade reads `completed` at the first look after readiness.

use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

use aws_lc_rs::digest;
use nv_stx_config::upgrade_record::{CheckResult, CoreUpgradeRecord, Drain};
use nv_stx_errors::map::problem::{ProblemReconcile, ProblemReconcileKind};
use nv_stx_errors::{Effect, ErrorCode, dep, err, mgt, registry};
use nv_stx_mgmt_api::Problem;
use nv_stx_mgmt_api::config::DesiredGeneration;
use nv_stx_mgmt_api::meta::{
    AuthorityScopeWire, Link, ParentRef, ResourceKind, ResourceMeta, Revision, Rfc3339Millis,
};
use nv_stx_mgmt_api::upgrade::{
    CORE_UPGRADE_KIND, DrainPolicy, PLAN_CHECK_NAMES, PlanCheck, PlanCheckName, PlanCheckResult,
    UPGRADES_PATH, UpgradePlanRequest, UpgradeView,
};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{NodeId, OperationId, PrincipalId, RequestId};
use nv_stx_types::{ArtifactDigest, ArtifactKind};
use tokio::io::AsyncRead;

use super::listener::OsEntropy;
use super::local::{ClaimHost, MAX_BODY_BYTES, Refusal};
use super::package::{CoreUpdateRefusal, PackageHost, StagedRefusal, idempotency_key};
use super::session::{Answer, Head, read_body};
pub(crate) use super::upgrade_audit::Origin;
use super::upgrade_audit::UpgradeActor;
use crate::upgrade::reconcile::{MAX_REPLAYS, Replay, state_of};
use crate::upgrade::start::Planned;

/// What [`view`] is built from (`PackageHost::upgrade_facts`).
pub(crate) struct UpgradeFacts {
    pub(crate) record: CoreUpgradeRecord,
    /// The records of this upgrade so far.
    pub(crate) revision: u64,
    pub(crate) node: NodeId,
    /// (created, updated) wall ms as this process saw them; a record from an earlier process carries the agent's
    /// start time for both (the `0x8041` record keeps no time).
    pub(crate) times: (u64, u64),
    /// The staged record's (signature, provenance) statuses; `None` once it is gone.
    pub(crate) statuses: Option<(String, String)>,
}

/// Whether `method` and `target` are one of this module's routes (the list is the registry's Reserved row).
pub(crate) fn is_route(method: &str, target: &str) -> bool {
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    (method == "POST" && path == UPGRADES_PATH) || path.starts_with(&format!("{UPGRADES_PATH}/"))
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
    serve(s, head, session.principal_id, Origin::Node, p, request).await
}

/// The routes for `owner`, arrived from `origin`, once the caller is authorized (module doc).
pub(crate) async fn serve<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    owner: PrincipalId,
    origin: Origin,
    p: &Arc<PackageHost>,
    request: &RequestId,
) -> Answer {
    let by = UpgradeActor {
        principal: owner,
        origin,
        request: *request,
    };
    let refuse = |r: Refusal| Answer::Refused(r);
    let path = head
        .target
        .split_once('?')
        .map_or(head.target.as_str(), |(p, _)| p)
        .to_owned();
    let rest = path.strip_prefix(UPGRADES_PATH).unwrap_or_default();
    let parts: Vec<&str> = rest.split('/').collect();
    let id = |t: &str| OperationId::parse_text(t).ok();
    match (head.method.as_str(), parts.as_slice()) {
        ("POST", [""]) => {
            let key = match idempotency_key(&head) {
                Ok(k) => k,
                Err(r) => return refuse(r),
            };
            match read_body(s, &head, MAX_BODY_BYTES).await {
                Ok(body) => plan(p, &by, &key, &body, request),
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
                Some(u) => start(p, &by, &key, u, &body, request),
                None => refuse(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
            }
        }
        ("GET", ["", u]) => match id(u) {
            Some(u) => match p.upgrade_facts(&u).and_then(|f| view(&f, request)) {
                Ok(v) => json(200, &v),
                Err(c) => refuse(Refusal::problem(c)),
            },
            None => refuse(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
        },
        // SEAM-20 INV-ERR-06: an unknown route is the concealed not_found
        _ => refuse(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
    }
}

fn json(status: u16, v: &UpgradeView) -> Answer {
    match serde_json::to_vec(v) {
        Ok(b) => Answer::Json(status, b),
        Err(_) => Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    }
}

/// SHA-256 over the route and the body: one key on another route, or with another body, is a reuse.
fn request_digest(route: &str, body: &[u8]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(route.as_bytes());
    ctx.update(&[0]);
    ctx.update(body);
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// The kept answer of `key`: replayed for the same digest, `ERR_IDEMPOTENCY_KEY_REUSED` for another.
fn replayed(replays: &[Replay], key: &(String, String), d: &[u8; 32]) -> Option<Answer> {
    replays.iter().find(|r| &r.key == key).map(|r| {
        if &r.digest == d {
            Answer::Replayed(r.status, r.body.clone())
        } else {
            Answer::Refused(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_REUSED))
        }
    })
}

/// Keeps an accepted answer (the oldest is forgotten first).
fn keep(replays: &mut Vec<Replay>, key: (String, String), digest: [u8; 32], a: &Answer) {
    if let Answer::Json(status, body) = a {
        if replays.len() >= MAX_REPLAYS {
            replays.remove(0);
        }
        replays.push(Replay {
            key,
            digest,
            status: *status,
            body: body.clone(),
        });
    }
}

/// The plan body under the XO's ruling: `expected_config_generation` present first, then the strict request.
fn read_plan(body: &[u8]) -> Result<UpgradePlanRequest, Refusal> {
    let raw: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| Refusal::problem(mgt::MGT_FIELD_INVALID))?;
    // XO ruling on SEAM-17 (9 November 2026): presence before anything else; a missing member is never read as 0
    let Some(g) = raw.get("expected_config_generation") else {
        return Err(Refusal::field("expected_config_generation"));
    };
    if serde_json::from_value::<DesiredGeneration>(g.clone()).is_err() {
        return Err(Refusal::field("expected_config_generation"));
    }
    if let Some(d) = raw.get("staged_artifact_digest")
        && serde_json::from_value::<ArtifactDigest>(d.clone()).is_err()
    {
        return Err(Refusal::field("staged_artifact_digest"));
    }
    let req: UpgradePlanRequest =
        serde_json::from_value(raw).map_err(|_| Refusal::problem(mgt::MGT_FIELD_INVALID))?;
    req.validate().map_err(|e| {
        Refusal::field(match e.field {
            "drain.deadline_s" => "drain",
            f => f,
        })
    })?;
    Ok(req)
}

fn plan(p: &PackageHost, by: &UpgradeActor, key: &str, body: &[u8], request: &RequestId) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    let mut replays = p.upgrade_replays();
    let rkey = (by.principal.to_text(), key.to_owned());
    let d = request_digest("plan", body);
    if let Some(a) = replayed(&replays, &rkey, &d) {
        return a;
    }
    let req = match read_plan(body) {
        Ok(r) => r,
        Err(r) => return refuse(r),
    };
    // the staged artifact: served, verified, a core (MGT_FIELD_INVALID), eligible now (DEP_DEV_ONLY_ARTIFACT)
    match p.staged_record(&req.staged_artifact_digest) {
        Ok(r) if r.kind == ArtifactKind::Core => {}
        Ok(_) | Err(StagedRefusal::NotServed) => {
            return refuse(Refusal::field("staged_artifact_digest"));
        }
        Err(StagedRefusal::Ineligible(c)) => return refuse(Refusal::problem(c)),
    }
    let (Some(epoch), Some(upgrade_id)) = (
        NonZeroU64::new(req.expected_development_epoch.get()),
        OperationId::generate(&mut OsEntropy(aws_lc_rs::rand::SystemRandom::new())).ok(),
    ) else {
        return refuse(Refusal::problem(err::ERR_INTERNAL));
    };
    let drain = match req.drain {
        DrainPolicy::NotRequired {} => Drain::NotRequired,
        DrainPolicy::Required { deadline_s } => match NonZeroU32::new(deadline_s) {
            Some(deadline_s) => Drain::Required { deadline_s },
            None => return refuse(Refusal::field("drain")),
        },
    };
    let expect = Planned {
        upgrade_id,
        expected_core_generation: req.expected_core_generation,
        expected_config_generation: req.expected_config_generation.get(),
        expected_development_epoch: epoch,
        drain,
    };
    // SEAM-17 INV-MGT-07: the planned record and its dep.upgrade.planned audit record are one batch, before the 201
    let answer =
        match p.plan_core_upgrade(&req.staged_artifact_digest, expect, by, p.upgrade_sources()) {
            Ok(s) => match p
                .upgrade_facts(&s.upgrade_id)
                .and_then(|f| view(&f, request))
            {
                Ok(v) => json(201, &v),
                Err(c) => refuse(Refusal::problem(c)),
            },
            Err(CoreUpdateRefusal::Code(c) | CoreUpdateRefusal::Plan { code: c, .. }) => {
                refuse(Refusal::problem(c))
            }
        };
    keep(&mut replays, rkey, d, &answer);
    answer
}

fn start(
    p: &PackageHost,
    by: &UpgradeActor,
    key: &str,
    id: OperationId,
    body: &[u8],
    request: &RequestId,
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    let mut replays = p.upgrade_replays();
    let rkey = (by.principal.to_text(), key.to_owned());
    let d = request_digest(&format!("start/{}", id.to_text()), body);
    if let Some(a) = replayed(&replays, &rkey, &d) {
        return a;
    }
    // the start takes no member: an empty body or `{}`
    let empty = body.is_empty()
        || serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(body)
            .is_ok_and(|m| m.is_empty());
    if !empty {
        return refuse(Refusal::problem(mgt::MGT_FIELD_INVALID));
    }
    // SEAM-17 INV-MGT-07: the started record and its dep.upgrade.started audit record are one batch, before the 202
    let answer = match p.start_planned_upgrade(id, p.updater_queue(), by, p.upgrade_sources()) {
        Ok(s) => match p
            .upgrade_facts(&s.upgrade_id)
            .and_then(|f| view(&f, request))
        {
            Ok(v) => json(202, &v),
            Err(c) => refuse(Refusal::problem(c)),
        },
        // #1473's refusals, unchanged: a failing check journalled failed_before_boundary is its code
        Err(CoreUpdateRefusal::Code(c) | CoreUpdateRefusal::Plan { code: c, .. }) => {
            refuse(Refusal::problem(c))
        }
    };
    keep(&mut replays, rkey, d, &answer);
    answer
}

/// The problem document a view's `failure` carries for `code` (one builder with every problem answer).
fn problem_of(
    code: ErrorCode,
    reconcile: Option<ProblemReconcile>,
    request: &RequestId,
) -> Option<Problem> {
    let (_, body) = super::local::problem_body_reconciled(
        code,
        None,
        None,
        &request.to_text(),
        None,
        None,
        reconcile,
    )?;
    serde_json::from_slice(&body).ok()
}

/// The `UpgradeView` of `f` (SEAM-17 §3.15), checked by `UpgradeView::check` before it is served.
pub(crate) fn view(f: &UpgradeFacts, request: &RequestId) -> Result<UpgradeView, ErrorCode> {
    let r = &f.record;
    let id = r.upgrade_id.to_text();
    let state = state_of(r.state).ok_or(err::ERR_INTERNAL)?;
    let node = f.node.to_text();
    let failure = match state.as_str() {
        // SEAM-17 INV-MGT-17: an uncertain activation is outcome_unknown, reconciled by the operation
        "activation_uncertain" => Some(
            problem_of(
                dep::DEP_ACTIVATION_UNCERTAIN,
                Some(ProblemReconcile {
                    kind: ProblemReconcileKind::Operation,
                    id: id.clone(),
                }),
                request,
            )
            .ok_or(err::ERR_INTERNAL)?,
        ),
        "failed_before_boundary" | "failed_after_boundary" => {
            let code = r
                .dep_code
                .as_deref()
                .and_then(registry::lookup_name)
                .filter(|e| e.effect() != Effect::Unknown)
                .map_or(err::ERR_INTERNAL, registry::CodeEntry::code);
            Some(problem_of(code, None, request).ok_or(err::ERR_INTERNAL)?)
        }
        _ => None,
    };
    let checks = r
        .checks
        .iter()
        .zip(PLAN_CHECK_NAMES)
        .map(|(c, name)| PlanCheck {
            name: serde_json::from_value::<PlanCheckName>(serde_json::Value::from(name))
                .unwrap_or(PlanCheckName::Unrecognized(name.to_owned())),
            result: match c.result {
                CheckResult::Pass => PlanCheckResult::Pass,
                CheckResult::Fail => PlanCheckResult::Fail,
            },
            detail: c.detail.clone(),
        })
        .collect();
    let at = |ms: u64| Rfc3339Millis::from_unix_millis(ms).ok_or(err::ERR_INTERNAL);
    let kind = |k: &str| ResourceKind::new(k).map_err(|_| err::ERR_INTERNAL);
    let (signature_status, provenance_status) = f
        .statuses
        .clone()
        .unwrap_or_else(|| ("unavailable".to_owned(), "unavailable".to_owned()));
    let v = UpgradeView {
        meta: ResourceMeta {
            id: id.clone(),
            kind: kind(CORE_UPGRADE_KIND)?,
            parents: vec![ParentRef {
                kind: kind("node")?,
                id: node.clone(),
            }],
            authority_scope: AuthorityScopeWire::Node,
            authority_id: node,
            revision: Revision::new(NonZeroU64::new(f.revision).ok_or(err::ERR_INTERNAL)?),
            lifecycle_state: state.as_str().to_owned(),
            created_at: at(f.times.0)?,
            updated_at: at(f.times.1)?,
            display_name: None,
            links: vec![
                Link::new("self", format!("{UPGRADES_PATH}/{id}"))
                    .map_err(|_| err::ERR_INTERNAL)?,
            ],
            permitted_actions: Vec::new(),
        },
        upgrade_id: r.upgrade_id,
        request: UpgradePlanRequest {
            artifact_kind: ArtifactKind::Core,
            staged_artifact_digest: ArtifactDigest(r.to_digest),
            expected_core_generation: r.expected_core_generation,
            expected_config_generation: DesiredGeneration::new(r.expected_config_generation),
            expected_development_epoch: DevelopmentEpoch::new(r.expected_development_epoch.get())
                .ok_or(err::ERR_INTERNAL)?,
            drain: match r.drain {
                Drain::NotRequired => DrainPolicy::NotRequired {},
                Drain::Required { deadline_s } => DrainPolicy::Required {
                    deadline_s: deadline_s.get(),
                },
            },
        },
        state,
        unsafe_boundary_passed: state.boundary_passed(),
        checks,
        from_digest: ArtifactDigest(r.from_digest),
        to_digest: ArtifactDigest(r.to_digest),
        loaded_digest_after_restart: r.loaded_digest_after_restart.map(ArtifactDigest),
        failure,
        signature_status,
        provenance_status,
    };
    if let Err(e) = v.check() {
        tracing::error!(f.upgrade_id = %id, rule = ?e, "core upgrade: the view breaks a SEAM-17 rule; not served");
        return Err(err::ERR_INTERNAL);
    }
    Ok(v)
}
