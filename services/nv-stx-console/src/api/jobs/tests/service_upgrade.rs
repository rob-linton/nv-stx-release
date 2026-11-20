//! S1.10 slice 2 (WP-D0-10 task 8): a native-dependency service upgrade through a job (SEAM-23 §3.19, INV-CON-24, -28,
//! -31, -50) against a card double that answers the card's `S/service-upgrades` routes as S1.10 slice 1 serves them
//! over the channel (`nv-stx-agent` `mgmt::package::service_upgrades`, group `core_upgrade`). Each DENY has its ALLOW
//! beside it.
//!
//! What the double assumes of the card (the agent's code, read, not measured):
//! - **`POST /v1/system/service-upgrades`** (group `core_upgrade`, `Idempotency-Key` required): the strict
//!   `ServiceUpgradePlanRequest` (unknown members refused), `artifact_kind` `native-dependency`, `data-service` or
//!   `third-party-runtime` (the agent's `kind_refusal` from OQ-D0-17 (B) slice 3; another kind `MGT_FIELD_INVALID`;
//!   the card's quorum gate is not modelled: a 3+3 roll the gate admits), a staged artifact of that kind and digest (here: a verified upload of that kind, else
//!   `MGT_FIELD_INVALID`); `201` with a `ServiceUpgradeView` in `planned` whose `upgrade_id` is an `op_…`. The same key and
//!   body replay the first answer; another body under the key is `ERR_IDEMPOTENCY_KEY_REUSED`. The card's view carries
//!   no `warnings` member; the double adds the plugin-change warning only when scripted to.
//! - **`POST …/{upgrade_id}/start`** (bodiless, `Idempotency-Key` required): `planned` → `installing`, `202` with the
//!   view, replayed by key.
//! - **`GET …/{upgrade_id}`**: the view; the double's helper finishes after [`SvcCard::installing_reads`] reads that
//!   still answer `installing`, then the record is `installed` (a native dependency, with its `installed_path`),
//!   `activated` (a data service or a third-party runtime member roll) or, when scripted, `failed`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // a test module; SEAM-01 §3.11

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_errors::mgt;
use nv_stx_mgmt_api::installation::{PLUGIN_CHANGE_WARNING_CODE, plugin_change_warning};
use nv_stx_mgmt_api::service_upgrade::{
    SERVICE_UPGRADES_PATH, ServiceUpgradePlanRequest, installed_path,
};
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::ArtifactKind;
use nv_stx_types::id::{DeploymentJobId, OperationId};

use super::super::super::rollout::key;
use super::core_upgrade::{action_body, pass, st, where_is};
use super::*;

/// The release the double's staged native dependency names.
const RELEASE_NAME: &str = "libfixture";
const RELEASE_ID: &str = "r1";

/// Whether `path` is one of the double's service-upgrade routes.
pub(super) fn is_route(path: &str) -> bool {
    path == SERVICE_UPGRADES_PATH || path.starts_with(&format!("{SERVICE_UPGRADES_PATH}/"))
}

/// One `service_upgrade` record on the card.
#[derive(Debug)]
struct Upgrade {
    id: String,
    /// `native-dependency` (ends `installed`), `data-service` or `third-party-runtime` (end `activated`), as the card
    /// serves them.
    kind: ArtifactKind,
    state: &'static str,
    digest: String,
    revision: u64,
}

/// The service-upgrade half of the scripted card.
#[derive(Debug, Default)]
pub(super) struct SvcCard {
    upgrades: Vec<Upgrade>,
    /// Idempotency replays: key → (body SHA-256, status, body).
    replies: HashMap<String, (String, u16, serde_json::Value)>,
    /// The plan bodies the card received with their `Idempotency-Key`, and every start's key.
    plans: Vec<(serde_json::Value, String)>,
    start_keys: Vec<String>,
    /// Reads of an `installing` record that still answer `installing` before the helper's outcome.
    pub(super) installing_reads: u32,
    /// The helper refuses the release with this code (`failed`), instead of installing it.
    pub(super) fails_with: Option<&'static str>,
    /// The plan's answer carries the plugin-change warning (the card's does not today).
    pub(super) warns: bool,
    /// The plan's answer carries exactly these `warnings` instead (a card whose text differs from this console's).
    pub(super) warnings_as: Option<serde_json::Value>,
    /// The next start is answered `CON_CHANNEL_BUSY` (backoff), nothing applied.
    pub(super) busy_start: bool,
}

impl SvcCard {
    fn view(&self, node: &str, u: &Upgrade) -> serde_json::Value {
        let mut v = serde_json::json!({
            "id": u.id, "kind": "service_upgrade", "parents": [{"kind": "node", "id": node}],
            "authority_scope": "node", "authority_id": node, "revision": u.revision.to_string(),
            "lifecycle_state": u.state, "created_at": "2026-11-13T10:00:00.000Z",
            "updated_at": "2026-11-13T10:00:01.000Z",
            "links": [{"rel": "self", "href": format!("{SERVICE_UPGRADES_PATH}/{}", u.id)}], "permitted_actions": [],
            "upgrade_id": u.id,
            "request": {"artifact_kind": u.kind.as_str(), "staged_artifact_digest": u.digest},
            "state": u.state,
            "release": {"name": RELEASE_NAME, "release_id": RELEASE_ID, "artifact_digest": u.digest},
            "signature_status": "not_required_development", "provenance_status": "unverified",
        });
        if u.state == "installed" {
            v["installed_path"] = serde_json::json!(installed_path(RELEASE_NAME, RELEASE_ID));
        }
        if u.state == "failed" {
            v["failure"] = serde_json::json!({
                "type": "urn:nv-stx:problem:dependency_unavailable", "title": "x", "status": 503,
                "code": "dependency_unavailable", "detail_code": self.fails_with.unwrap_or("ERR_INTERNAL"),
                "detail": "scripted", "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz",
                "retry": {"class": "no"}, "effect": "none",
            });
        }
        v
    }
}

impl Card {
    /// The double's `S/service-upgrades` routes (module doc).
    pub(super) fn service_route(
        &self,
        node: &str,
        op: &HttpOp,
    ) -> oneshot::Receiver<ChannelResponse> {
        let (tx, rx) = oneshot::channel();
        assert_eq!(op.group, ActionGroup::CoreUpgrade, "{}", op.path);
        let mut svc = self.svc.lock().unwrap();
        let rest = op.path.strip_prefix(SERVICE_UPGRADES_PATH).unwrap();
        let body_sha = hex(digest(&SHA256, &op.body).as_ref());
        let replay = |svc: &SvcCard| -> Option<ChannelResponse> {
            let k = op.operation_key.as_ref()?;
            svc.replies.get(k).map(|(sha, st, v)| {
                if *sha == body_sha {
                    answer(*st, v)
                } else {
                    refusal(err::ERR_IDEMPOTENCY_KEY_REUSED)
                }
            })
        };
        let resp = match (op.method.name(), rest) {
            ("POST", "") => {
                let Some(k) = op.operation_key.clone() else {
                    let _ = tx.send(refusal(err::ERR_IDEMPOTENCY_KEY_REQUIRED));
                    return rx;
                };
                if let Some(r) = replay(&svc) {
                    let _ = tx.send(r);
                    return rx;
                }
                // the card's own strict type: an unknown member, a missing one or an unknown kind is refused
                let Ok(req) = serde_json::from_slice::<ServiceUpgradePlanRequest>(&op.body) else {
                    let _ = tx.send(refusal(mgt::MGT_FIELD_INVALID));
                    return rx;
                };
                let digest = req.staged_artifact_digest.to_string();
                let kind = req.artifact_kind;
                let staged = self.sessions.lock().unwrap().values().any(|s| {
                    s.state == "verified" && s.kind == kind.as_str() && s.digest == digest
                });
                // the agent's `kind_refusal`: only these three kinds are served here; any other is refused
                let served = matches!(
                    kind,
                    ArtifactKind::NativeDependency
                        | ArtifactKind::DataService
                        | ArtifactKind::ThirdPartyRuntime
                );
                if !served || !staged {
                    let _ = tx.send(refusal(mgt::MGT_FIELD_INVALID));
                    return rx;
                }
                let n = u8::try_from(svc.upgrades.len() + 1).unwrap();
                let u = Upgrade {
                    id: OperationId::from_bytes([0x50 + n; 16]).unwrap().to_text(),
                    kind,
                    state: "planned",
                    digest,
                    revision: 1,
                };
                svc.plans
                    .push((serde_json::from_slice(&op.body).unwrap(), k.clone()));
                let mut v = svc.view(node, &u);
                if svc.warns {
                    v["warnings"] = serde_json::to_value(vec![plugin_change_warning()]).unwrap();
                }
                if let Some(w) = &svc.warnings_as {
                    v["warnings"] = w.clone();
                }
                svc.upgrades.push(u);
                svc.replies.insert(k, (body_sha, 201, v.clone()));
                answer(201, &v)
            }
            ("POST", tail) if tail.ends_with("/start") => {
                let id = tail
                    .strip_prefix('/')
                    .unwrap()
                    .strip_suffix("/start")
                    .unwrap()
                    .to_owned();
                assert!(op.body.is_empty(), "the start is bodiless");
                let Some(k) = op.operation_key.clone() else {
                    let _ = tx.send(refusal(err::ERR_IDEMPOTENCY_KEY_REQUIRED));
                    return rx;
                };
                svc.start_keys.push(k.clone());
                if svc.busy_start {
                    svc.busy_start = false;
                    let _ = tx.send(refusal(con::CON_CHANNEL_BUSY));
                    return rx;
                }
                if let Some(r) = replay(&svc) {
                    let _ = tx.send(r);
                    return rx;
                }
                let Some(i) = svc.upgrades.iter().position(|u| u.id == id) else {
                    let _ = tx.send(refusal(err::ERR_CONCEALED_NOT_FOUND));
                    return rx;
                };
                assert_eq!(
                    svc.upgrades[i].state, "planned",
                    "the console starts only a planned upgrade"
                );
                svc.upgrades[i].state = "installing";
                svc.upgrades[i].revision += 1;
                let v = svc.view(node, &svc.upgrades[i]);
                svc.replies.insert(k, (body_sha, 202, v.clone()));
                answer(202, &v)
            }
            ("GET", tail) => {
                let id = tail.strip_prefix('/').unwrap_or_default();
                let Some(i) = svc.upgrades.iter().position(|u| u.id == id) else {
                    let _ = tx.send(refusal(err::ERR_CONCEALED_NOT_FOUND));
                    return rx;
                };
                if svc.upgrades[i].state == "installing" {
                    if svc.installing_reads > 0 {
                        svc.installing_reads -= 1;
                    } else {
                        // the helper's outcome is one more rev
                        svc.upgrades[i].state = if svc.fails_with.is_some() {
                            "failed"
                        } else if matches!(
                            svc.upgrades[i].kind,
                            ArtifactKind::DataService | ArtifactKind::ThirdPartyRuntime
                        ) {
                            // the release installed and the role's activation recorded (SEAM-19 INV-DEP-21); for a
                            // third-party runtime, the member rolled, healthy and resumed
                            "activated"
                        } else {
                            "installed"
                        };
                        svc.upgrades[i].revision += 1;
                    }
                }
                answer(200, &svc.view(node, &svc.upgrades[i]))
            }
            _ => refusal(err::ERR_CONCEALED_NOT_FOUND),
        };
        let _ = tx.send(resp);
        rx
    }

    /// The service-upgrade routes the card received, in order.
    fn service_calls(&self) -> Vec<(String, String)> {
        self.calls()
            .into_iter()
            .filter(|(_, p)| is_route(p))
            .collect()
    }
}

/// A cached `native-dependency` artifact (verified PDK precheck) of `tag`.
fn native_cache(c: &Console, tag: u8) -> CacheEntry {
    native_cache_as(c, tag, "native-dependency")
}

/// A cached artifact of `tag` recorded as `kind`.
fn native_cache_as(c: &Console, tag: u8, kind: &str) -> CacheEntry {
    let mut e = cache(c, &bytes(tag));
    kind.clone_into(&mut e.kind);
    seed(c, vec![Rec::Cache(e.clone())]);
    e
}

/// A registered card delegating `actions`.
fn svc_device(c: &Console, b: u8, actions: &[&str]) -> String {
    let nd = node(b);
    seed(c, vec![Rec::Device(device(&nd, actions, "registered"))]);
    nd
}

/// The groups a service-upgrade card delegates: `packages` to stage, `core_upgrade` for the plan, start and read.
const SVC_GROUPS: [&str; 3] = ["observe", "packages", "core_upgrade"];

/// A created `service_upgrade` job's ID.
fn svc_job(c: &Console, admin: &str, artifact: &str, nd: &str, key: &str) -> String {
    svc_job_of(c, admin, artifact, nd, key, "native-dependency")
}

/// A created `service_upgrade` job's ID for an artifact cached as `kind`. A native dependency affects no active role
/// (no offline-safety verdict); a data service activates the storage role and a third-party runtime restarts a TiKV or
/// PD member, so the job records `not_applicable` (INV-CON-27, §3.18.3: this console has no cluster association). None
/// has a `drain`.
fn svc_job_of(c: &Console, admin: &str, artifact: &str, nd: &str, key: &str, kind: &str) -> String {
    let v = ok(
        create(c, admin, key, &action_body(artifact, nd, "service_upgrade")),
        201,
    );
    assert_eq!(
        (
            v["action"].as_str(),
            v["artifact_kind"].as_str(),
            v["state"].as_str()
        ),
        (Some("service_upgrade"), Some(kind), Some("created"))
    );
    assert!(v.get("drain").is_none(), "{v}");
    let safety = ["data-service", "third-party-runtime"]
        .contains(&kind)
        .then_some("not_applicable");
    assert_eq!(
        v.get("offline_safety").and_then(|s| s.as_str()),
        safety,
        "{v}"
    );
    v["deployment_job_id"].as_str().unwrap().to_owned()
}

/// ALLOW, the happy path (CT-CON-31's service-upgrade half, off card): the native dependency is uploaded with its own
/// `artifact_kind` (group `packages`), then the card sees exactly one plan, with exactly
/// `{"artifact_kind": "native-dependency", "staged_artifact_digest": <digest>}` under the derived key
/// `service-upgrade-create`, and one bodiless start under `service-upgrade-start`. The start's acceptance is not success:
/// the card stays `installing` while its record says `installing`, and the rollout is `active` (the job `completed`)
/// only once a read returns `installed`. The job is audited `con.job.created` with `job_kind` 6, decoded through the
/// SEAM-18 envelope validator; a later pass sends nothing.
#[test]
fn a_service_upgrade_job_plans_starts_and_reads_the_card_until_installed() {
    let (d, c, admin) = served("svc-happy");
    let nd = svc_device(&c, 0xD1, &SVC_GROUPS);
    let e = native_cache(&c, 31);
    let card = Card::default();
    card.svc.lock().unwrap().installing_reads = 1;
    let dj = svc_job(&c, &admin, &e.artifact, &nd, "ik_svc_happy_00000000001");

    // pass 1: staged, planned and started; the accepted start is not success
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.upgrade_started, r.error_code.as_deref()),
        ("installing", true, None),
        "{r:?}"
    );
    assert!(r.staged_unix_ms.is_some(), "staged before the plan");
    let id = r.upgrade_id.clone().expect("the card's upgrade_id");
    assert!(OperationId::parse_text(&id).is_ok(), "{id}");
    assert_eq!(job_state(&c, &dj), "running");
    let kinds: Vec<String> = card
        .sessions
        .lock()
        .unwrap()
        .values()
        .map(|s| s.kind.clone())
        .collect();
    assert_eq!(
        kinds,
        vec!["native-dependency".to_owned()],
        "uploaded as artifact_kind=native-dependency"
    );
    {
        let svc = card.svc.lock().unwrap();
        assert_eq!(
            svc.plans,
            vec![(
                serde_json::json!({"artifact_kind": "native-dependency", "staged_artifact_digest": e.artifact}),
                key(&dj, &nd, 1, "service-upgrade-create"),
            )],
            "exactly one plan, the strict body, the derived key"
        );
        assert_eq!(
            svc.start_keys,
            vec![key(&dj, &nd, 1, "service-upgrade-start")],
            "exactly one start, under its derived key"
        );
    }

    // pass 2: the card's record still says installing
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), st("installing", None, None));
    assert_eq!(job_state(&c, &dj), "running");

    // pass 3: the card's record says installed: the one way to active
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), st("active", None, None));
    assert_eq!(job_state(&c, &dj), "completed");
    let r = rollout(&c, &dj);
    assert!(
        r.loaded_digest.is_none() && r.warnings.is_empty(),
        "installed, never loaded or activated; the card's view carries no warning: {r:?}"
    );
    let get = format!("{SERVICE_UPGRADES_PATH}/{id}");
    assert_eq!(
        card.service_calls(),
        vec![
            ("POST".to_owned(), SERVICE_UPGRADES_PATH.to_owned()),
            ("POST".to_owned(), format!("{get}/start")),
            ("GET".to_owned(), get.clone()),
            ("GET".to_owned(), get),
        ]
    );
    {
        let svc = card.svc.lock().unwrap();
        assert_eq!(
            (svc.plans.len(), svc.start_keys.len(), svc.upgrades.len()),
            (1, 1, 1)
        );
        assert_eq!(svc.upgrades[0].state, "installed");
    }
    let v = ok(devices(&c, &dj), 200);
    assert_eq!(
        (
            v["items"][0]["state"].as_str(),
            v["items"][0]["upgrade_id"].as_str()
        ),
        (Some("active"), Some(id.as_str()))
    );
    // a later pass leaves a terminal card alone
    let n = card.calls().len();
    pass(&c, &card);
    assert_eq!(card.calls().len(), n);

    // SEAM-18 INV-TEL-43: con.job.created names the action, job_kind 6
    let created: Vec<(Vec<u8>, u32)> = c
        .store()
        .read(|en: &Enrollment| {
            crate::store::tests::c1_view(en)
                .into_iter()
                .filter_map(|v| match v.event.details.and_then(|x| x.details) {
                    Some(Details::ConJobCreated(j)) => Some((j.job_id, j.job_kind)),
                    _ => None,
                })
                .collect()
        })
        .unwrap();
    let job_id = DeploymentJobId::parse_text(&dj)
        .unwrap()
        .as_bytes()
        .to_vec();
    assert_eq!(
        created,
        vec![(job_id, 6)],
        "one con.job.created, kind service_upgrade"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// OQ-D0-17 (DEV-0 plan §10; WP-D1-02 follow-up, S2.2 anchor). ALLOW: a console job applies a `data-service`, not
/// only stages it. It is uploaded with its own `artifact_kind`, then the card sees exactly one plan with exactly
/// `{"artifact_kind": "data-service", "staged_artifact_digest": <digest>}` under `service-upgrade-create` and one
/// bodiless start. The rollout is `active` (the job `completed`) only once a read returns the card's `activated`
/// record, never on the accepted start. DENY (INV-CON-27): it activates a role, so a `group_size` above 1 is
/// `MGT_FIELD_INVALID`, rejected and never reduced, with nothing recorded, and the job records `offline_safety:
/// not_applicable` ([`svc_job_of`]).
#[test]
fn a_data_service_job_is_applied_through_the_card_until_activated() {
    let (d, c, admin) = served("svc-data");
    let nd = svc_device(&c, 0xD6, &SVC_GROUPS);
    let e = native_cache_as(&c, 61, "data-service");
    let grouped = serde_json::to_vec(&serde_json::json!({
        "artifact": e.artifact, "targets": {"devices": [nd]}, "action": "service_upgrade",
        "rollout": {"group_size": 2},
    }))
    .unwrap();
    // the field-naming MGT_FIELD_INVALID problem (as a core upgrade's), not ERR_UNSUPPORTED (a stage's larger group)
    match create(&c, &admin, "ik_svc_ds_group_0000001", &grouped) {
        Answer::ProblemBody(_, b) => {
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(v["field_errors"][0]["code"], "MGT_FIELD_INVALID", "{v}");
            assert_eq!(
                v["field_errors"][0]["field_id"], "rollout.group_size",
                "{v}"
            );
        }
        _ => panic!("a data-service group_size of 2 must be refused naming the field"),
    }
    assert_eq!(jobs(&c), 0, "the refused create records nothing");

    let card = Card::default();
    let dj = svc_job_of(
        &c,
        &admin,
        &e.artifact,
        &nd,
        "ik_svc_ds_00000000001",
        "data-service",
    );

    // pass 1: staged as data-service, planned and started; the accepted start is not success
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.upgrade_started, r.error_code.as_deref()),
        ("installing", true, None),
        "{r:?}"
    );
    let kinds: Vec<String> = card
        .sessions
        .lock()
        .unwrap()
        .values()
        .map(|s| s.kind.clone())
        .collect();
    assert_eq!(
        kinds,
        vec!["data-service".to_owned()],
        "uploaded as artifact_kind=data-service"
    );
    {
        let svc = card.svc.lock().unwrap();
        assert_eq!(
            svc.plans,
            vec![(
                serde_json::json!({"artifact_kind": "data-service", "staged_artifact_digest": e.artifact}),
                key(&dj, &nd, 1, "service-upgrade-create"),
            )],
            "exactly one plan, the data-service body, the derived key"
        );
        assert_eq!(
            svc.start_keys,
            vec![key(&dj, &nd, 1, "service-upgrade-start")]
        );
    }

    // pass 2: the card's record says activated: the one way to active
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), st("active", None, None));
    assert_eq!(job_state(&c, &dj), "completed");
    assert_eq!(card.svc.lock().unwrap().upgrades[0].state, "activated");
    let _ = std::fs::remove_dir_all(&d);
}

/// OQ-D0-17 (B) slice 4. ALLOW: a console job applies a `third-party-runtime` (one TiKV or PD member roll, which the
/// card serves on `S/service-upgrades` from slice 3), as it does a `data-service`. It is uploaded with its own
/// `artifact_kind`, then the card sees exactly one plan with exactly
/// `{"artifact_kind": "third-party-runtime", "staged_artifact_digest": <digest>}` under `service-upgrade-create` and one
/// bodiless start. The rollout is `active` (the job `completed`) only once a read returns the card's `activated`
/// record, never on the accepted start. DENY (INV-CON-27): it restarts a metadata member, so it affects active roles
/// and a `group_size` above 1 is `MGT_FIELD_INVALID`, rejected and never reduced, with nothing recorded; the job
/// records `offline_safety: not_applicable` ([`svc_job_of`]).
#[test]
fn a_third_party_runtime_job_is_applied_through_the_card_until_activated() {
    let (d, c, admin) = served("svc-tpr");
    let nd = svc_device(&c, 0xD7, &SVC_GROUPS);
    let e = native_cache_as(&c, 62, "third-party-runtime");
    let grouped = serde_json::to_vec(&serde_json::json!({
        "artifact": e.artifact, "targets": {"devices": [nd]}, "action": "service_upgrade",
        "rollout": {"group_size": 2},
    }))
    .unwrap();
    // the field-naming MGT_FIELD_INVALID problem, as the data-service's
    match create(&c, &admin, "ik_svc_tpr_group_000001", &grouped) {
        Answer::ProblemBody(_, b) => {
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(v["field_errors"][0]["code"], "MGT_FIELD_INVALID", "{v}");
            assert_eq!(
                v["field_errors"][0]["field_id"], "rollout.group_size",
                "{v}"
            );
        }
        _ => panic!("a third-party-runtime group_size of 2 must be refused naming the field"),
    }
    assert_eq!(jobs(&c), 0, "the refused create records nothing");

    let card = Card::default();
    let dj = svc_job_of(
        &c,
        &admin,
        &e.artifact,
        &nd,
        "ik_svc_tpr_0000000001",
        "third-party-runtime",
    );

    // pass 1: staged as third-party-runtime, planned and started; the accepted start is not success
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.upgrade_started, r.error_code.as_deref()),
        ("installing", true, None),
        "{r:?}"
    );
    let kinds: Vec<String> = card
        .sessions
        .lock()
        .unwrap()
        .values()
        .map(|s| s.kind.clone())
        .collect();
    assert_eq!(
        kinds,
        vec!["third-party-runtime".to_owned()],
        "uploaded as artifact_kind=third-party-runtime"
    );
    {
        let svc = card.svc.lock().unwrap();
        assert_eq!(
            svc.plans,
            vec![(
                serde_json::json!({"artifact_kind": "third-party-runtime", "staged_artifact_digest": e.artifact}),
                key(&dj, &nd, 1, "service-upgrade-create"),
            )],
            "exactly one plan, the third-party-runtime body, the derived key"
        );
        assert_eq!(
            svc.start_keys,
            vec![key(&dj, &nd, 1, "service-upgrade-start")]
        );
    }

    // pass 2: the card's record says activated: the one way to active
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), st("active", None, None));
    assert_eq!(job_state(&c, &dj), "completed");
    assert_eq!(card.svc.lock().unwrap().upgrades[0].state, "activated");
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY at create (INV-CON-31, the same code and shape as `install`'s refusal of a non-installable kind): a cached
/// `core`, `plugin` or `provider` artifact under `service_upgrade` is `MGT_FIELD_INVALID` with no job recorded and
/// nothing sent, and so is every service kind the card does not serve on `S/service-upgrades`: `kms-service`,
/// `management-service`, `profile`. So is a `drain` member. Several devices are `ERR_UNSUPPORTED` and a binding without
/// `core_upgrade` delegated `CON_ACTION_NOT_DELEGATED`, each with nothing recorded. ALLOW: the same card and request
/// with a `native-dependency` artifact is created (and a `data-service` and a `third-party-runtime` one, their tests:
/// OQ-D0-17 (B) slice 4 moved `third-party-runtime` from this refusal to an ALLOW).
#[test]
fn a_service_upgrade_of_another_kind_is_refused_at_create_with_nothing_recorded() {
    let (d, c, admin) = served("svc-kinds");
    let nd = svc_device(&c, 0xD2, &SVC_GROUPS);
    let card = Card::default();
    for (tag, kind) in [
        (41u8, "core"),
        (42, "plugin"),
        (43, "provider"),
        (46, "kms-service"),
        (47, "management-service"),
        (48, "profile"),
    ] {
        let e = native_cache_as(&c, tag, kind);
        let a = create(
            &c,
            &admin,
            &format!("ik_svc_kind_{tag:014}"),
            &action_body(&e.artifact, &nd, "service_upgrade"),
        );
        // install's refusal of a non-installable kind: the bare MGT_FIELD_INVALID problem, no field named
        assert!(
            matches!(a, Answer::Problem(code, None) if code == mgt::MGT_FIELD_INVALID),
            "{kind}"
        );
    }
    let e = native_cache(&c, 45);
    let drained = serde_json::to_vec(&serde_json::json!({
        "artifact": e.artifact, "targets": {"devices": [nd]}, "action": "service_upgrade", "drain": true,
    }))
    .unwrap();
    assert_eq!(
        refused(create(&c, &admin, "ik_svc_drain_0000000001", &drained)),
        mgt::MGT_FIELD_INVALID
    );
    let nd2 = svc_device(&c, 0xD3, &SVC_GROUPS);
    let two = serde_json::to_vec(&serde_json::json!({
        "artifact": e.artifact, "targets": {"devices": [nd, nd2]}, "action": "service_upgrade",
    }))
    .unwrap();
    assert_eq!(
        refused(create(&c, &admin, "ik_svc_two_000000000001", &two)),
        err::ERR_UNSUPPORTED
    );
    let staging_only = svc_device(&c, 0xD4, &["observe", "packages"]);
    assert_eq!(
        refused(create(
            &c,
            &admin,
            "ik_svc_nodelegate_00001",
            &action_body(&e.artifact, &staging_only, "service_upgrade"),
        )),
        con::CON_ACTION_NOT_DELEGATED
    );
    assert_eq!(jobs(&c), 0, "no refused create records a job");
    pass(&c, &card);
    assert!(card.calls().is_empty(), "nothing reaches the card");

    svc_job(&c, &admin, &e.artifact, &nd, "ik_svc_kind_ok_00000001");
    assert_eq!(jobs(&c), 1);
    let _ = std::fs::remove_dir_all(&d);
}

/// INV-CON-24 revalidation. DENY before the plan: the binding stops delegating `core_upgrade` after create; the
/// native dependency still stages (group `packages`), then the card is `failed` `CON_ACTION_NOT_DELEGATED` and no
/// service-upgrade call is sent. DENY before the start: the creator loses `console:jobs.run` after the card planned (its
/// start was answered busy); the next pass fails the card `AUZ_DENIED` and sends no second start. ALLOW: the same flow
/// with the rights and the delegation kept reaches `active` (the happy-path test).
#[test]
fn rights_and_delegation_are_revalidated_before_the_plan_and_before_the_start() {
    let (d, c, admin) = served("svc-revalidate");
    let nd = svc_device(&c, 0xD5, &SVC_GROUPS);
    let e = native_cache(&c, 51);
    let card = Card::default();
    let dj = svc_job(&c, &admin, &e.artifact, &nd, "ik_svc_reval_plan_00001");
    seed(
        &c,
        vec![Rec::Device(device(
            &nd,
            &["observe", "packages"],
            "registered",
        ))],
    );
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("failed", Some("CON_ACTION_NOT_DELEGATED")),
        "{r:?}"
    );
    assert!(r.staged_unix_ms.is_some(), "staged through packages first");
    assert!(card.service_calls().is_empty(), "no plan was sent");
    assert_eq!(job_state(&c, &dj), "failed");

    let nd = svc_device(&c, 0xD6, &SVC_GROUPS);
    let e = native_cache(&c, 52);
    let card = Card::default();
    card.svc.lock().unwrap().busy_start = true;
    let dj = svc_job(&c, &admin, &e.artifact, &nd, "ik_svc_reval_start_0001");
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.wait_reason.as_deref(),
            r.upgrade_started
        ),
        ("waiting", Some("channel_busy"), false),
        "{r:?}"
    );
    assert!(r.upgrade_id.is_some(), "planned");
    let p = PrincipalId::parse_text(&admin).unwrap();
    c.store().set_role(p, ConsoleRole::ReadOnly).unwrap();
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), st("failed", None, Some("AUZ_DENIED")));
    let svc = card.svc.lock().unwrap();
    assert_eq!(
        (svc.plans.len(), svc.start_keys.len(), svc.upgrades[0].state),
        (1, 1, "planned"),
        "no second start reached the card"
    );
    drop(svc);
    c.store().set_role(p, ConsoleRole::Admin).unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// INV-CON-50 with SEAM-17 INV-MGT-21 (owner ruling of 13 November 2026: the card owns the warning text). A card whose
/// plan answer carries a reworded plugin-change warning and a second warning of another code is still read: both codes
/// are copied into the rollout's `warnings` as received, in order, nothing acknowledges them, and the rollout runs on to
/// `active`. Before, the console judged the text with the card's rule and the answer was unreadable (a stalled rollout).
#[test]
fn a_card_warning_the_console_does_not_know_is_copied_and_never_stalls_the_rollout() {
    let (d, c, admin) = served("svc-warn-other");
    let nd = svc_device(&c, 0xD8, &SVC_GROUPS);
    let e = native_cache(&c, 71);
    let card = Card::default();
    let w = serde_json::to_value(plugin_change_warning()).unwrap();
    card.svc.lock().unwrap().warnings_as = Some(serde_json::json!([
        {"code": w["code"], "text": "A reworded plugin-change warning."},
        {"code": "another_card_warning", "text": "Something else the card says."}
    ]));
    let dj = svc_job(&c, &admin, &e.artifact, &nd, "ik_svc_warn_other_00001");
    pass(&c, &card);
    assert_eq!(
        rollout(&c, &dj).warnings,
        vec![
            PLUGIN_CHANGE_WARNING_CODE.to_owned(),
            "another_card_warning".to_owned()
        ],
        "copied as received, in order"
    );
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), st("active", None, None));
    assert_eq!(job_state(&c, &dj), "completed");
    let svc = card.svc.lock().unwrap();
    assert_eq!(
        (svc.plans.len(), svc.start_keys.len()),
        (1, 1),
        "nothing acknowledged or re-sent"
    );
    drop(svc);
    let _ = std::fs::remove_dir_all(&d);
}

/// The card's own failure: `failed` with the card's registered `detail_code`, the job `failed`, and nothing rolled back
/// or re-sent (INV-CON-28). INV-CON-50: a plugin-change warning the plan's answer carries is copied into the rollout's
/// `warnings`, and nothing acknowledges it.
#[test]
fn a_card_failure_is_recorded_with_its_code_and_a_plan_warning_is_copied() {
    let (d, c, admin) = served("svc-failed");
    let nd = svc_device(&c, 0xD7, &SVC_GROUPS);
    let e = native_cache(&c, 61);
    let card = Card::default();
    {
        let mut svc = card.svc.lock().unwrap();
        svc.fails_with = Some("DEP_HELPER_REFUSED");
        svc.warns = true;
    }
    let dj = svc_job(&c, &admin, &e.artifact, &nd, "ik_svc_failed_000000001");
    pass(&c, &card);
    assert_eq!(
        rollout(&c, &dj).warnings,
        vec![PLUGIN_CHANGE_WARNING_CODE.to_owned()]
    );
    pass(&c, &card);
    assert_eq!(
        where_is(&c, &dj),
        st("failed", None, Some("DEP_HELPER_REFUSED"))
    );
    assert_eq!(job_state(&c, &dj), "failed");
    let n = card.calls().len();
    pass(&c, &card);
    assert_eq!(
        card.calls().len(),
        n,
        "a failed card is never re-sent or rolled back"
    );
    let svc = card.svc.lock().unwrap();
    assert_eq!((svc.plans.len(), svc.start_keys.len()), (1, 1));
    drop(svc);
    let _ = std::fs::remove_dir_all(&d);
}
