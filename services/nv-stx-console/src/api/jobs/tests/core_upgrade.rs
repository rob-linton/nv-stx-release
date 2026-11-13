//! WP-D1-02 task 6: a core upgrade through a job (SEAM-23 §3.19 `JobAction::CoreUpgrade`, INV-CON-31) against a card
//! double that answers SEAM-17's routes as SEAM-17 §3.15 and §3.22 write them. The card half (the agent serving
//! `S/upgrades` over the channel delegate) is WP-D1-03's and not on main: today the registry row is `Reserved { M1 }`.
//!
//! What the double assumes of the card (it is the contract the console is built to, not a measurement):
//! - **HELLO** (SEAM-23 §3.10.1): keys 13 `development_epoch`, 14 `process`, 15 `loaded_core`, 16 `core_generation`
//!   and 21 `pending_operations`. After the restart the new process reports the core it actually runs and its
//!   `start_counter` + 1, and lists an operation that is not terminal (`activation_uncertain`, `failed_after_boundary`).
//! - **`GET /v1/system/config`** (group `observe`, SEAM-17 §3.22 `NodeConfigView` v1): `generation` as a canonical
//!   decimal string.
//! - **`POST /v1/system/upgrades`** (group `core_upgrade`, `Idempotency-Key` required): `expected_config_generation`
//!   present first (XO ruling on SEAM-17, 9 November 2026; a missing field is `MGT_FIELD_INVALID`), then the strict
//!   `UpgradePlanRequest` (unknown fields refused, `validate()`), a staged and verified `core` upload of the digest
//!   (else `MGT_FIELD_INVALID`), the three expected values equal to the node's (else `ERR_REVISION_CONFLICT`), where an
//!   explicit `"0"` matches only a node with no applied config (generation `"0"`); `201`
//!   with an `UpgradeView` in `planned` whose `upgrade_id` is an `op_…`. The same key and body replay the first answer;
//!   another body under the key is `ERR_IDEMPOTENCY_KEY_REUSED`.
//! - **`POST /v1/system/upgrades/{id}/start`** (`Idempotency-Key` required): `planned` → `started`, `202` with the
//!   view, replayed by key; then the core restarts and the session goes away (the double goes offline).
//! - **`GET /v1/system/upgrades/{id}`**: the view, in the state the restarted core reconciled it to (SEAM-19 §3.18.2
//!   via `upgrade::reconcile`): `completed` with `loaded_digest_after_restart`, `failed_after_boundary` with the loaded
//!   digest and `DEP_LOADED_DIGEST_MISMATCH`, or `activation_uncertain` with the `outcome_unknown` problem.
//!
//! Each DENY has its ALLOW beside it. CT-CON-31 itself is real-card and owed to the T9 fsp01 run.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // a test module; SEAM-01 §3.11

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::hello::{ModeCode, ProcessInstance};
use nv_stx_errors::mgt;
use nv_stx_mgmt_api::config::{CONFIG_PATH, DesiredGeneration};
use nv_stx_mgmt_api::upgrade::{CoreUpgradeState, UpgradePlanRequest};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::OperationId;

use super::super::super::rollout::upgrade::{RECONNECT_TIMEOUT_DEFAULT_S, UPGRADES_PATH};
use super::*;

/// The core the card runs before the upgrade, and the one a failed upgrade leaves it on.
const OLD_CORE: [u8; 32] = [0x11; 32];
const OTHER_CORE: [u8; 32] = [0x22; 32];

/// What the card's restart produces (SEAM-19 §3.18.2's outcomes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Restart {
    /// R3/R6: the new core is the target, `completed`.
    #[default]
    Target,
    /// R4: the core loaded is another one, `failed_after_boundary` with `DEP_LOADED_DIGEST_MISMATCH`.
    OtherCore,
    /// R5: the loaded digest is unknown, `activation_uncertain`.
    Uncertain,
    /// A record that says `completed` while the reconnected session runs the old core (a card that breaks the
    /// contract: the console must not believe it).
    ClaimsCompleted,
    /// A record that says `completed` with another `loaded_digest_after_restart` while the reconnected session runs
    /// the target (a card that contradicts itself: the console must not believe it).
    CompletedOtherDigest,
    /// The new core runs the target and dials back in while the record is still `committing`; with `pending` the
    /// session-open HELLO lists the operation in `pending_operations`. [`Card::commit`] later moves the record to
    /// `completed` without another reconnect.
    Committing { pending: bool },
}

/// One `CoreUpgrade` record on the card.
#[derive(Debug)]
pub(super) struct Upgrade {
    id: String,
    state: &'static str,
    from: String,
    to: String,
    request: serde_json::Value,
    loaded: Option<String>,
    failure: Option<serde_json::Value>,
    revision: u64,
}

/// The core-upgrade half of the scripted card.
#[derive(Debug)]
pub(super) struct CoreCard {
    loaded: ArtifactDigest,
    core_generation: u64,
    epoch: u64,
    config_generation: String,
    /// The generation the plan is checked against when the config changed between the `GET` and the `POST` (`None`:
    /// `config_generation`).
    config_at_plan: Option<String>,
    start_counter: u64,
    upgrades: Vec<Upgrade>,
    /// Idempotency replays: key → (body SHA-256, status, body).
    replies: HashMap<String, (String, u16, serde_json::Value)>,
    restart: Restart,
    /// The start never reaches the card: no answer, nothing applied, the session drops (once).
    drop_start: bool,
    pending: Vec<OperationId>,
    /// The plan bodies the card received, and every start's `Idempotency-Key`.
    plans: Vec<serde_json::Value>,
    start_keys: Vec<String>,
}

impl Default for CoreCard {
    fn default() -> Self {
        Self {
            loaded: ArtifactDigest(OLD_CORE),
            core_generation: 4,
            epoch: 2,
            config_generation: "3".to_owned(),
            config_at_plan: None,
            start_counter: 1,
            upgrades: Vec::new(),
            replies: HashMap::new(),
            restart: Restart::Target,
            drop_start: false,
            pending: Vec::new(),
            plans: Vec::new(),
            start_keys: Vec::new(),
        }
    }
}

impl CoreCard {
    /// The HELLO of the card's current process.
    pub(super) fn hello(&self) -> Observed {
        Observed {
            mode: ModeCode::Development,
            epoch: self.epoch,
            dev: false,
            process: ProcessInstance {
                boot_id: [7; 16],
                start_counter: self.start_counter,
            },
            loaded_core: self.loaded,
            core_generation: self.core_generation,
            pending_operations: self.pending.clone(),
            receipts: false,
            data_ready: false,
        }
    }

    fn view(&self, node: &str, u: &Upgrade) -> serde_json::Value {
        let checks: Vec<_> = nv_stx_mgmt_api::upgrade::PLAN_CHECK_NAMES
            .iter()
            .map(|n| serde_json::json!({"name": n, "result": "pass"}))
            .collect();
        let mut v = serde_json::json!({
            "id": u.id, "kind": "core_upgrade", "parents": [{"kind": "node", "id": node}],
            "authority_scope": "node", "authority_id": node, "revision": u.revision.to_string(),
            "lifecycle_state": u.state, "created_at": "2026-11-09T10:00:00.000Z", "updated_at": "2026-11-09T10:00:01.000Z",
            "links": [{"rel": "self", "href": format!("{UPGRADES_PATH}/{}", u.id)}], "permitted_actions": [],
            "upgrade_id": u.id, "request": u.request, "state": u.state,
            "unsafe_boundary_passed": CoreUpgradeState::parse(u.state).unwrap().boundary_passed(),
            "checks": checks, "from_digest": u.from, "to_digest": u.to,
            "signature_status": "not_required_development", "provenance_status": "unverified",
        });
        if let Some(l) = &u.loaded {
            v["loaded_digest_after_restart"] = serde_json::json!(l);
        }
        if let Some(f) = &u.failure {
            v["failure"] = f.clone();
        }
        v
    }
}

fn problem(code: &str, kind: &str, status: u16, effect: &str) -> serde_json::Value {
    serde_json::json!({
        "type": format!("urn:nv-stx:problem:{kind}"), "title": "x", "status": status, "code": kind,
        "detail_code": code, "detail": "scripted", "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz",
        "retry": {"class": "no"}, "effect": effect,
    })
}

/// The double's reading of a `POST S/upgrades` body under the XO's SEAM-17 ruling (9 November 2026), with the real
/// `UpgradePlanRequest`: `expected_config_generation` is a required [`DesiredGeneration`], where the explicit `"0"`
/// is "no config applied yet". A body without it, a non-canonical one (`"03"`), anything else the strict type refuses
/// or its `validate()` refuses is `MGT_FIELD_INVALID`.
fn read_plan(body: &[u8]) -> Result<UpgradePlanRequest, ErrorCode> {
    let req: UpgradePlanRequest =
        serde_json::from_slice(body).map_err(|_| mgt::MGT_FIELD_INVALID)?;
    if req.validate().is_err() {
        return Err(mgt::MGT_FIELD_INVALID);
    }
    Ok(req)
}

impl Card {
    /// The double's `S/config` and `S/upgrades` routes (module doc).
    pub(super) fn core_route(&self, node: &str, op: &HttpOp) -> oneshot::Receiver<ChannelResponse> {
        let (tx, rx) = oneshot::channel();
        let mut core = self.core.lock().unwrap();
        if op.path == CONFIG_PATH && op.method.name() == "GET" {
            assert_eq!(op.group, ActionGroup::Observe);
            let _ = tx.send(answer(
                200,
                &serde_json::json!({"node_id": node, "authority_scope": "node", "generation": core.config_generation}),
            ));
            return rx;
        }
        let Some(rest) = op.path.strip_prefix(UPGRADES_PATH) else {
            let _ = tx.send(refusal(err::ERR_CONCEALED_NOT_FOUND));
            return rx;
        };
        assert_eq!(op.group, ActionGroup::CoreUpgrade, "{}", op.path);
        let body_sha = hex(digest(&SHA256, &op.body).as_ref());
        let replay = |core: &CoreCard| -> Option<Result<(u16, serde_json::Value), ErrorCode>> {
            let k = op.operation_key.as_ref()?;
            core.replies.get(k).map(|(sha, st, v)| {
                if *sha == body_sha {
                    Ok((*st, v.clone()))
                } else {
                    Err(err::ERR_IDEMPOTENCY_KEY_REUSED)
                }
            })
        };
        let resp = match (op.method.name(), rest) {
            ("POST", "") => {
                let Some(k) = op.operation_key.clone() else {
                    let _ = tx.send(refusal(err::ERR_IDEMPOTENCY_KEY_REQUIRED));
                    return rx;
                };
                match replay(&core) {
                    Some(Ok((st, v))) => answer(st, &v),
                    Some(Err(code)) => refusal(code),
                    None => self.plan(&mut core, node, &op.body, k, body_sha),
                }
            }
            ("POST", tail) if tail.ends_with("/start") => {
                let id = tail
                    .strip_prefix('/')
                    .unwrap()
                    .strip_suffix("/start")
                    .unwrap()
                    .to_owned();
                let Some(k) = op.operation_key.clone() else {
                    let _ = tx.send(refusal(err::ERR_IDEMPOTENCY_KEY_REQUIRED));
                    return rx;
                };
                core.start_keys.push(k.clone());
                if core.drop_start {
                    // the start never reaches the card: no answer, nothing applied, the session drops
                    core.drop_start = false;
                    self.script.lock().unwrap().offline = true;
                    return rx;
                }
                match replay(&core) {
                    Some(Ok((st, v))) => answer(st, &v),
                    Some(Err(code)) => refusal(code),
                    None => {
                        let Some(i) = core.upgrades.iter().position(|u| u.id == id) else {
                            let _ = tx.send(refusal(err::ERR_CONCEALED_NOT_FOUND));
                            return rx;
                        };
                        let u = &mut core.upgrades[i];
                        assert_eq!(
                            u.state, "planned",
                            "the console starts only a planned upgrade"
                        );
                        u.state = "started";
                        u.revision += 1;
                        let v = core.view(node, &core.upgrades[i]);
                        core.replies.insert(k, (body_sha, 202, v.clone()));
                        // the updater restarts the core: the session goes away after the answer
                        self.script.lock().unwrap().offline = true;
                        answer(202, &v)
                    }
                }
            }
            ("GET", tail) => {
                let id = tail.strip_prefix('/').unwrap_or_default();
                match core.upgrades.iter().find(|u| u.id == id) {
                    Some(u) => answer(200, &core.view(node, u)),
                    None => refusal(err::ERR_CONCEALED_NOT_FOUND),
                }
            }
            _ => refusal(err::ERR_CONCEALED_NOT_FOUND),
        };
        let _ = tx.send(resp);
        rx
    }

    fn plan(
        &self,
        core: &mut CoreCard,
        node: &str,
        body: &[u8],
        key: String,
        body_sha: String,
    ) -> ChannelResponse {
        let req = match read_plan(body) {
            Ok(r) => r,
            Err(code) => return refusal(code),
        };
        let digest = req.staged_artifact_digest.to_string();
        let staged = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .any(|s| s.state == "verified" && s.kind == "core" && s.digest == digest);
        if !staged {
            return refusal(mgt::MGT_FIELD_INVALID);
        }
        let config_now = core
            .config_at_plan
            .clone()
            .unwrap_or_else(|| core.config_generation.clone());
        if req.expected_core_generation != core.core_generation
            || req.expected_development_epoch.get() != core.epoch
            || req.expected_config_generation.get().to_string() != config_now
        {
            return refusal(err::ERR_REVISION_CONFLICT);
        }
        let n = u8::try_from(core.upgrades.len() + 1).unwrap();
        let u = Upgrade {
            id: OperationId::from_bytes([n; 16]).unwrap().to_text(),
            state: "planned",
            from: core.loaded.to_string(),
            to: digest,
            request: serde_json::from_slice(body).unwrap(),
            loaded: None,
            failure: None,
            revision: 1,
        };
        core.plans.push(serde_json::from_slice(body).unwrap());
        let v = core.view(node, &u);
        core.upgrades.push(u);
        core.replies.insert(key, (body_sha, 201, v.clone()));
        answer(201, &v)
    }

    /// The card's core restarted as scripted and its new process dials back in (the new HELLO).
    fn reboot(&self) {
        let mut core = self.core.lock().unwrap();
        let restart = core.restart;
        let i = core
            .upgrades
            .iter()
            .position(|u| u.state == "started")
            .expect("a started upgrade");
        let to: ArtifactDigest = core.upgrades[i].to.parse().unwrap();
        let id = OperationId::parse_text(&core.upgrades[i].id).unwrap();
        match restart {
            Restart::Target => {
                core.loaded = to;
                core.core_generation += 1;
                core.upgrades[i].state = "completed";
                core.upgrades[i].loaded = Some(to.to_string());
            }
            Restart::OtherCore => {
                core.loaded = ArtifactDigest(OTHER_CORE);
                core.upgrades[i].state = "failed_after_boundary";
                core.upgrades[i].loaded = Some(ArtifactDigest(OTHER_CORE).to_string());
                core.upgrades[i].failure = Some(problem(
                    "DEP_LOADED_DIGEST_MISMATCH",
                    "state_conflict",
                    409,
                    "none",
                ));
                core.pending.push(id);
            }
            Restart::Uncertain => {
                core.upgrades[i].state = "activation_uncertain";
                let mut p = problem(
                    "DEP_ACTIVATION_UNCERTAIN",
                    "outcome_unknown",
                    500,
                    "unknown",
                );
                p["reconcile"] = serde_json::json!({"kind": "operation", "id": id.to_text()});
                core.upgrades[i].failure = Some(p);
                core.pending.push(id);
            }
            Restart::ClaimsCompleted => {
                core.upgrades[i].state = "completed";
                core.upgrades[i].loaded = Some(to.to_string());
            }
            Restart::CompletedOtherDigest => {
                core.loaded = to;
                core.core_generation += 1;
                core.upgrades[i].state = "completed";
                core.upgrades[i].loaded = Some(ArtifactDigest(OTHER_CORE).to_string());
            }
            Restart::Committing { pending } => {
                core.loaded = to;
                core.core_generation += 1;
                core.upgrades[i].state = "committing";
                if pending {
                    core.pending.push(id);
                }
            }
        }
        core.upgrades[i].revision += 1;
        core.start_counter += 1;
        self.script.lock().unwrap().offline = false;
    }

    /// The card's committing finishes on the same session (no restart, no reconnect, the session-open HELLO kept): the
    /// record moves from `committing` to `completed` with the loaded digest, the core it runs.
    fn commit(&self) {
        let mut core = self.core.lock().unwrap();
        let loaded = core.loaded.to_string();
        let u = core
            .upgrades
            .iter_mut()
            .find(|u| u.state == "committing")
            .expect("a committing upgrade");
        u.state = "completed";
        u.loaded = Some(loaded);
        u.revision += 1;
    }

    /// The card's channel comes back without a restart (a network blip).
    fn reconnect(&self) {
        self.script.lock().unwrap().offline = false;
    }

    /// The node routes (not uploads) the card received, in order.
    fn core_calls(&self) -> Vec<(String, String)> {
        self.calls()
            .into_iter()
            .filter(|(_, p)| !p.starts_with(UPLOADS_PATH))
            .collect()
    }
}

/// A cached `core` artifact (verified PDK precheck) of `tag`.
fn core_cache(c: &Console, tag: u8) -> CacheEntry {
    let mut e = cache(c, &bytes(tag));
    e.kind = "core".to_owned();
    seed(c, vec![Rec::Cache(e.clone())]);
    e
}

pub(super) fn action_body(artifact: &str, nd: &str, action: &str) -> Vec<u8> {
    serde_json::to_vec(
        &serde_json::json!({"artifact": artifact, "targets": {"devices": [nd]}, "action": action}),
    )
    .unwrap()
}

/// A registered card delegating `observe` and `core_upgrade`.
fn core_device(c: &Console, b: u8) -> String {
    let nd = node(b);
    seed(
        c,
        vec![Rec::Device(device(
            &nd,
            &["observe", "core_upgrade"],
            "registered",
        ))],
    );
    nd
}

/// A created `core_upgrade` job's ID.
fn core_job(c: &Console, admin: &str, artifact: &str, nd: &str, key: &str) -> String {
    let v = ok(
        create(c, admin, key, &action_body(artifact, nd, "core_upgrade")),
        201,
    );
    assert_eq!(
        (
            v["action"].as_str(),
            v["drain"].as_bool(),
            v["state"].as_str()
        ),
        (Some("core_upgrade"), Some(true), Some("created"))
    );
    v["deployment_job_id"].as_str().unwrap().to_owned()
}

pub(super) fn pass(c: &Arc<Console>, card: &Card) {
    rt().block_on(step(c, card));
}

/// The rollout's state, wait reason and code.
pub(super) fn where_is(c: &Console, dj: &str) -> (String, Option<String>, Option<String>) {
    let r = rollout(c, dj);
    (r.state, r.wait_reason, r.error_code)
}

pub(super) fn st(
    state: &str,
    wait: Option<&str>,
    code: Option<&str>,
) -> (String, Option<String>, Option<String>) {
    (
        state.to_owned(),
        wait.map(str::to_owned),
        code.map(str::to_owned),
    )
}

/// ALLOW, the happy path: the core is uploaded with `artifact_kind = core`, planned with the staged digest and the
/// expected generations, started; the card restarts (expected disconnect) and the rollout is
/// `waiting`/`channel_unavailable`, never `active` on the upload or the start; the card reconnects running the target
/// and only then is the rollout `active` and the job `completed`. `jobs devices` shows the `upgrade_id` and the loaded
/// digest.
#[test]
fn ct_con_31_core_upgrade_is_active_only_after_the_reconnect_with_the_target_digest() {
    let (d, c, admin) = served("core-happy");
    let nd = core_device(&c, 0xC1);
    let e = core_cache(&c, 11);
    let card = Card::default();
    let dj = core_job(&c, &admin, &e.artifact, &nd, "ik_core_happy_0000000001");

    // pass 1: staged, planned and started; the start's acceptance is not activation
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.upgrade_started),
        ("installing", true),
        "{r:?}"
    );
    let id = r.upgrade_id.clone().expect("the card's upgrade_id");
    assert!(id.starts_with("op_"), "{id}");
    assert!(r.staged_unix_ms.is_some());
    assert_eq!(job_state(&c, &dj), "running");
    let plan = card.core.lock().unwrap().plans[0].clone();
    assert_eq!(
        plan,
        serde_json::json!({
            "artifact_kind": "core", "staged_artifact_digest": e.artifact,
            "expected_core_generation": "4", "expected_config_generation": "3", "expected_development_epoch": "2",
            "drain": {"mode": "required", "deadline_s": 300},
        })
    );

    // pass 2: the expected disconnect
    pass(&c, &card);
    assert_eq!(
        where_is(&c, &dj),
        st("waiting", Some("channel_unavailable"), None)
    );
    assert!(rollout(&c, &dj).disconnected_unix_ms.is_some());
    pass(&c, &card);
    assert_eq!(
        where_is(&c, &dj),
        st("waiting", Some("channel_unavailable"), None)
    );

    // the new core dials back in, running the target
    card.reboot();
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.error_code.as_deref(),
            r.loaded_digest.as_deref()
        ),
        ("active", None, Some(e.artifact.as_str())),
        "{r:?}"
    );
    assert_eq!(job_state(&c, &dj), "completed");
    let start = format!("{UPGRADES_PATH}/{id}/start");
    let get = format!("{UPGRADES_PATH}/{id}");
    assert_eq!(
        card.core_calls(),
        vec![
            ("GET".to_owned(), CONFIG_PATH.to_owned()),
            ("POST".to_owned(), UPGRADES_PATH.to_owned()),
            ("POST".to_owned(), start),
            ("GET".to_owned(), get),
        ]
    );
    let reserve_kind = card
        .sessions
        .lock()
        .unwrap()
        .values()
        .map(|s| s.kind.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        reserve_kind,
        vec!["core".to_owned()],
        "uploaded as artifact_kind=core"
    );
    let v = ok(devices(&c, &dj), 200);
    assert_eq!(
        (
            v["items"][0]["state"].as_str(),
            v["items"][0]["upgrade_id"].as_str(),
            v["items"][0]["loaded_digest"].as_str()
        ),
        (Some("active"), Some(id.as_str()), Some(e.artifact.as_str()))
    );
    // a later pass leaves a terminal card alone
    let n = card.calls().len();
    pass(&c, &card);
    assert_eq!(card.calls().len(), n);
    let _ = std::fs::remove_dir_all(&d);
}

/// ALLOW (XO ruling on SEAM-17, 9 November 2026): a card with no applied config (`S/config` generation `"0"`) is
/// planned with the explicit `"expected_config_generation": "0"`, and the job proceeds: started, the expected
/// disconnect, then `active` on the reconnect with the target. Under the ruling this replaces the console's earlier
/// fail-closed `ERR_FAILED_PREREQUISITE` before any plan.
#[test]
fn ct_con_31_a_card_with_no_config_is_planned_with_an_explicit_zero() {
    let (d, c, admin) = served("core-config-zero");
    let nd = core_device(&c, 0xC9);
    let e = core_cache(&c, 19);
    let card = Card::default();
    card.core.lock().unwrap().config_generation = "0".to_owned();
    let dj = core_job(&c, &admin, &e.artifact, &nd, "ik_core_zero_00000000001");
    pass(&c, &card);
    assert_eq!(
        card.core.lock().unwrap().plans.len(),
        1,
        "the card accepted the plan"
    );
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.upgrade_started, r.error_code.as_deref()),
        ("installing", true, None),
        "{r:?}"
    );
    let plan = card.core.lock().unwrap().plans[0].clone();
    assert_eq!(
        plan,
        serde_json::json!({
            "artifact_kind": "core", "staged_artifact_digest": e.artifact,
            "expected_core_generation": "4", "expected_config_generation": "0", "expected_development_epoch": "2",
            "drain": {"mode": "required", "deadline_s": 300},
        })
    );
    pass(&c, &card);
    assert_eq!(
        where_is(&c, &dj),
        st("waiting", Some("channel_unavailable"), None)
    );
    card.reboot();
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), st("active", None, None));
    assert_eq!(job_state(&c, &dj), "completed");
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: the console read `"0"` and planned with the explicit `"0"`, but the card's config is at generation 5 when the
/// plan arrives (it changed between the `GET` and the `POST`): the card refuses with `ERR_REVISION_CONFLICT`, the
/// rollout is `failed` with the card's code, no upgrade is recorded, no start is sent and it is never `active`. A `GET
/// S/config` generation that is neither `"0"` nor canonical (`"03"`) is never read as `"0"`: `failed`
/// `ERR_MALFORMED_MESSAGE`, with no plan sent.
#[test]
fn ct_con_31_an_explicit_zero_against_a_configured_card_is_refused_never_active() {
    for (at_get, at_plan, want, planned) in [
        ("0", Some("5"), "ERR_REVISION_CONFLICT", true),
        ("03", None, "ERR_MALFORMED_MESSAGE", false),
    ] {
        let (d, c, admin) = served(&format!("core-config-{at_get}"));
        let nd = core_device(&c, 0xCA);
        let e = core_cache(&c, 20);
        let card = Card::default();
        {
            let mut core = card.core.lock().unwrap();
            core.config_generation = at_get.to_owned();
            core.config_at_plan = at_plan.map(str::to_owned);
        }
        let dj = core_job(&c, &admin, &e.artifact, &nd, "ik_core_conflict_0000001");
        pass(&c, &card);
        assert_eq!(
            where_is(&c, &dj),
            st("failed", None, Some(want)),
            "{at_get}"
        );
        assert_eq!(job_state(&c, &dj), "failed", "{at_get}");
        let r = rollout(&c, &dj);
        assert_eq!(
            (r.upgrade_id.as_deref(), r.upgrade_started),
            (None, false),
            "{at_get}"
        );
        let posts: Vec<_> = card
            .core_calls()
            .into_iter()
            .filter(|(m, _)| m == "POST")
            .map(|(_, p)| p)
            .collect();
        let want_posts = if planned {
            vec![UPGRADES_PATH.to_owned()]
        } else {
            Vec::new()
        };
        assert_eq!(posts, want_posts, "{at_get}: no start is sent");
        // never active, also on a later pass
        pass(&c, &card);
        assert_eq!(
            where_is(&c, &dj),
            st("failed", None, Some(want)),
            "{at_get}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The double's plan check under the ruling: DENY a body without `expected_config_generation` (`MGT_FIELD_INVALID`,
/// presence first), and the strict type's refusals (`"03"`, an unknown field); ALLOW an explicit `"0"` (read as no
/// config) and `"3"` (generation 3).
#[test]
fn the_double_refuses_a_plan_without_expected_config_generation() {
    let body = |config: Option<&str>| {
        let mut v = serde_json::json!({
            "artifact_kind": "core", "staged_artifact_digest": ArtifactDigest(OLD_CORE).to_string(),
            "expected_core_generation": "4", "expected_development_epoch": "2",
            "drain": {"mode": "required", "deadline_s": 300},
        });
        if let Some(g) = config {
            v["expected_config_generation"] = serde_json::json!(g);
        }
        serde_json::to_vec(&v).unwrap()
    };
    assert_eq!(read_plan(&body(None)).unwrap_err(), mgt::MGT_FIELD_INVALID);
    assert_eq!(
        read_plan(&body(Some("0")))
            .unwrap()
            .expected_config_generation,
        DesiredGeneration::new(0)
    );
    assert_eq!(
        read_plan(&body(Some("3")))
            .unwrap()
            .expected_config_generation,
        DesiredGeneration::new(3)
    );
    assert_eq!(
        read_plan(&body(Some("03"))).unwrap_err(),
        mgt::MGT_FIELD_INVALID
    );
    let mut extra: serde_json::Value = serde_json::from_slice(&body(Some("0"))).unwrap();
    extra["surplus"] = serde_json::json!(1);
    assert_eq!(
        read_plan(&serde_json::to_vec(&extra).unwrap()).unwrap_err(),
        mgt::MGT_FIELD_INVALID
    );
}

/// DENY, a reconnect that does not run the target: the card's `failed_after_boundary` (another core loaded) is
/// `failed` with the card's `DEP_LOADED_DIGEST_MISMATCH` and the digest it loaded; `activation_uncertain`, a
/// `completed` record that the new HELLO contradicts and a `completed` record whose own loaded digest is another core
/// (the HELLO running the target) are `waiting` with `ERR_OUTCOME_UNKNOWN`. None is ever `active`;
/// an uncertain card is not read again before the recheck interval.
#[test]
fn ct_con_31_a_reconnect_with_another_loaded_digest_is_never_active() {
    for (restart, want, loaded) in [
        (
            Restart::OtherCore,
            st("failed", None, Some("DEP_LOADED_DIGEST_MISMATCH")),
            Some(ArtifactDigest(OTHER_CORE).to_string()),
        ),
        (
            Restart::Uncertain,
            st(
                "waiting",
                Some("channel_unavailable"),
                Some("ERR_OUTCOME_UNKNOWN"),
            ),
            None,
        ),
        (
            Restart::ClaimsCompleted,
            st(
                "waiting",
                Some("channel_unavailable"),
                Some("ERR_OUTCOME_UNKNOWN"),
            ),
            None,
        ),
        (
            Restart::CompletedOtherDigest,
            st(
                "waiting",
                Some("channel_unavailable"),
                Some("ERR_OUTCOME_UNKNOWN"),
            ),
            None,
        ),
    ] {
        let (d, c, admin) = served(&format!("core-other-{restart:?}"));
        let nd = core_device(&c, 0xC2);
        let e = core_cache(&c, 12);
        let card = Card::default();
        card.core.lock().unwrap().restart = restart;
        let dj = core_job(&c, &admin, &e.artifact, &nd, "ik_core_other_0000000001");
        pass(&c, &card);
        pass(&c, &card);
        card.reboot();
        pass(&c, &card);
        assert_eq!(where_is(&c, &dj), want, "{restart:?}");
        assert_eq!(rollout(&c, &dj).loaded_digest, loaded, "{restart:?}");
        let job = job_state(&c, &dj);
        assert_eq!(
            job,
            if restart == Restart::OtherCore {
                "failed"
            } else {
                "running"
            },
            "{restart:?}"
        );
        // never active, also on later passes; an uncertain card is not read again at once
        let n = card.calls().len();
        pass(&c, &card);
        assert_eq!(where_is(&c, &dj), want, "{restart:?}");
        assert_eq!(card.calls().len(), n, "{restart:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// XO ruling M1 (9 November 2026), the dial-back while committing: the new core runs the target and reconnects while
/// the card's record is still `committing`, its session-open HELLO listing the operation in `pending_operations` or
/// not. DENY: the card is the card's work in progress (`installing`), never `active`, also on a later pass while the
/// record stays `committing`. ALLOW: the record then moves to `completed` with the target digest on the same session
/// (no further reconnect, the session-open HELLO unchanged, so a listed operation stays listed), and the next poll
/// makes the card `active`.
#[test]
fn ct_con_31_a_dial_back_while_committing_is_active_only_once_the_view_is_completed() {
    for pending in [true, false] {
        let (d, c, admin) = served(&format!("core-committing-{pending}"));
        let nd = core_device(&c, 0xCB);
        let e = core_cache(&c, 21);
        let card = Card::default();
        card.core.lock().unwrap().restart = Restart::Committing { pending };
        let dj = core_job(&c, &admin, &e.artifact, &nd, "ik_core_committing_00001");
        pass(&c, &card);
        pass(&c, &card);
        assert_eq!(
            where_is(&c, &dj),
            st("waiting", Some("channel_unavailable"), None),
            "{pending}"
        );
        let id = rollout(&c, &dj).upgrade_id.expect("the card's upgrade_id");

        // the new core dials back in while the record is still committing
        card.reboot();
        assert_eq!(
            card.core.lock().unwrap().hello().pending_operations.len(),
            usize::from(pending),
            "{pending}"
        );
        for _ in 0..2 {
            pass(&c, &card);
            let r = rollout(&c, &dj);
            assert_ne!(r.state, "active", "{pending}: committing is never active");
            assert_eq!(
                (
                    r.state.as_str(),
                    r.error_code.as_deref(),
                    r.loaded_digest.as_deref()
                ),
                ("installing", None, None),
                "{pending}: {r:?}"
            );
            assert_eq!(job_state(&c, &dj), "running", "{pending}");
        }

        // committing finishes on the same session: no reconnect, the session-open HELLO kept
        let counter = card.core.lock().unwrap().start_counter;
        card.commit();
        pass(&c, &card);
        let r = rollout(&c, &dj);
        assert_eq!(
            (
                r.state.as_str(),
                r.error_code.as_deref(),
                r.loaded_digest.as_deref()
            ),
            ("active", None, Some(e.artifact.as_str())),
            "{pending}: {r:?}"
        );
        assert_eq!(job_state(&c, &dj), "completed", "{pending}");
        let core = card.core.lock().unwrap();
        assert_eq!(
            core.start_counter, counter,
            "{pending}: no further reconnect"
        );
        assert_eq!(
            core.hello()
                .pending_operations
                .iter()
                .any(|p| p.to_text() == id),
            pending,
            "{pending}: the session-open HELLO is unchanged"
        );
        drop(core);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// DENY: no reconnect within `core_upgrade.reconnect_timeout_s` (default 600 s, on the console's test clock) leaves the
/// card `waiting` with `ERR_OUTCOME_UNKNOWN`, never `active`, and nothing is sent while it is away; one second short
/// of the timeout carries no code. A configured 60 s is used; 59 and 3 601 are refused and change nothing. ALLOW: a
/// reconnect after the timeout is still reconciled by the operation, and the target core makes it `active`.
#[test]
fn ct_con_31_no_reconnect_within_the_timeout_is_outcome_unknown_never_active() {
    use std::sync::atomic::Ordering;
    let (d, c, admin) = served("core-timeout");
    assert_eq!(RECONNECT_TIMEOUT_DEFAULT_S, 600);
    assert!(!c.set_reconnect_timeout_s(59));
    assert!(!c.set_reconnect_timeout_s(3_601));
    let nd = core_device(&c, 0xC3);
    let e = core_cache(&c, 13);
    let card = Card::default();
    let dj = core_job(&c, &admin, &e.artifact, &nd, "ik_core_timeout_00000001");
    pass(&c, &card);
    pass(&c, &card);
    assert_eq!(
        where_is(&c, &dj),
        st("waiting", Some("channel_unavailable"), None)
    );
    let sent = card.calls().len();
    c.skew_ms.store(599_000, Ordering::SeqCst);
    pass(&c, &card);
    assert_eq!(
        where_is(&c, &dj),
        st("waiting", Some("channel_unavailable"), None)
    );
    c.skew_ms.store(600_000, Ordering::SeqCst);
    pass(&c, &card);
    let want = st(
        "waiting",
        Some("channel_unavailable"),
        Some("ERR_OUTCOME_UNKNOWN"),
    );
    assert_eq!(where_is(&c, &dj), want);
    assert_eq!(job_state(&c, &dj), "running");
    c.skew_ms.store(3_600_000, Ordering::SeqCst);
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), want);
    assert_eq!(
        card.calls().len(),
        sent,
        "nothing is sent to an absent card"
    );

    // ALLOW: the late reconnect is reconciled by the operation
    card.reboot();
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), st("active", None, None));
    assert_eq!(job_state(&c, &dj), "completed");

    // a configured 60 s
    assert!(c.set_reconnect_timeout_s(60));
    c.skew_ms.store(0, Ordering::SeqCst);
    let nd2 = core_device(&c, 0xC4);
    let e2 = core_cache(&c, 14);
    let card2 = Card::default();
    let dj2 = core_job(&c, &admin, &e2.artifact, &nd2, "ik_core_timeout_00000002");
    pass(&c, &card2);
    pass(&c, &card2);
    c.skew_ms.store(59_000, Ordering::SeqCst);
    pass(&c, &card2);
    assert_eq!(
        where_is(&c, &dj2),
        st("waiting", Some("channel_unavailable"), None)
    );
    c.skew_ms.store(60_000, Ordering::SeqCst);
    pass(&c, &card2);
    assert_eq!(where_is(&c, &dj2), want);
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY (INV-CON-31): a cached plugin artifact in a `core_upgrade` job, a core in a plugin-installation action
/// (`install`, `update`, `set_state`) and `drain` beside `stage` are `MGT_FIELD_INVALID`, with no job recorded and
/// nothing sent. ALLOW: the plugin artifact's `stage` job and the core's `core_upgrade` job are recorded.
#[test]
fn ct_con_31_core_via_a_plugin_action_and_a_plugin_via_core_upgrade_are_refused_before_upload() {
    let (d, c, admin) = served("core-kinds");
    let nd = node(0xC5);
    seed(
        &c,
        vec![Rec::Device(device(
            &nd,
            &["observe", "packages", "core_upgrade"],
            "registered",
        ))],
    );
    let plugin = cache(&c, &bytes(15));
    let core = core_cache(&c, 16);
    let card = Card::default();
    let mut n = 0;
    let mut key = || {
        n += 1;
        format!("ik_core_kinds_{n:010}")
    };
    for (artifact, action) in [
        (&plugin.artifact, "core_upgrade"),
        (&core.artifact, "install"),
        (&core.artifact, "update"),
        (&core.artifact, "set_state"),
    ] {
        let code = refused(create(
            &c,
            &admin,
            &key(),
            &action_body(artifact, &nd, action),
        ));
        assert_eq!(code, mgt::MGT_FIELD_INVALID, "{action}");
    }
    let drain_stage = serde_json::to_vec(&serde_json::json!({
        "artifact": plugin.artifact, "targets": {"devices": [nd]}, "action": "stage", "drain": false,
    }))
    .unwrap();
    assert_eq!(
        refused(create(&c, &admin, &key(), &drain_stage)),
        mgt::MGT_FIELD_INVALID
    );
    // a plugin's install without the card's InstallationCreate (WP-D1-02 task 5) is refused for that field
    assert_eq!(
        refused(create(
            &c,
            &admin,
            &key(),
            &action_body(&plugin.artifact, &nd, "install")
        )),
        mgt::MGT_FIELD_INVALID
    );
    assert_eq!(jobs(&c), 0, "nothing recorded");
    pass(&c, &card);
    assert!(card.calls().is_empty(), "nothing reaches the card");

    // ALLOW
    ok(
        create(
            &c,
            &admin,
            &key(),
            &action_body(&plugin.artifact, &nd, "stage"),
        ),
        201,
    );
    core_job(&c, &admin, &core.artifact, &nd, &key());
    assert_eq!(jobs(&c), 2);
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: a binding without the `core_upgrade` group is `CON_ACTION_NOT_DELEGATED` at create, also for a digest the
/// cache does not hold, with no job recorded and nothing sent; a group withdrawn after the core was staged fails the
/// card before any `S/upgrades` call. ALLOW: with the group, the staged card is planned.
#[test]
fn ct_con_31_a_binding_without_core_upgrade_is_refused_before_upload() {
    let (d, c, admin) = served("core-group");
    let nd = node(0xC6);
    seed(
        &c,
        vec![Rec::Device(device(
            &nd,
            &["observe", "packages"],
            "registered",
        ))],
    );
    let core = core_cache(&c, 17);
    let card = Card::default();
    let uncached = format!("sha256:{}", "ee".repeat(32));
    for (i, artifact) in [&core.artifact, &uncached].into_iter().enumerate() {
        let code = refused(create(
            &c,
            &admin,
            &format!("ik_core_group_{i:010}"),
            &action_body(artifact, &nd, "core_upgrade"),
        ));
        assert_eq!(code, con::CON_ACTION_NOT_DELEGATED);
    }
    assert_eq!(jobs(&c), 0);
    pass(&c, &card);
    assert!(card.calls().is_empty());

    // ALLOW at create; then the group is withdrawn while the core sits staged on the card
    seed(
        &c,
        vec![Rec::Device(device(
            &nd,
            &["observe", "core_upgrade"],
            "registered",
        ))],
    );
    let dj = core_job(&c, &admin, &core.artifact, &nd, "ik_core_group_ok00000001");
    let dj2 = core_job(&c, &admin, &core.artifact, &nd, "ik_core_group_ok00000002");
    for j in [&dj, &dj2] {
        let mut r = rollout(&c, j);
        r.state = "staged".to_owned();
        r.staged_unix_ms = Some(1);
        seed(&c, vec![Rec::Rollout(r)]);
    }
    // the card holds the verified core upload (as the stage step left it)
    card.sessions.lock().unwrap().insert(
        "pu_staged".to_owned(),
        CardSession {
            total: core.size,
            received: vec![(0, core.size)],
            state: "verified",
            digest: core.artifact.clone(),
            kind: "core".to_owned(),
        },
    );
    seed(
        &c,
        vec![Rec::Device(device(
            &nd,
            &["observe", "packages"],
            "registered",
        ))],
    );
    pass(&c, &card);
    for j in [&dj, &dj2] {
        assert_eq!(
            where_is(&c, j),
            st("failed", None, Some("CON_ACTION_NOT_DELEGATED"))
        );
    }
    assert!(card.calls().is_empty(), "no S/upgrades call");

    // ALLOW: a staged card whose binding delegates the group is planned
    seed(
        &c,
        vec![Rec::Device(device(
            &nd,
            &["observe", "core_upgrade"],
            "registered",
        ))],
    );
    let dj3 = core_job(&c, &admin, &core.artifact, &nd, "ik_core_group_ok00000004");
    let mut r = rollout(&c, &dj3);
    r.state = "staged".to_owned();
    r.staged_unix_ms = Some(1);
    seed(&c, vec![Rec::Rollout(r)]);
    pass(&c, &card);
    let r = rollout(&c, &dj3);
    assert_eq!(r.state, "installing", "{r:?}");
    assert!(r.upgrade_id.is_some());
    let _ = std::fs::remove_dir_all(&d);
}

/// A console restart mid-job resumes from the store: the job, the card's `upgrade_id` and its started flag are durable,
/// so the reopened console reconciles the same operation on the reconnect (no second plan or start) and the card is
/// `active`.
#[test]
fn ct_con_31_a_console_restart_mid_upgrade_resumes_from_the_store() {
    let (d, c, admin) = served("core-restart");
    let nd = core_device(&c, 0xC7);
    let e = core_cache(&c, 18);
    let card = Card::default();
    let dj = core_job(&c, &admin, &e.artifact, &nd, "ik_core_restart_00000001");
    pass(&c, &card);
    pass(&c, &card);
    assert_eq!(
        where_is(&c, &dj),
        st("waiting", Some("channel_unavailable"), None)
    );
    let id = rollout(&c, &dj).upgrade_id.unwrap();
    drop(c);
    let (c, _, _) = crate::prepare_serving(
        &d,
        "127.0.0.1:0".parse().unwrap(),
        Some("localhost"),
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.upgrade_id.as_deref(), r.upgrade_started),
        ("waiting", Some(id.as_str()), true)
    );
    card.reboot();
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), st("active", None, None));
    assert_eq!(job_state(&c, &dj), "completed");
    let core = card.core.lock().unwrap();
    assert_eq!((core.plans.len(), core.start_keys.len()), (1, 1));
    drop(core);
    let _ = std::fs::remove_dir_all(&d);
}

/// Reconcile before resend: a start that never reached the card (no answer, the session dropped) is `waiting` with
/// `ERR_OUTCOME_UNKNOWN`; on the reconnect the card's record is still `planned`, so the start is sent again under the
/// SAME `Idempotency-Key`, and only the restarted card running the target makes the rollout `active`. A channel blip
/// during the restart, with the card's record `installing`, returns the card to `installing`, never `active`.
#[test]
fn a_lost_start_is_reconciled_by_the_record_and_replayed_under_its_key() {
    let (d, c, admin) = served("core-lost-start");
    let nd = core_device(&c, 0xC8);
    let e = core_cache(&c, 19);
    let card = Card::default();
    card.core.lock().unwrap().drop_start = true;
    let dj = core_job(&c, &admin, &e.artifact, &nd, "ik_core_lost_00000000001");
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref(), r.upgrade_started),
        ("waiting", Some("ERR_OUTCOME_UNKNOWN"), true),
        "{r:?}"
    );
    card.reconnect();
    pass(&c, &card);
    let keys = card.core.lock().unwrap().start_keys.clone();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0], keys[1], "the replayed start reuses its key");
    assert_eq!(rollout(&c, &dj).state, "installing");

    // a blip mid-restart: the record says installing, so the card goes back to installing
    pass(&c, &card); // the card went away after accepting the start
    assert_eq!(
        where_is(&c, &dj),
        st("waiting", Some("channel_unavailable"), None)
    );
    {
        let mut core = card.core.lock().unwrap();
        let u = core
            .upgrades
            .iter_mut()
            .find(|u| u.state == "started")
            .unwrap();
        u.state = "installing";
    }
    card.reconnect();
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), st("installing", None, None));
    {
        let mut core = card.core.lock().unwrap();
        let u = core
            .upgrades
            .iter_mut()
            .find(|u| u.state == "installing")
            .unwrap();
        u.state = "started";
    }
    card.reboot();
    pass(&c, &card);
    assert_eq!(where_is(&c, &dj), st("active", None, None));
    let _ = std::fs::remove_dir_all(&d);
}

/// C1 fold review HIGH (SEAM-18 INV-TEL-43): a `core_upgrade` job's `con.job.created` record names its action,
/// `job_kind` 2, and decodes through the SEAM-18 envelope validator (`c1_view`); a `stage` job's stays 1
/// (`tests::c1_sites`, `Site::Job`).
#[test]
fn a_core_upgrade_job_is_audited_with_its_own_job_kind() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let (d, c, admin) = served("core-job-kind");
    let nd = core_device(&c, 0xCB);
    let e = core_cache(&c, 23);
    let dj = core_job(&c, &admin, &e.artifact, &nd, "ik_core_kind_000000000001");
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
    let id = nv_stx_types::id::DeploymentJobId::parse_text(&dj)
        .unwrap()
        .as_bytes()
        .to_vec();
    assert_eq!(
        created,
        vec![(id, 2)],
        "one con.job.created, kind core_upgrade"
    );
    let _ = std::fs::remove_dir_all(&d);
}
