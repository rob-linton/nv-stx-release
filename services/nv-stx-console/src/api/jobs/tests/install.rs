//! WP-D1-02 task 5: plugin installation through a job (SEAM-23 §3.18.1 `JobAction::Install`, `Update`, `SetState`)
//! against a card double. Each DENY has its ALLOW beside it.
//!
//! What the double assumes of the card:
//! - **`POST /v1/system/plugin-installations`** is the agent's route on main (`services/nv-stx-agent/src/mgmt/
//!   installations.rs`, SEAM-17 owner ruling of 10 November 2026): group `installations`, `Idempotency-Key` required,
//!   the strict v1 `InstallationCreate` and its `check()`, the artifact a staged (here: verified upload) release, the
//!   instance's current generation `n` equal to `expected_generation` (else `DEP_GENERATION_CONFLICT`, nothing
//!   changed), a 202 `InstallationAccepted` with the `plugin_installation` operation `running`, its `Location` and the
//!   plugin-change warning. The same key and body replay the first answer; another body is
//!   `ERR_IDEMPOTENCY_KEY_REUSED`. Success writes generation `n + 1`. The card's two forms (S2.7 3e B1, the agent's
//!   `package/tests/installs/plugin.rs`): a staged `plugin` release takes no `target_instance` and its create answers
//!   201 with `state: installed`; a provider release names its hosted instance and answers 202; either mismatch is
//!   `MGT_FIELD_INVALID`.
//! - **`PATCH /v1/system/plugin-installations/{id}`** with `{desired_state}` and `If-Match` (request key 10) is SEAM-17
//!   §3.14.3's contract, which the card serves since S2.2 task 5b (`installations.rs` `accept_update`): a missing
//!   revision `ERR_PRECONDITION_REQUIRED`, a stale one `ERR_REVISION_CONFLICT`, then the same 202 shape. The card's
//!   revision text is `"<n>"` (the installation's record count); the double's `"r<n>"` is opaque to the console alike.
//! - **`GET /v1/operations/{id}`** (group `observe`) is SEAM-17 §3.7's `Operation`, channel-delegable on the card since
//!   S2.2 task 5b (the binding's own operations only); the double settles the operation at its first read unless
//!   scripted otherwise.
//! - **`GET /v1/system/plugin-installations/{id}`** (group `observe`, channel-delegable) is the agent's
//!   `InstallationView`: a plugin installation's effective state is `installed` (`state_reason: install_pending` until
//!   its create's operation settled), a provider's `activating` until then and `active` after; `view_state` scripts
//!   another settled state.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // a test module; SEAM-01 §3.11

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::envelope::ResponseHeader;
use nv_stx_errors::mgt;
use std::num::NonZeroU64;

use nv_stx_mgmt_api::config::DesiredGeneration;
use nv_stx_mgmt_api::installation::{
    INSTALLATIONS_PATH, InstallationAccepted, InstallationCreate, InstallationView,
    STATE_INSTALLED, STATE_REASON_INSTALL_PENDING, plugin_change_warning,
};
use nv_stx_mgmt_api::meta::Revision;
use nv_stx_mgmt_api::operation::{
    Operation, OperationKind, OperationRecord, OperationState, Origin,
};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{InstallationId, OperationId};

use super::super::super::rollout::install::{OPERATIONS_PATH, UNCERTAIN_RECHECK_MS};
use super::*;

const INSTANCE: &str = "cp-023";
/// The double's key for a plugin-form installation (it has no hosted instance).
const PLUGIN_SLOT: &str = "plugin";

/// Whether `path` is one of the double's installation or operation routes.
pub(super) fn is_route(path: &str) -> bool {
    path == INSTALLATIONS_PATH
        || path.starts_with(&format!("{INSTALLATIONS_PATH}/"))
        || path.starts_with(&format!("{OPERATIONS_PATH}/"))
}

/// One installation on the card.
#[derive(Debug)]
struct Inst {
    id: String,
    instance: String,
    revision: u64,
    desired_state: &'static str,
    /// The release its last create named, and whether that create's operation settled.
    artifact: String,
    settled: bool,
    /// A plugin-form installation (S2.7 3e B1): its effective state is `installed`, never `active`.
    plugin: bool,
}

/// One `plugin_installation` operation and what it does when it settles.
#[derive(Debug)]
struct Op {
    record: OperationRecord,
    /// Reads still answered `running`.
    running_reads: u32,
    effect: Effect,
}

#[derive(Clone, Debug)]
enum Effect {
    /// The instance's generation becomes this one.
    Generation(String, u64),
    /// The installation's desired state becomes this one.
    State(String, &'static str),
}

/// What the double was sent on an installation route.
#[derive(Clone, Debug)]
pub(super) struct Received {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) group: ActionGroup,
    pub(super) key: Option<String>,
    pub(super) expected_revision: Option<String>,
    pub(super) body: Vec<u8>,
}

/// The `S/plugin-installations` and `/v1/operations` half of the scripted card.
#[derive(Debug, Default)]
pub(super) struct InstallCard {
    generations: HashMap<String, u64>,
    installations: Vec<Inst>,
    ops: Vec<Op>,
    /// Idempotency replays: key → (body, answer).
    replies: HashMap<String, (Vec<u8>, serde_json::Value)>,
    next_id: u8,
    pub(super) received: Vec<Received>,
    /// The operation fails with this detail code when it settles.
    pub(super) fail_with: Option<&'static str>,
    /// Apply the next mutation, then lose its answer (once).
    pub(super) lose_next_answer: bool,
    /// Refuse every operation read with this code (a card before S2.2 task 5b: the route was not channel-delegable).
    pub(super) refuse_reads: Option<ErrorCode>,
    /// Reads answered `running` before an operation settles.
    pub(super) running_reads: u32,
    /// The staged releases the card's verified record calls `plugin` (the rest are providers).
    pub(super) plugin_releases: Vec<String>,
    /// The effective state the installation view answers once its create settled, instead of the agent's (`installed`
    /// for a plugin, `active` for a provider).
    pub(super) view_state: Option<&'static str>,
}

impl InstallCard {
    fn mint(&mut self) -> [u8; 16] {
        self.next_id += 1;
        [self.next_id; 16]
    }

    /// Records a new running operation on `installation` and answers the 202.
    fn start(
        &mut self,
        key: &str,
        body: &[u8],
        installation: &str,
        effect: Effect,
    ) -> serde_json::Value {
        let op = OperationId::from_bytes(self.mint()).unwrap();
        let record = OperationRecord {
            operation_id: op,
            kind: OperationKind::PluginInstallation,
            state: OperationState::Running,
            target: format!("{INSTALLATIONS_PATH}/{installation}"),
            initiated_by: PrincipalId::from_bytes([0x5A; 16]).unwrap(),
            origin: Origin::ConsoleChannel,
            idempotency_key: Some(key.to_owned()),
            development_epoch: DevelopmentEpoch::new(2).unwrap(),
            accepted_unix_ms: 1_700_000_000_000,
            finished_unix_ms: None,
            error_detail_code: None,
            rev: 1,
        };
        let accepted = InstallationAccepted {
            installation_id: InstallationId::parse_text(installation).unwrap(),
            operation: Operation::from_record(&record, true).unwrap(),
            warnings: vec![plugin_change_warning()],
            revision: None,
            state: None,
        };
        self.ops.push(Op {
            record,
            running_reads: self.running_reads,
            effect,
        });
        let v = serde_json::to_value(&accepted).unwrap();
        self.replies
            .insert(key.to_owned(), (body.to_vec(), v.clone()));
        v
    }

    /// The installation an `in_…` names.
    fn installation(&self, id: &str) -> Option<usize> {
        self.installations.iter().position(|i| i.id == id)
    }

    /// The current state of `instance`'s installation: its generation and installation.
    pub(super) fn instance(&self) -> (u64, Option<String>) {
        (
            self.generations.get(INSTANCE).copied().unwrap_or(0),
            self.installations
                .iter()
                .find(|i| i.instance == INSTANCE)
                .map(|i| i.id.clone()),
        )
    }

    /// `id`'s revision text and desired state.
    pub(super) fn revision_of(&self, id: &str) -> (String, &'static str) {
        let i = &self.installations[self.installation(id).unwrap()];
        (format!("\"r{}\"", i.revision), i.desired_state)
    }

    /// Sets `instance`'s current generation (another administrator's change, for a stale job).
    pub(super) fn set_generation(&mut self, n: u64) {
        self.generations.insert(INSTANCE.to_owned(), n);
    }

    /// The agent's `InstallationView` of installation `at`: a plugin installation is `installed` (`install_pending`
    /// until its create settled), a provider's `activating` until then and `active` after; [`Self::view_state`]
    /// replaces the settled state.
    fn view(&self, at: usize) -> serde_json::Value {
        let i = &self.installations[at];
        let (state, reason) = match (i.settled, i.plugin) {
            (true, _) if self.view_state.is_some() => (self.view_state.unwrap(), None),
            (true, true) => (STATE_INSTALLED, None),
            (true, false) => ("active", None),
            (false, true) => (STATE_INSTALLED, Some(STATE_REASON_INSTALL_PENDING)),
            (false, false) => ("activating", None),
        };
        let view = InstallationView {
            installation_id: InstallationId::parse_text(&i.id).unwrap(),
            target_instance: (!i.plugin).then(|| i.instance.clone()),
            artifact_digest: i.artifact.parse().unwrap(),
            generation: DesiredGeneration::new(
                self.generations.get(&i.instance).copied().unwrap_or(0),
            ),
            state: state.to_owned(),
            desired_state: i.desired_state.to_owned(),
            current: true,
            superseded_by: None,
            revision: Revision::new(NonZeroU64::new(i.revision).unwrap()),
            dep_code: None,
            state_reason: reason.map(str::to_owned),
            revocation_floor: None,
            reason: None,
            config: None,
            config_digest: None,
            config_schema_digest: None,
            config_applied: None,
        };
        serde_json::to_value(&view).unwrap()
    }
}

/// The card's answer to a create or PATCH: 201 for a plugin create (`state: installed`), else 202.
fn located(v: &serde_json::Value) -> ChannelResponse {
    let status = if v["state"] == STATE_INSTALLED {
        201
    } else {
        202
    };
    let mut r = answer(status, v);
    let op = v["operation"]["id"].as_str().unwrap();
    r.headers
        .push((ResponseHeader::Location, format!("{OPERATIONS_PATH}/{op}")));
    r.operation_id = OperationId::parse_text(op).ok();
    r
}

impl Card {
    /// The double's installation and operation routes (module doc).
    #[allow(clippy::too_many_lines)]
    pub(super) fn install_route(&self, op: &HttpOp) -> oneshot::Receiver<ChannelResponse> {
        let (tx, rx) = oneshot::channel();
        let staged: Vec<String> = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.state == "verified")
            .map(|s| s.digest.clone())
            .collect();
        let mut card = self.inst.lock().unwrap();
        card.received.push(Received {
            method: op.method.name().to_owned(),
            path: op.path.clone(),
            group: op.group,
            key: op.operation_key.clone(),
            expected_revision: op.expected_revision.clone(),
            body: op.body.clone(),
        });
        let resp = (|| {
            // GET /v1/operations/{id}
            if let Some(id) = op.path.strip_prefix(&format!("{OPERATIONS_PATH}/")) {
                assert_eq!((op.method.name(), op.group), ("GET", ActionGroup::Observe));
                if let Some(code) = card.refuse_reads {
                    return refusal(code);
                }
                let fail = card.fail_with;
                let Some(o) = card
                    .ops
                    .iter_mut()
                    .find(|o| o.record.operation_id.to_text() == id)
                else {
                    return refusal(err::ERR_CONCEALED_NOT_FOUND);
                };
                let mut settled = None;
                if o.record.state == OperationState::Running {
                    if o.running_reads > 0 {
                        o.running_reads -= 1;
                    } else {
                        o.record.finished_unix_ms = Some(1_700_000_001_000);
                        o.record.rev += 1;
                        if let Some(code) = fail {
                            o.record.state = OperationState::Failed;
                            o.record.error_detail_code = Some(code.to_owned());
                        } else {
                            o.record.state = OperationState::Succeeded;
                            settled = Some(o.effect.clone());
                        }
                    }
                }
                let v =
                    serde_json::to_value(Operation::from_record(&o.record, true).unwrap()).unwrap();
                match settled {
                    Some(Effect::Generation(instance, g)) => {
                        card.generations.insert(instance.clone(), g);
                        if let Some(i) = card
                            .installations
                            .iter_mut()
                            .find(|i| i.instance == instance)
                        {
                            i.revision += 1;
                            i.settled = true;
                        }
                    }
                    Some(Effect::State(id, s)) => {
                        if let Some(i) = card.installations.iter_mut().find(|i| i.id == id) {
                            i.desired_state = s;
                            i.revision += 1;
                        }
                    }
                    None => {}
                }
                return answer(200, &v);
            }
            // GET /v1/system/plugin-installations/{id} (group observe): the agent's InstallationView
            if op.method.name() == "GET" {
                assert_eq!(op.group, ActionGroup::Observe, "{}", op.path);
                let id = op
                    .path
                    .strip_prefix(&format!("{INSTALLATIONS_PATH}/"))
                    .unwrap_or_default();
                return match card.installation(id) {
                    Some(at) => answer(200, &card.view(at)),
                    None => refusal(err::ERR_CONCEALED_NOT_FOUND),
                };
            }
            assert_eq!(op.group, ActionGroup::Installations, "{}", op.path);
            let Some(key) = op.operation_key.clone() else {
                return refusal(err::ERR_IDEMPOTENCY_KEY_REQUIRED);
            };
            if let Some((body, v)) = card.replies.get(&key) {
                return if *body == op.body {
                    located(v)
                } else {
                    refusal(err::ERR_IDEMPOTENCY_KEY_REUSED)
                };
            }
            match (op.method.name(), op.path.as_str()) {
                ("POST", INSTALLATIONS_PATH) => {
                    let Ok(req) = serde_json::from_slice::<InstallationCreate>(&op.body) else {
                        return refusal(mgt::MGT_FIELD_INVALID);
                    };
                    if req.check().is_err() {
                        return refusal(mgt::MGT_FIELD_INVALID);
                    }
                    // the agent's two forms (S2.7 3e B1, `mgmt/installations.rs`): a staged plugin release takes no
                    // target_instance (its installation is the plugin's own slot here), a provider release names
                    // its hosted instance; either mismatch is the card's `validation_failed` on target_instance
                    let plugin = card
                        .plugin_releases
                        .contains(&req.release.artifact_digest.to_string());
                    let target_instance = match (plugin, req.target_instance.clone()) {
                        (true, None) => PLUGIN_SLOT.to_owned(),
                        (false, Some(t)) => t,
                        _ => return refusal(mgt::MGT_FIELD_INVALID),
                    };
                    let current = card.generations.get(&target_instance).copied().unwrap_or(0);
                    if req.expected_generation.get() != current {
                        return refusal(dep::DEP_GENERATION_CONFLICT);
                    }
                    if !staged.contains(&req.release.artifact_digest.to_string()) {
                        return refusal(err::ERR_CONCEALED_NOT_FOUND);
                    }
                    let artifact = req.release.artifact_digest.to_string();
                    let id = match card
                        .installations
                        .iter_mut()
                        .find(|i| i.instance == target_instance)
                    {
                        Some(i) => {
                            i.artifact = artifact;
                            i.settled = false;
                            i.id.clone()
                        }
                        None => {
                            let id = InstallationId::from_bytes(card.mint()).unwrap().to_text();
                            card.installations.push(Inst {
                                id: id.clone(),
                                instance: target_instance.clone(),
                                revision: 1,
                                desired_state: "enabled",
                                artifact,
                                settled: false,
                                plugin,
                            });
                            id
                        }
                    };
                    let effect = Effect::Generation(target_instance.clone(), current + 1);
                    let mut v = card.start(&key, &op.body, &id, effect);
                    if plugin {
                        // the agent's plugin create answers 201 with `state: installed` (S2.7 3e B1), the provider
                        // create 202 without it; a replay answers the same
                        v["state"] = STATE_INSTALLED.into();
                        if let Some(r) = card.replies.get_mut(&key) {
                            r.1 = v.clone();
                        }
                    }
                    located(&v)
                }
                ("PATCH", path) => {
                    let id = path
                        .strip_prefix(&format!("{INSTALLATIONS_PATH}/"))
                        .unwrap();
                    let Some(at) = card.installation(id) else {
                        return refusal(err::ERR_CONCEALED_NOT_FOUND);
                    };
                    let Some(rev) = op.expected_revision.clone() else {
                        return refusal(err::ERR_PRECONDITION_REQUIRED);
                    };
                    if rev != format!("\"r{}\"", card.installations[at].revision) {
                        return refusal(err::ERR_REVISION_CONFLICT);
                    }
                    let v: serde_json::Value = serde_json::from_slice(&op.body).unwrap();
                    let state = match v["desired_state"].as_str() {
                        Some("enabled") => "enabled",
                        Some("disabled") => "disabled",
                        _ => return refusal(mgt::MGT_FIELD_INVALID),
                    };
                    assert_eq!(v.as_object().unwrap().len(), 1, "only desired_state");
                    let id = id.to_owned();
                    located(&card.start(&key, &op.body, &id, Effect::State(id.clone(), state)))
                }
                _ => refusal(err::ERR_CONCEALED_NOT_FOUND),
            }
        })();
        if std::mem::take(&mut card.lose_next_answer) {
            // the card applied the call; its answer never arrives (the sender is dropped)
            return rx;
        }
        let _ = tx.send(resp);
        rx
    }
}

/// A registered card delegating `actions`.
fn card_with(c: &Console, b: u8, actions: &[&str]) -> String {
    let nd = node(b);
    seed(c, vec![Rec::Device(device(&nd, actions, "registered"))]);
    nd
}

const ALL: [&str; 3] = ["observe", "packages", "installations"];

fn install_body(artifact: &str, nd: &str, action: &str, expected: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "artifact": artifact, "targets": {"devices": [nd]}, "action": action,
        "create": {
            "release": {"artifact_digest": artifact}, "target_instance": INSTANCE,
            "expected_generation": expected, "desired_state": "active",
        },
    }))
    .unwrap()
}

fn set_state_body(artifact: &str, nd: &str, id: &str, desired: &str, revision: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "artifact": artifact, "targets": {"devices": [nd]}, "action": "set_state",
        "installation_id": id, "desired_state": desired, "expected_revision": revision,
    }))
    .unwrap()
}

fn job_id(v: &serde_json::Value) -> String {
    v["deployment_job_id"].as_str().unwrap().to_owned()
}

fn pass(c: &Arc<Console>, card: &Card) {
    rt().block_on(step(c, card));
}

fn mutations(card: &Card) -> Vec<Received> {
    card.inst
        .lock()
        .unwrap()
        .received
        .iter()
        .filter(|r| r.method != "GET")
        .cloned()
        .collect()
}

/// ALLOW, each action: `install` stages the release, then the card's create (exactly its v1 body, group
/// `installations`, a key) is accepted and the card is `installing`, never `active` on the accepted call alone; the
/// card's operation read makes it `active` with the delivered digest, generation 1, the installation, its operation
/// and the warning code recorded, the job `completed`. `update` does the same at generation 2. `set_state` sends the
/// PATCH with the job's revision as `If-Match`, delivers nothing (no reserve), and ends `active` with the card's state
/// changed.
#[test]
fn install_update_and_set_state_each_reach_active_with_their_card_state() {
    let (d, c, admin) = served("install-allow");
    let nd = card_with(&c, 0xD1, &ALL);
    let card = Card::default();
    let first = cache(&c, &bytes(21));

    // install
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_allow_000001",
            &install_body(&first.artifact, &nd, "install", "0"),
        ),
        201,
    );
    let dj = job_id(&v);
    assert_eq!(
        (
            v["action"].as_str(),
            v["desired_generation"].as_u64(),
            v["expected_generation"].as_u64()
        ),
        (Some("install"), Some(1), Some(0))
    );
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("installing", None),
        "{r:?}"
    );
    assert!(r.staged_unix_ms.is_some(), "staged first");
    assert_eq!(
        job_state(&c, &dj),
        "running",
        "an accepted call is never activation"
    );
    let sent = mutations(&card);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0].method.as_str(), sent[0].path.as_str()),
        ("POST", INSTALLATIONS_PATH)
    );
    assert_eq!(sent[0].group, ActionGroup::Installations);
    assert!(sent[0].key.as_deref().is_some_and(|k| k.starts_with("ik_")));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&sent[0].body).unwrap(),
        serde_json::json!({
            "release": {"artifact_digest": first.artifact}, "target_instance": INSTANCE,
            "expected_generation": "0", "desired_state": "active",
        }),
        "exactly the card's v1 InstallationCreate"
    );
    pass(&c, &card);
    let r = rollout(&c, &dj);
    let (generation, installation) = card.inst.lock().unwrap().instance();
    assert_eq!(generation, 1);
    assert_eq!(
        (
            r.state.as_str(),
            r.loaded_digest.as_deref(),
            r.effective_generation,
            r.installation_id.as_deref(),
            r.warnings.as_slice(),
        ),
        (
            "active",
            Some(first.artifact.as_str()),
            Some(1),
            installation.as_deref(),
            ["plugin_change_compatibility".to_owned()].as_slice(),
        ),
        "{r:?}"
    );
    assert!(
        r.operation_id
            .as_deref()
            .is_some_and(|o| o.starts_with("op_"))
    );
    assert_eq!(job_state(&c, &dj), "completed");
    let shown = ok(get(&c, &dj), 200);
    assert_eq!(shown["devices"][0]["effective_generation"], 1);
    assert_eq!(
        shown["devices"][0]["warnings"][0],
        "plugin_change_compatibility"
    );

    // update: a new release on the same instance, n = 1 → 2
    let second = cache(&c, &bytes(22));
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_allow_000002",
            &install_body(&second.artifact, &nd, "update", "1"),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.loaded_digest.as_deref(),
            r.effective_generation
        ),
        ("active", Some(second.artifact.as_str()), Some(2)),
        "{r:?}"
    );
    assert_eq!(card.inst.lock().unwrap().instance().0, 2);
    assert_eq!(job_state(&c, &dj), "completed");

    // set_state: disable the installation at its current revision; nothing is delivered
    let id = installation.unwrap();
    let (revision, state) = card.inst.lock().unwrap().revision_of(&id);
    assert_eq!(state, "enabled");
    let reserves_before = card
        .calls()
        .iter()
        .filter(|(m, p)| m == "POST" && p == UPLOADS_PATH)
        .count();
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_allow_000003",
            &set_state_body(&second.artifact, &nd, &id, "disabled", &revision),
        ),
        201,
    );
    let dj = job_id(&v);
    assert_eq!(v["desired_state"], "disabled");
    pass(&c, &card);
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.installation_id.as_deref(),
            r.loaded_digest.as_deref()
        ),
        ("active", Some(id.as_str()), None),
        "{r:?}"
    );
    assert_eq!(job_state(&c, &dj), "completed");
    assert_eq!(card.inst.lock().unwrap().revision_of(&id).1, "disabled");
    let patch = mutations(&card).pop().unwrap();
    assert_eq!(
        (patch.method.as_str(), patch.path, patch.expected_revision),
        (
            "PATCH",
            format!("{INSTALLATIONS_PATH}/{id}"),
            Some(revision)
        )
    );
    assert_eq!(
        card.calls()
            .iter()
            .filter(|(m, p)| m == "POST" && p == UPLOADS_PATH)
            .count(),
        reserves_before,
        "set_state delivers nothing"
    );
    // SEAM-18 INV-TEL-43: each job's con.job.created names its action (3 install, 4 update, 5 set_state), and
    // decodes through the envelope validator (`c1_view`)
    let kinds: Vec<u32> = c
        .store()
        .read(|en: &Enrollment| {
            crate::store::tests::c1_view(en)
                .into_iter()
                .filter_map(|v| match v.event.details.and_then(|x| x.details) {
                    Some(
                        nv_stx_telemetry::audit::proto::audit_details::Details::ConJobCreated(j),
                    ) => Some(j.job_kind),
                    _ => None,
                })
                .collect()
        })
        .unwrap();
    assert_eq!(kinds, [3, 4, 5], "install, update, set_state");
    let _ = std::fs::remove_dir_all(&d);
}

/// The XO's S2.6 MAJOR (17 Nov): a cached `plugin` release installs by the card's plugin form (S2.7 3e B1).
/// ALLOW: the install job freezes no `target_instance`, stages the release, sends the create without one (exactly the
/// card's plugin-form v1 body) and reaches `installed`, the card's own state, with the delivered digest and generation 1,
/// the job `completed`.
/// DENY at create, nothing recorded and nothing sent: a plugin naming an instance (the card would refuse it), and a
/// provider naming none. PRESERVE: a provider install on the same card still sends its hosted instance and reaches
/// `active`.
#[test]
#[allow(clippy::too_many_lines)]
fn a_plugin_release_installs_by_the_plugin_form_and_a_provider_keeps_its_instance() {
    let (d, c, admin) = served("install-plugin-form");
    let nd = card_with(&c, 0xD9, &ALL);
    let card = Card::default();
    let mut plugin = cache(&c, &bytes(31));
    plugin.kind = "plugin".to_owned();
    seed(&c, vec![Rec::Cache(plugin.clone())]);
    let kinds = c
        .store()
        .read(|e: &Enrollment| {
            e.cache
                .iter()
                .filter(|x| x.artifact == plugin.artifact)
                .map(|x| x.kind.clone())
                .collect::<Vec<_>>()
        })
        .unwrap();
    assert_eq!(kinds, ["plugin"], "the entry is the plugin's");
    card.inst
        .lock()
        .unwrap()
        .plugin_releases
        .push(plugin.artifact.clone());
    let plugin_body = |expected: &str| {
        let mut v: serde_json::Value =
            serde_json::from_slice(&install_body(&plugin.artifact, &nd, "install", expected))
                .unwrap();
        v["create"]
            .as_object_mut()
            .unwrap()
            .remove("target_instance");
        serde_json::to_vec(&v).unwrap()
    };

    // DENY: a plugin naming an instance (the card's provider form) is refused at create, nothing sent
    assert_eq!(
        refused(create(
            &c,
            &admin,
            "ik_plugin_form_000001",
            &install_body(&plugin.artifact, &nd, "install", "0"),
        )),
        mgt::MGT_FIELD_INVALID
    );
    // DENY: a provider naming none
    let provider = cache(&c, &bytes(32));
    let mut no_instance: serde_json::Value =
        serde_json::from_slice(&install_body(&provider.artifact, &nd, "install", "0")).unwrap();
    no_instance["create"]
        .as_object_mut()
        .unwrap()
        .remove("target_instance");
    assert_eq!(
        refused(create(
            &c,
            &admin,
            "ik_plugin_form_000002",
            &serde_json::to_vec(&no_instance).unwrap(),
        )),
        mgt::MGT_FIELD_INVALID
    );
    assert_eq!(jobs(&c), 0, "nothing recorded");
    assert!(mutations(&card).is_empty(), "nothing sent");

    // ALLOW: the plugin form
    let v = ok(
        create(&c, &admin, "ik_plugin_form_000003", &plugin_body("0")),
        201,
    );
    let dj = job_id(&v);
    assert!(
        v.get("target_instance").is_none(),
        "no instance frozen: {v}"
    );
    assert_eq!(
        (v["action"].as_str(), v["expected_generation"].as_u64()),
        (Some("install"), Some(0))
    );
    pass(&c, &card);
    let sent = mutations(&card);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&sent[0].body).unwrap(),
        serde_json::json!({
            "release": {"artifact_digest": plugin.artifact},
            "expected_generation": "0", "desired_state": "active",
        }),
        "exactly the card's plugin-form v1 InstallationCreate"
    );
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.loaded_digest.as_deref(),
            r.effective_generation,
            r.error_code.as_deref()
        ),
        // the card's own state (40c MAJOR): its plugin create staged the release and activated nothing
        ("installed", Some(plugin.artifact.as_str()), Some(1), None),
        "{r:?}"
    );
    assert!(r.installation_id.is_some(), "{r:?}");
    assert_eq!(job_state(&c, &dj), "completed");

    // PRESERVE: a provider on the same card still names its instance and reaches active
    let v = ok(
        create(
            &c,
            &admin,
            "ik_plugin_form_000004",
            &install_body(&provider.artifact, &nd, "install", "0"),
        ),
        201,
    );
    let dj = job_id(&v);
    assert_eq!(v["target_instance"].as_str(), Some(INSTANCE));
    pass(&c, &card);
    pass(&c, &card);
    let last = mutations(&card).pop().unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&last.body).unwrap()["target_instance"],
        INSTANCE
    );
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.loaded_digest.as_deref()),
        ("active", Some(provider.artifact.as_str())),
        "{r:?}"
    );
    assert_eq!(card.inst.lock().unwrap().instance().0, 1);
    let _ = std::fs::remove_dir_all(&d);
}

/// 40c MAJOR (the card run of 19 November 2026: the card's installation read `installed`, the console's row `active`):
/// the rollout takes the card's own installation state after its operation succeeded, never the operation alone.
/// - A plugin install whose card answers `InstallationAccepted{state: installed}` and then `succeeded` ends
///   `installed`, never `active`, with the delivered digest and generation 1; the job is `completed`, and the card's
///   installation was read (group `observe`).
/// - PRESERVE: a provider install whose card's installation reads `active` still ends `active`.
/// - A provider update whose operation succeeded while its installation still reads `activating` is `waiting` with
///   `ERR_OUTCOME_UNKNOWN`, never `active`; after a console restart, once the card reads `active`, the same rollout
///   (its operation read again, nothing re-sent) ends `active` at generation 2.
#[test]
#[allow(clippy::too_many_lines)]
fn a_plugin_install_ends_installed_from_the_cards_state_never_active() {
    let (d, c, admin) = served("install-card-state");
    let nd = card_with(&c, 0xDB, &ALL);
    let card = Card::default();
    let mut plugin = cache(&c, &bytes(51));
    plugin.kind = "plugin".to_owned();
    seed(&c, vec![Rec::Cache(plugin.clone())]);
    card.inst
        .lock()
        .unwrap()
        .plugin_releases
        .push(plugin.artifact.clone());
    let mut body: serde_json::Value =
        serde_json::from_slice(&install_body(&plugin.artifact, &nd, "install", "0")).unwrap();
    body["create"]
        .as_object_mut()
        .unwrap()
        .remove("target_instance");
    let v = ok(
        create(
            &c,
            &admin,
            "ik_card_state_00000001",
            &serde_json::to_vec(&body).unwrap(),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    // the card's answer said installed: recorded installing, not yet settled
    let r = rollout(&c, &dj);
    assert_eq!(r.state, "installing", "{r:?}");
    let id = r.installation_id.clone().unwrap();
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.loaded_digest.as_deref(),
            r.effective_generation,
            r.error_code.as_deref()
        ),
        ("installed", Some(plugin.artifact.as_str()), Some(1), None),
        "the card's own state, never active: {r:?}"
    );
    assert_eq!(job_state(&c, &dj), "completed");
    let views: Vec<Received> = card
        .inst
        .lock()
        .unwrap()
        .received
        .iter()
        .filter(|x| x.method == "GET" && x.path == format!("{INSTALLATIONS_PATH}/{id}"))
        .cloned()
        .collect();
    assert_eq!(views.len(), 1, "the card's installation read once");
    assert_eq!(views[0].group, ActionGroup::Observe);
    // a later pass leaves the terminal row as it is
    pass(&c, &card);
    assert_eq!(rollout(&c, &dj).state, "installed");

    // PRESERVE: a provider whose installation reads active ends active
    let first = cache(&c, &bytes(52));
    let v = ok(
        create(
            &c,
            &admin,
            "ik_card_state_00000002",
            &install_body(&first.artifact, &nd, "install", "0"),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.effective_generation),
        ("active", Some(1)),
        "{r:?}"
    );
    assert_eq!(job_state(&c, &dj), "completed");

    // the operation succeeded, the installation still activating: unknown, never active
    card.inst.lock().unwrap().view_state = Some("activating");
    let second = cache(&c, &bytes(53));
    let v = ok(
        create(
            &c,
            &admin,
            "ik_card_state_00000003",
            &install_body(&second.artifact, &nd, "update", "1"),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.error_code.as_deref(),
            r.loaded_digest.as_deref()
        ),
        ("waiting", Some("ERR_OUTCOME_UNKNOWN"), None),
        "{r:?}"
    );
    assert_eq!(job_state(&c, &dj), "running");
    let sent = mutations(&card).len();

    // a console restart resumes from the store; the card now reads active
    let mut aged = r.clone();
    aged.updated_unix_ms = aged
        .updated_unix_ms
        .saturating_sub(UNCERTAIN_RECHECK_MS + 1_000);
    seed(&c, vec![Rec::Rollout(aged)]);
    drop(c);
    let (c, _, _) = crate::prepare_serving(
        &d,
        "127.0.0.1:0".parse().unwrap(),
        Some("localhost"),
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    card.inst.lock().unwrap().view_state = None;
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.loaded_digest.as_deref(),
            r.effective_generation,
            r.error_code.as_deref()
        ),
        ("active", Some(second.artifact.as_str()), Some(2), None),
        "{r:?}"
    );
    assert_eq!(job_state(&c, &dj), "completed");
    assert_eq!(mutations(&card).len(), sent, "nothing re-sent");
    let _ = std::fs::remove_dir_all(&d);
}

/// S2.6 (XO MAJOR M1, 17 Nov): the card serves a plugin at generation 0 only (agent `accept_plugin`, no plugin update
/// route), so the console must never record a plugin update the card will refuse. DENY: an `update` of a cached plugin
/// release (plugin form, n = 1) is `ERR_UNSUPPORTED` at create, nothing recorded and nothing sent, also after the
/// plugin is installed. ALLOW: a provider update on the same card, n = 1, still reaches `active` at generation 2.
#[test]
#[allow(clippy::too_many_lines)]
fn a_plugin_update_is_refused_at_create_and_a_provider_update_still_runs() {
    let (d, c, admin) = served("install-plugin-update");
    let nd = card_with(&c, 0xDA, &ALL);
    let card = Card::default();
    let mut plugin = cache(&c, &bytes(41));
    plugin.kind = "plugin".to_owned();
    seed(&c, vec![Rec::Cache(plugin.clone())]);
    card.inst
        .lock()
        .unwrap()
        .plugin_releases
        .push(plugin.artifact.clone());
    let plugin_body = |action: &str, expected: &str| {
        let mut v: serde_json::Value =
            serde_json::from_slice(&install_body(&plugin.artifact, &nd, action, expected)).unwrap();
        v["create"]
            .as_object_mut()
            .unwrap()
            .remove("target_instance");
        serde_json::to_vec(&v).unwrap()
    };

    // DENY: a plugin update, before and after the plugin's install
    assert_eq!(
        refused(create(
            &c,
            &admin,
            "ik_plugin_update_000001",
            &plugin_body("update", "1")
        )),
        err::ERR_UNSUPPORTED
    );
    assert_eq!(jobs(&c), 0, "nothing recorded");
    let v = ok(
        create(
            &c,
            &admin,
            "ik_plugin_update_000002",
            &plugin_body("install", "0"),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    pass(&c, &card);
    // the card's own state for a plugin create (40c MAJOR): staged, never activated
    assert_eq!(rollout(&c, &dj).state, "installed");
    let (recorded, sent) = (jobs(&c), mutations(&card).len());
    assert_eq!(
        refused(create(
            &c,
            &admin,
            "ik_plugin_update_000003",
            &plugin_body("update", "1")
        )),
        err::ERR_UNSUPPORTED
    );
    pass(&c, &card);
    assert_eq!(
        (jobs(&c), mutations(&card).len()),
        (recorded, sent),
        "nothing recorded, nothing sent"
    );

    // ALLOW: a provider install then update, n = 1 → 2, on the same card
    let first = cache(&c, &bytes(42));
    let second = cache(&c, &bytes(43));
    let v = ok(
        create(
            &c,
            &admin,
            "ik_plugin_update_000004",
            &install_body(&first.artifact, &nd, "install", "0"),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    pass(&c, &card);
    assert_eq!(rollout(&c, &dj).state, "active");
    let v = ok(
        create(
            &c,
            &admin,
            "ik_plugin_update_000005",
            &install_body(&second.artifact, &nd, "update", "1"),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.loaded_digest.as_deref(),
            r.effective_generation
        ),
        ("active", Some(second.artifact.as_str()), Some(2)),
        "{r:?}"
    );
    assert_eq!(card.inst.lock().unwrap().instance().0, 2);
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: an administrator without `console:jobs.run` is refused `AUZ_DENIED` for an install and a set_state, with no
/// job recorded and nothing sent. ALLOW: the same body from an administrator who holds it is recorded.
#[test]
fn a_caller_without_jobs_run_is_refused_an_installation_job() {
    let (d, c, admin) = served("install-rights");
    let nd = card_with(&c, 0xD2, &ALL);
    let card = Card::default();
    let e = cache(&c, &bytes(23));
    let p = PrincipalId::parse_text(&admin).unwrap();
    let install = install_body(&e.artifact, &nd, "install", "0");
    let disable = set_state_body(
        &e.artifact,
        &nd,
        &InstallationId::from_bytes([3; 16]).unwrap().to_text(),
        "disabled",
        "\"r1\"",
    );

    c.store().set_role(p, ConsoleRole::ReadOnly).unwrap();
    for (key, b) in [
        ("ik_install_rights_00001", &install),
        ("ik_install_rights_00002", &disable),
    ] {
        assert_eq!(refused(create(&c, &admin, key, b)), auz::AUZ_DENIED);
    }
    assert_eq!(jobs(&c), 0, "a refused caller records no job");
    pass(&c, &card);
    assert!(card.calls().is_empty(), "nothing reaches the card");

    c.store().set_role(p, ConsoleRole::Admin).unwrap();
    let v = ok(create(&c, &admin, "ik_install_rights_00003", &install), 201);
    assert_eq!(v["state"], "created");
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: a binding that does not delegate `installations` is refused `CON_ACTION_NOT_DELEGATED` at create (install and
/// set_state), with no job and nothing sent; a delegation narrowed after create fails the card with that code after
/// staging, before any installation call. ALLOW: a binding that delegates it is recorded and reaches `active`.
#[test]
fn a_binding_without_installations_is_refused_before_any_card_call() {
    let (d, c, admin) = served("install-deleg");
    let plain = card_with(&c, 0xD3, &["observe", "packages"]);
    let good = card_with(&c, 0xD4, &ALL);
    let card = Card::default();
    let e = cache(&c, &bytes(24));
    let id = InstallationId::from_bytes([4; 16]).unwrap().to_text();
    for (key, b) in [
        (
            "ik_install_deleg_000001",
            install_body(&e.artifact, &plain, "install", "0"),
        ),
        (
            "ik_install_deleg_000002",
            set_state_body(&e.artifact, &plain, &id, "enabled", "\"r1\""),
        ),
    ] {
        assert_eq!(
            refused(create(&c, &admin, key, &b)),
            con::CON_ACTION_NOT_DELEGATED
        );
    }
    assert_eq!(jobs(&c), 0);
    pass(&c, &card);
    assert!(card.calls().is_empty());

    // narrowed after create: staged, then refused before the installation call
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_deleg_000003",
            &install_body(&e.artifact, &good, "install", "0"),
        ),
        201,
    );
    let dj = job_id(&v);
    // the card narrows to packages after create: the delivery still runs under packages (one pass stages and goes on
    // to the installation step), the installation call never leaves
    let mut narrowed = device(&good, &["observe", "packages"], "registered");
    narrowed.delegation_revision = 2;
    seed(&c, vec![Rec::Device(narrowed)]);
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("failed", Some("CON_ACTION_NOT_DELEGATED")),
        "{r:?}"
    );
    assert!(
        r.staged_unix_ms.is_some(),
        "the packages group still delivered it"
    );
    assert!(
        card.inst.lock().unwrap().received.is_empty(),
        "no installation call: {:?}",
        card.calls()
    );
    assert_eq!(job_state(&c, &dj), "failed");

    // ALLOW: delegated again, a new job reaches active
    seed(&c, vec![Rec::Device(device(&good, &ALL, "registered"))]);
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_deleg_000004",
            &install_body(&e.artifact, &good, "install", "0"),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    pass(&c, &card);
    assert_eq!(rollout(&c, &dj).state, "active");
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: the card's instance moved on after create (another change made it generation 1), so the job's frozen `n = 0`
/// is stale: the card refuses `DEP_GENERATION_CONFLICT`, the card and the job are `failed` with that code, and later
/// passes send nothing more (one create, never re-sent with another `n`). A stale `set_state` revision is the card's
/// `ERR_REVISION_CONFLICT`, recorded the same way. ALLOW: a job at the current generation (an update from 1) reaches
/// `active`.
#[test]
fn a_stale_generation_is_refused_with_the_cards_code_and_recorded_not_retried() {
    let (d, c, admin) = served("install-stale");
    let nd = card_with(&c, 0xD5, &ALL);
    let card = Card::default();
    let e = cache(&c, &bytes(25));
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_stale_000001",
            &install_body(&e.artifact, &nd, "install", "0"),
        ),
        201,
    );
    let dj = job_id(&v);
    card.inst.lock().unwrap().set_generation(1);
    for _ in 0..3 {
        pass(&c, &card);
    }
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.error_code.as_deref(),
            r.effective_generation
        ),
        ("failed", Some("DEP_GENERATION_CONFLICT"), None),
        "{r:?}"
    );
    assert_eq!(job_state(&c, &dj), "failed");
    assert_eq!(
        mutations(&card).len(),
        1,
        "the stale create is never re-sent"
    );

    // ALLOW: the update at the card's current generation
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_stale_000002",
            &install_body(&e.artifact, &nd, "update", "1"),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.effective_generation),
        ("active", Some(2)),
        "{r:?}"
    );
    let id = r.installation_id.unwrap();

    // DENY: a set_state pinned to a revision the card has moved past
    let (current, _) = card.inst.lock().unwrap().revision_of(&id);
    assert_ne!(current, "\"r1\"");
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_stale_000003",
            &set_state_body(&e.artifact, &nd, &id, "disabled", "\"r1\""),
        ),
        201,
    );
    let dj = job_id(&v);
    let before = mutations(&card).len();
    pass(&c, &card);
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("failed", Some("ERR_REVISION_CONFLICT")),
        "{r:?}"
    );
    assert_eq!(
        mutations(&card).len(),
        before + 1,
        "one PATCH, never re-sent"
    );
    assert_eq!(
        card.inst.lock().unwrap().revision_of(&id).1,
        "enabled",
        "nothing changed"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A create whose answer is lost is `waiting` with `ERR_OUTCOME_UNKNOWN`, never `active` or `failed`; the next pass
/// replays it under its same key, the card answers its first record (one installation, one operation), and the read
/// makes it `active`. An operation that stays `running` keeps the card `installing`; a refused operation read is an
/// unknown outcome, never `failed`; an operation the card reports failed fails the card with its code.
#[test]
fn a_lost_answer_is_outcome_unknown_and_reconciled_by_its_key() {
    let (d, c, admin) = served("install-lost");
    let nd = card_with(&c, 0xD6, &ALL);
    let card = Card::default();
    let e = cache(&c, &bytes(26));
    {
        let mut i = card.inst.lock().unwrap();
        i.lose_next_answer = true;
        i.running_reads = 1;
    }
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_lost_0000001",
            &install_body(&e.artifact, &nd, "install", "0"),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.wait_reason.as_deref(),
            r.error_code.as_deref()
        ),
        (
            "waiting",
            Some("channel_unavailable"),
            Some("ERR_OUTCOME_UNKNOWN")
        ),
        "{r:?}"
    );
    assert_eq!(job_state(&c, &dj), "running");
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("installing", None),
        "{r:?}"
    );
    let sent = mutations(&card);
    assert_eq!(sent.len(), 2, "the create was replayed");
    assert_eq!(sent[0].key, sent[1].key, "under its same key");
    assert_eq!(
        card.inst.lock().unwrap().installations.len(),
        1,
        "one installation"
    );
    pass(&c, &card);
    assert_eq!(
        rollout(&c, &dj).state,
        "installing",
        "the operation is still running"
    );
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.effective_generation),
        ("active", Some(1)),
        "{r:?}"
    );

    // a refused operation read: unknown, never failed
    let e2 = cache(&c, &bytes(27));
    card.inst.lock().unwrap().refuse_reads = Some(con::CON_AUTHORITY_MISMATCH);
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_lost_0000002",
            &install_body(&e2.artifact, &nd, "update", "1"),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("waiting", Some("ERR_OUTCOME_UNKNOWN")),
        "{r:?}"
    );
    assert_eq!(job_state(&c, &dj), "running");

    // the card's operation fails: failed with its code
    let card = Card::default();
    card.inst.lock().unwrap().fail_with = Some("DEP_HELPER_REFUSED");
    let e3 = cache(&c, &bytes(28));
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_lost_0000003",
            &install_body(&e3.artifact, &nd, "install", "0"),
        ),
        201,
    );
    let dj = job_id(&v);
    pass(&c, &card);
    pass(&c, &card);
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.error_code.as_deref(),
            r.loaded_digest.as_deref()
        ),
        ("failed", Some("DEP_HELPER_REFUSED"), None),
        "{r:?}"
    );
    assert_eq!(job_state(&c, &dj), "failed");
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY at create, nothing recorded: an install not at generation 0 and an update at 0, a create body whose digest is
/// not the job's, a member the card's v1 does not serve (`initial_config`: `ERR_UNSUPPORTED`), a set_state without a
/// revision or with a malformed installation, `removed` (`ERR_UNSUPPORTED`), a `create` beside `stage` and set_state
/// members beside `install`. ALLOW: the well-formed install is recorded with its frozen spec.
#[test]
fn an_installation_spec_the_card_would_refuse_is_refused_at_create() {
    let (d, c, admin) = served("install-spec");
    let nd = card_with(&c, 0xD7, &ALL);
    let e = cache(&c, &bytes(29));
    let id = InstallationId::from_bytes([7; 16]).unwrap().to_text();
    let with = |b: Vec<u8>, f: &dyn Fn(&mut serde_json::Value)| {
        let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    };
    let cases: Vec<(&str, Vec<u8>, ErrorCode)> = vec![
        (
            "install at 1",
            install_body(&e.artifact, &nd, "install", "1"),
            mgt::MGT_FIELD_INVALID,
        ),
        (
            "update at 0",
            install_body(&e.artifact, &nd, "update", "0"),
            mgt::MGT_FIELD_INVALID,
        ),
        (
            "another digest",
            with(install_body(&e.artifact, &nd, "install", "0"), &|v| {
                v["create"]["release"]["artifact_digest"] =
                    format!("sha256:{}", "cd".repeat(32)).into();
            }),
            mgt::MGT_FIELD_INVALID,
        ),
        (
            "initial_config",
            with(install_body(&e.artifact, &nd, "install", "0"), &|v| {
                v["create"]["initial_config"] = serde_json::json!({});
            }),
            err::ERR_UNSUPPORTED,
        ),
        (
            "no revision",
            with(
                set_state_body(&e.artifact, &nd, &id, "disabled", "\"r1\""),
                &|v| {
                    v.as_object_mut().unwrap().remove("expected_revision");
                },
            ),
            mgt::MGT_FIELD_INVALID,
        ),
        (
            "bad installation",
            set_state_body(&e.artifact, &nd, "in_nope", "disabled", "\"r1\""),
            mgt::MGT_FIELD_INVALID,
        ),
        (
            "removed",
            set_state_body(&e.artifact, &nd, &id, "removed", "\"r1\""),
            err::ERR_UNSUPPORTED,
        ),
        (
            "create beside stage",
            with(install_body(&e.artifact, &nd, "stage", "0"), &|_| {}),
            mgt::MGT_FIELD_INVALID,
        ),
        (
            "set_state members beside install",
            with(install_body(&e.artifact, &nd, "install", "0"), &|v| {
                v["expected_revision"] = "\"r1\"".into();
            }),
            mgt::MGT_FIELD_INVALID,
        ),
        // the plugin-installation actions stay single-device (nv-stx3's ruling, 10 November 2026)
        (
            "install on two devices",
            with(install_body(&e.artifact, &nd, "install", "0"), &|v| {
                v["targets"]["devices"] = serde_json::json!([nd, nd]);
            }),
            err::ERR_UNSUPPORTED,
        ),
        (
            "install by role",
            with(install_body(&e.artifact, &nd, "install", "0"), &|v| {
                v["targets"]["roles"] = serde_json::json!(["storage"]);
            }),
            err::ERR_UNSUPPORTED,
        ),
        (
            "set_state by group",
            with(
                set_state_body(&e.artifact, &nd, &id, "disabled", "\"r1\""),
                &|v| {
                    v["targets"]["groups"] = serde_json::json!(["gp_x"]);
                },
            ),
            err::ERR_UNSUPPORTED,
        ),
    ];
    for (i, (what, b, want)) in cases.iter().enumerate() {
        assert_eq!(
            refused(create(&c, &admin, &format!("ik_install_spec_{i:06}"), b)),
            *want,
            "{what}"
        );
    }
    assert_eq!(jobs(&c), 0, "nothing recorded");
    let v = ok(
        create(
            &c,
            &admin,
            "ik_install_spec_ok00001",
            &install_body(&e.artifact, &nd, "install", "0"),
        ),
        201,
    );
    assert_eq!(
        (
            v["target_instance"].as_str(),
            v["expected_generation"].as_u64(),
            v["desired_generation"].as_u64()
        ),
        (Some(INSTANCE), Some(0), Some(1))
    );
    let _ = std::fs::remove_dir_all(&d);
}
