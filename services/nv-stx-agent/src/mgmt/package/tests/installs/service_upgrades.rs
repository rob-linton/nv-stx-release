//! S2.2 task 7b: `/v1/system/service-upgrades` for `native-dependency` (`super::super::super::service_upgrades`) over a
//! real packages store and host journal, with the fake helper (`FakeHelper`) answering `InstallRelease` as the real
//! one would (its tree writing is nv-stx-helper's own `native_dep_tests.rs`). A restart is a new host over the same
//! directory, and the agent's start-time [`resume`] is called as `lifecycle::serve` calls it.
//!
//! The independent side of each check is the journal and the helper queue: the `0x0040` records, the `0x0100` audit
//! records and the requests the helper took, never the route's own answer alone.

use nv_stx_mgmt_api::operation::{self as mop, OperationKind};
use nv_stx_mgmt_api::package::STAGED_PATH;
use nv_stx_mgmt_api::service_upgrade::{SERVICE_UPGRADES_PATH, ServiceUpgradeView};
use nv_stx_package::manifest::FileMode;
use nv_stx_package::{ArtifactManifest, ArtifactWriter, WriterFile};

use super::*;
use crate::mgmt::package::service_upgrades::resume;
use nv_stx_types::topology::ServiceRole;

// `pub(super)`: the channel half (`super::channel::service_upgrades`) stages and drives the same fixtures
pub(super) const NATIVE: &[u8] = br#"{"artifact_kind":"native-dependency","name":"libfixture"}"#;
const NATIVE2: &[u8] = br#"{"artifact_kind":"native-dependency","name":"libother"}"#;
pub(super) const SU_KEY: &str = "ik_service_upgrade_plan_01";
pub(super) const START_KEY: &str = "ik_service_upgrade_start_1";

pub(super) fn native() -> ArtifactDigest {
    ArtifactDigest(sha256(NATIVE))
}

pub(super) fn plan_body(kind: &str, digest: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "artifact_kind": kind,
        "staged_artifact_digest": digest,
    }))
    .unwrap()
}

fn key_header(key: Option<&str>) -> String {
    key.map_or_else(String::new, |k| format!("idempotency-key: {k}\r\n"))
}

/// `POST /v1/system/service-upgrades`.
pub(super) fn plan(
    h: &Arc<ClaimHost>,
    token: Option<&str>,
    key: &str,
    body: &[u8],
) -> (u16, String, String) {
    ask(
        h,
        request(
            "POST",
            SERVICE_UPGRADES_PATH,
            token,
            &key_header(Some(key)),
            body,
        ),
    )
}

/// `POST /v1/system/service-upgrades/{id}/start` with no body.
pub(super) fn start(
    h: &Arc<ClaimHost>,
    token: Option<&str>,
    key: &str,
    id: &str,
) -> (u16, String, String) {
    ask(
        h,
        request(
            "POST",
            &format!("{SERVICE_UPGRADES_PATH}/{id}/start"),
            token,
            &key_header(Some(key)),
            b"",
        ),
    )
}

/// `GET /v1/system/service-upgrades/{id}`.
pub(super) fn show(h: &Arc<ClaimHost>, token: Option<&str>, id: &str) -> (u16, String, String) {
    ask(
        h,
        request(
            "GET",
            &format!("{SERVICE_UPGRADES_PATH}/{id}"),
            token,
            "",
            b"",
        ),
    )
}

/// The view once it has left `installing` (or after 10 s, whatever it is then).
pub(super) fn settled_upgrade(h: &Arc<ClaimHost>, token: &str, id: &str) -> serde_json::Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let (s, _, b) = show(h, Some(token), id);
        assert_eq!(s, 200, "{b}");
        let v = json(&b);
        if v["state"] != "installing" || std::time::Instant::now() >= deadline {
            return v;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The journal's service-upgrade `0x0040` records with their seqs, in order.
pub(super) fn su_ops(h: &Arc<ClaimHost>) -> Vec<(u64, OperationRecord)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == mop::RECORD_TYPE)
        .map(|f| {
            (
                f.seq,
                mop::decode_operation_record(&f.payload, f.payload_version).unwrap(),
            )
        })
        .filter(|(_, r)| r.kind == OperationKind::ServiceUpgrade)
        .collect()
}

/// One `dep.upgrade.*` audit record: (kind, action, target resource kind, operation ID, to_digest).
type SuAudit = (u32, u32, String, Vec<u8>, Vec<u8>);

/// The `dep.upgrade.*` audit records, in order.
fn su_audits(h: &Arc<ClaimHost>) -> Vec<SuAudit> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            let to = match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::DepUpgradePlanned(d)) => d.to_digest.clone(),
                Some(Details::DepUpgradeStarted(d)) => {
                    assert!(!d.drain_required, "a native dependency drains nothing");
                    d.to_digest.clone()
                }
                _ => return None,
            };
            let target = e.target.as_ref().unwrap();
            Some((
                e.kind_code,
                e.action,
                target.resource_kind.clone(),
                e.operation_id.clone(),
                to,
            ))
        })
        .collect()
}

/// The upgrade ID of a plan's 201 body.
pub(super) fn upgrade_id(body: &str) -> String {
    json(body)["upgrade_id"].as_str().unwrap().to_owned()
}

/// The stored records of the upgrade `id`'s operation, by rev.
pub(super) fn revs(h: &Arc<ClaimHost>, id: &str) -> Vec<(u64, OperationState)> {
    let id = OperationId::parse_text(id).unwrap();
    su_ops(h)
        .into_iter()
        .filter(|(_, r)| r.operation_id == id)
        .map(|(_, r)| (r.rev, r.state))
        .collect()
}

/// SEAM-19 §3.19 joint ruling (12 November 2026), ALLOW end to end: a staged, verified native dependency is planned
/// (201, `planned`, nothing asked of the helper), started (202, `installing`) and settles `installed` with the
/// release's name, release ID, digest and its `releases/native-deps/<name>/<release_id>` path, never `activated`.
/// The journal holds the operation's three revs (queued, running, succeeded); the helper took exactly one request,
/// `InstallRelease` of the digest, bound to the `running` record's seq and the plan's epoch; the audit holds
/// `dep.upgrade.planned` (action 85) and `dep.upgrade.started` (action 86) on the `service_upgrade` target and no
/// outcome record (the outcome is unaudited, like a core upgrade's completion).
#[test]
fn a_native_dependency_plans_starts_and_reaches_installed() {
    let d = tmp("su-installed");
    stage_releases(&d.0, &[(ArtifactKind::NativeDependency, NATIVE, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let digest = native().to_string();
    let (s, head, b) = plan(
        &h,
        Some(&admin),
        SU_KEY,
        &plan_body("native-dependency", &digest),
    );
    assert_eq!(s, 201, "{b}");
    assert!(head.contains("etag: \"r1\""), "{head}");
    let v = json(&b);
    let id = upgrade_id(&b);
    assert_eq!(v["state"], "planned", "{v}");
    assert_eq!(v["kind"], "service_upgrade");
    assert_eq!(v["request"]["artifact_kind"], "native-dependency");
    assert_eq!(v["release"]["name"], "nv-stx-fixture");
    assert_eq!(v["release"]["release_id"], "fixture-1.0.0");
    assert_eq!(v["release"]["artifact_digest"], digest.as_str());
    assert!(v.get("installed_path").is_none(), "{v}");
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        helper.verbs().is_empty(),
        "a plan asks nothing of the helper"
    );
    let (s, head, b) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!(s, 202, "{b}");
    assert!(head.contains("etag: \"r2\""), "{head}");
    assert_eq!(json(&b)["state"], "installing", "{b}");
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "installed", "{v}");
    assert_eq!(v["lifecycle_state"], "installed");
    assert_eq!(
        v["installed_path"],
        "/var/lib/nv-stx/releases/native-deps/nv-stx-fixture/fixture-1.0.0"
    );
    assert!(v.get("failure").is_none(), "{v}");
    assert!(!v.to_string().contains("activ"), "never activated: {v}");
    // the journal: three revs of one operation, its target the staged artifact
    assert_eq!(
        revs(&h, &id),
        vec![
            (1, OperationState::Queued),
            (2, OperationState::Running),
            (3, OperationState::Succeeded)
        ]
    );
    let ops = su_ops(&h);
    assert_eq!(ops[0].1.target, format!("{STAGED_PATH}/{digest}"));
    let running_seq = ops.iter().find(|(_, r)| r.rev == 2).unwrap().0;
    // the helper: one InstallRelease of the digest, bound to the running record and the plan's epoch
    let seen = helper.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        seen[0].action,
        HelperAction::InstallRelease { artifact: native() }
    );
    assert_eq!(seen[0].journal_seq, running_seq);
    assert_eq!(
        seen[0].expected_development_epoch,
        ops[0].1.development_epoch
    );
    // the audit: the plan's and the start's, nothing for the outcome
    let up = OperationId::parse_text(&id).unwrap().as_bytes().to_vec();
    assert_eq!(
        su_audits(&h),
        vec![
            (
                kinds::DEP_UPGRADE_PLANNED,
                85,
                "service_upgrade".to_owned(),
                up.clone(),
                native().0.to_vec()
            ),
            (
                kinds::DEP_UPGRADE_STARTED,
                86,
                "service_upgrade".to_owned(),
                up,
                native().0.to_vec()
            ),
        ]
    );
    // the registry rows' audit_code is the action, never a second copy
    for (op, action) in [
        ("system.service_upgrades.create", 85),
        ("system.service_upgrades.start", 86),
    ] {
        let row = nv_stx_mgmt_api::ROUTES
            .iter()
            .find(|r| r.operation.0 == op)
            .unwrap();
        assert_eq!(row.audit_code.map(u32::from), Some(action), "{op}");
    }
    // a started upgrade is not started again; an unknown ID is the concealed 404
    let (s, _, b) = start(&h, Some(&admin), "ik_service_upgrade_start_2", &id);
    assert_eq!(detail(&b), "ERR_FAILED_PREREQUISITE", "{s} {b}");
    let (s, _, b) = show(&h, Some(&admin), "op_00000000000000000000000001");
    assert_eq!(s, 404, "{b}");
    assert_eq!(helper.verbs(), vec!["install_release"]);
}

/// SEAM-14 INV-AUZ-13 (the rows' `node.admin`). DENY: without a session the plan, the start and the view are 401; the
/// claim's restricted session (no unrestricted `node.admin`) is 403 `AUZ_DENIED`; neither journals or queues
/// anything. ALLOW: the administrator's session plans (201), starts (202) and reads (200).
#[test]
fn the_service_upgrade_routes_need_an_unrestricted_node_admin() {
    let d = tmp("su-authz");
    stage_releases(&d.0, &[(ArtifactKind::NativeDependency, NATIVE, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, executes);
    let (restricted, admin) = tokens(&h);
    let body = plan_body("native-dependency", &native().to_string());
    let id = "op_00000000000000000000000001";
    let before = journal_frames(&h).len();
    for (who, token, status, code) in [
        ("no session", None, 401, "AUZ_TOKEN_INVALID"),
        ("restricted", Some(restricted.as_str()), 403, "AUZ_DENIED"),
    ] {
        for (route, (s, _, b)) in [
            ("plan", plan(&h, token, SU_KEY, &body)),
            ("start", start(&h, token, START_KEY, id)),
            ("view", show(&h, token, id)),
        ] {
            assert_eq!(
                (s, detail(&b)),
                (status, code.to_owned()),
                "{who} {route}: {b}"
            );
        }
    }
    assert_eq!(
        journal_frames(&h).len(),
        before,
        "a refusal journals nothing"
    );
    assert_eq!(queued(&d.0), 0);
    let (s, _, b) = plan(&h, Some(&admin), SU_KEY, &body);
    assert_eq!(s, 201, "{b}");
    let id = upgrade_id(&b);
    let (s, _, b) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!(s, 202, "{b}");
    assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "installed");
}

/// SEAM-17 §3.12 and the joint ruling. DENY, each journalling and queueing nothing: `core`, `provider` and `plugin`
/// are 422 `validation_failed` (`MGT_FIELD_INVALID` on `artifact_kind`: they have their own routes); the other service
/// kinds but data-service (`kms-service`, `management-service`, `third-party-runtime`, `profile`) are 501
/// `unsupported_feature` (`ERR_UNSUPPORTED` on `artifact_kind`); a retired or unknown kind is 422 on `artifact_kind`;
/// `native-dependency` naming a staged provider, and `data-service` (served since storage admission PR2,
/// `super::storage_admission`) naming a staged native dependency, are 422 on `staged_artifact_digest`. PRESERVE: the
/// native dependency is then planned.
#[test]
fn other_kinds_are_refused_and_nothing_is_journalled() {
    let d = tmp("su-kinds");
    stage_releases(
        &d.0,
        &[
            (ArtifactKind::NativeDependency, NATIVE, "1.0.0"),
            (ArtifactKind::Provider, PROVIDER_MANIFEST, "1.0.0"),
        ],
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let before = journal_frames(&h).len();
    let digest = native().to_string();
    let mut cases: Vec<(String, String, u16, &str, &str)> = Vec::new();
    for k in ["core", "provider", "plugin"] {
        cases.push((
            k.to_owned(),
            digest.clone(),
            422,
            "MGT_FIELD_INVALID",
            "artifact_kind",
        ));
    }
    for k in ["kms-service", "management-service", "profile"] {
        cases.push((
            k.to_owned(),
            digest.clone(),
            501,
            "ERR_UNSUPPORTED",
            "artifact_kind",
        ));
    }
    for k in ["debug-tool", "native_dependency"] {
        cases.push((
            k.to_owned(),
            digest.clone(),
            422,
            "MGT_FIELD_INVALID",
            "artifact_kind",
        ));
    }
    cases.push((
        "native-dependency".to_owned(),
        provider().to_string(),
        422,
        "MGT_FIELD_INVALID",
        "staged_artifact_digest",
    ));
    cases.push((
        "data-service".to_owned(),
        digest.clone(),
        422,
        "MGT_FIELD_INVALID",
        "staged_artifact_digest",
    ));
    // OQ-D0-17 (B) slice 1: third-party-runtime passes the kind check to its gate, whose first step is the member read
    // from the release's units[]; a native dependency's manifest names none, so the digest is refused
    cases.push((
        "third-party-runtime".to_owned(),
        digest.clone(),
        422,
        "MGT_FIELD_INVALID",
        "staged_artifact_digest",
    ));
    for (n, (kind, digest, status, code, field)) in cases.iter().enumerate() {
        let (s, _, b) = plan(
            &h,
            Some(&admin),
            &format!("ik_service_kind_{n:010}"),
            &plan_body(kind, digest),
        );
        let p = json(&b);
        assert_eq!(
            (s, p["detail_code"].as_str()),
            (*status, Some(*code)),
            "{kind}: {b}"
        );
        assert_eq!(p["field_errors"][0]["field_id"], *field, "{kind}: {b}");
    }
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(queued(&d.0), 0, "nothing queued");
    let (s, _, b) = plan(
        &h,
        Some(&admin),
        SU_KEY,
        &plan_body("native-dependency", &digest),
    );
    assert_eq!(s, 201, "{b}");
}

/// Third-party-runtime releases of each member, and one naming both units (OQ-D0-17 (B) slice 1).
pub(super) const TIKV_RT: &[u8] =
    br#"{"artifact_kind":"third-party-runtime","name":"tikv","units":[{"unit":"nv-stx-tikv.service"}]}"#;
pub(super) const PD_RT: &[u8] =
    br#"{"artifact_kind":"third-party-runtime","name":"pd","units":[{"unit":"nv-stx-pd.service"}]}"#;
const BOTH_RT: &[u8] = br#"{"artifact_kind":"third-party-runtime","name":"meta","units":[{"unit":"nv-stx-pd.service"},{"unit":"nv-stx-tikv.service"}]}"#;

/// A CP-019 broker double for the roll gate: answers every call with the encoded answer set last.
struct GateBroker(Mutex<Vec<u8>>);

impl crate::mgmt::search::BrokerClient for GateBroker {
    fn call(&self, _: &[u8]) -> Result<Vec<u8>, crate::mgmt::search::BrokerUnavailable> {
        Ok(self.0.lock().unwrap().clone())
    }
}

/// A meta-health view of `hosts.len()` PD members and TiKV stores, one of each per host, all healthy and Up.
pub(super) fn gate_view(hosts: &[&str], max_replicas: u64) -> Vec<u8> {
    use nv_stx_metadata::broker::{BrokerAnswer, MetaHealth, PdMember, TikvStore, encode_answer};
    encode_answer(&BrokerAnswer::Health(MetaHealth {
        members: hosts
            .iter()
            .enumerate()
            .map(|(i, h)| PdMember {
                name: format!("pd-{i}"),
                client_urls: vec![format!("https://{h}:2379")],
                healthy: true,
            })
            .collect(),
        stores: hosts
            .iter()
            .enumerate()
            .map(|(i, h)| TikvStore {
                id: i as u64 + 1,
                address: format!("{h}:20160"),
                up: true,
            })
            .collect(),
        max_replicas,
        down_peer_regions: 0,
        miss_peer_regions: 0,
    }))
    .unwrap()
}

/// OQ-D0-17 (B) slice 1, SEAM-19 §3.19 step (2). DENY: with no CP-019 broker attached (the test host attaches none,
/// as a node with no storage has no socket), planning a staged third-party-runtime TiKV or PD release is 409
/// `DEP_ROLL_QUORUM_UNSAFE` (unknown counts as unsafe); a release naming both member units is 422 on
/// `staged_artifact_digest`; a TiKV release planned under another kind is 422 too. With the broker attached, the 1+1
/// view (both members on this host's loopback) is 409 `DEP_ROLL_QUORUM_UNSAFE`. The journal (every frame, so no
/// `0x0040`, `0x0042` or audit record) and the helper queue are unchanged. ALLOW (slice 3): a quorum-safe 3+3 view (one
/// member on loopback, two on TEST-NET-1) plans (201), asking nothing of the helper. PRESERVE: a native dependency on
/// the same host still plans (201).
#[test]
fn a_third_party_runtime_plan_with_no_readable_quorum_is_refused_and_nothing_is_journalled() {
    let d = tmp("su-tpr");
    stage_releases(
        &d.0,
        &[
            (ArtifactKind::ThirdPartyRuntime, TIKV_RT, "8.5.8"),
            (ArtifactKind::ThirdPartyRuntime, PD_RT, "8.5.8"),
            (ArtifactKind::ThirdPartyRuntime, BOTH_RT, "8.5.8"),
            (ArtifactKind::NativeDependency, NATIVE, "1.0.0"),
        ],
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let before = journal_frames(&h).len();
    let dg = |m: &[u8]| ArtifactDigest(sha256(m)).to_string();
    for (n, m) in [TIKV_RT, PD_RT].into_iter().enumerate() {
        let (s, _, b) = plan(
            &h,
            Some(&admin),
            &format!("ik_tpr_quorum_{n:010}"),
            &plan_body("third-party-runtime", &dg(m)),
        );
        assert_eq!(
            (s, detail(&b)),
            (409, "DEP_ROLL_QUORUM_UNSAFE".to_owned()),
            "{n}: {b}"
        );
    }
    for (n, (kind, m)) in [
        ("third-party-runtime", BOTH_RT),
        ("native-dependency", TIKV_RT),
    ]
    .into_iter()
    .enumerate()
    {
        let (s, _, b) = plan(
            &h,
            Some(&admin),
            &format!("ik_tpr_refused_{n:09}"),
            &plan_body(kind, &dg(m)),
        );
        let p = json(&b);
        assert_eq!(
            (s, p["detail_code"].as_str()),
            (422, Some("MGT_FIELD_INVALID")),
            "{kind}: {b}"
        );
        assert_eq!(
            p["field_errors"][0]["field_id"], "staged_artifact_digest",
            "{kind}: {b}"
        );
    }
    let gate = Arc::new(GateBroker(Mutex::new(gate_view(&["127.0.0.1"], 1))));
    h.packages.as_ref().unwrap().set_broker(gate.clone());
    for (n, m) in [TIKV_RT, PD_RT].into_iter().enumerate() {
        let (s, _, b) = plan(
            &h,
            Some(&admin),
            &format!("ik_tpr_oneone_{n:010}"),
            &plan_body("third-party-runtime", &dg(m)),
        );
        assert_eq!(
            (s, detail(&b)),
            (409, "DEP_ROLL_QUORUM_UNSAFE".to_owned()),
            "1+1 {n}: {b}"
        );
    }
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert!(su_ops(&h).is_empty(), "no service-upgrade operation");
    assert_eq!(queued(&d.0), 0, "nothing queued for the helper");
    // OQ-D0-17 (B) slice 3: the quorum-safe 3+3 view now plans (201), and the plan asks nothing of the helper
    *gate.0.lock().unwrap() = gate_view(&["127.0.0.1", "192.0.2.2", "192.0.2.3"], 3);
    for (n, m) in [TIKV_RT, PD_RT].into_iter().enumerate() {
        let (s, _, b) = plan(
            &h,
            Some(&admin),
            &format!("ik_tpr_threes_{n:010}"),
            &plan_body("third-party-runtime", &dg(m)),
        );
        assert_eq!(s, 201, "3+3 {n}: {b}");
        assert_eq!(json(&b)["state"], "planned", "3+3 {n}: {b}");
    }
    assert_eq!(su_ops(&h).len(), 2, "two planned operations");
    assert_eq!(queued(&d.0), 0, "nothing queued for the helper");
    let (s, _, b) = plan(
        &h,
        Some(&admin),
        SU_KEY,
        &plan_body("native-dependency", &native().to_string()),
    );
    assert_eq!(s, 201, "{b}");
}

/// A CP-019 broker double for the roll (OQ-D0-17 (B) slice 3): the meta-health read answers the view set last; the
/// member-roll call executes on a fake PD (store 1's evict-leader scheduler and leader count) and every call is recorded.
struct RollBroker {
    view: Mutex<Vec<u8>>,
    evicting: Mutex<bool>,
    /// The resume call does not answer (the broker or PD failing at that moment).
    fail_resume: Mutex<bool>,
    calls: Mutex<Vec<nv_stx_metadata::broker::MetaRollRequest>>,
}

impl RollBroker {
    fn new(view: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            view: Mutex::new(view),
            evicting: Mutex::new(false),
            fail_resume: Mutex::new(false),
            calls: Mutex::new(Vec::new()),
        })
    }

    fn actions(&self) -> Vec<nv_stx_metadata::broker::RollAction> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.action)
            .collect()
    }
}

impl crate::mgmt::search::BrokerClient for RollBroker {
    fn call(&self, body: &[u8]) -> Result<Vec<u8>, crate::mgmt::search::BrokerUnavailable> {
        use nv_stx_metadata::broker::{
            BrokerAnswer, BrokerCall, RollAction, RollMember, RollState, decode_call, encode_answer,
        };
        match decode_call(body).unwrap() {
            BrokerCall::MetaHealth(_) => Ok(self.view.lock().unwrap().clone()),
            BrokerCall::MetaRoll(r) => {
                assert_eq!(
                    r.member,
                    RollMember::Store(1),
                    "the local store, by PD's ID"
                );
                if r.action == RollAction::Resume && *self.fail_resume.lock().unwrap() {
                    self.calls.lock().unwrap().push(r);
                    return Err(crate::mgmt::search::BrokerUnavailable);
                }
                let mut e = self.evicting.lock().unwrap();
                match r.action {
                    RollAction::Drain => *e = true,
                    RollAction::Resume => *e = false,
                    RollAction::Read | RollAction::Hold => {}
                }
                let state = RollState {
                    evicting: *e,
                    leader_count: if *e { 0 } else { 5 },
                    pd_leader: "pd-1".into(),
                    // a fresh start mark on every read: the double's store has always started again since
                    store_started: format!("t{}", self.calls.lock().unwrap().len()),
                    // the double's cluster has no other roll: every hold takes the lease
                    lease_held: r.action == RollAction::Hold,
                    other_rolls: 0,
                };
                self.calls.lock().unwrap().push(r);
                Ok(encode_answer(&BrokerAnswer::Roll(state)).unwrap())
            }
            BrokerCall::Scoped(_) => panic!("the roll makes no scoped call"),
        }
    }
}

/// The `RoleActivation` records of the TiKV member in the journal: (generation, state).
fn tikv_activations(
    h: &Arc<ClaimHost>,
) -> Vec<(u64, nv_stx_config::role_activation::ActivationState)> {
    use nv_stx_config::role_activation as ra;
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == ra::RECORD_TYPE)
        .map(|f| ra::decode(&f.payload, f.payload_version).unwrap())
        .filter(|r| r.role == ServiceRole::MetadataTikv)
        .map(|r| (r.generation.get(), r.state))
        .collect()
}

/// OQ-D0-17 (B) slice 3, ALLOW through the route: a quorum-safe 3+3 view (this host's store on loopback) plans and
/// starts a TiKV member roll that ends `activated`. Independent checks: the helper took exactly `InstallRelease`,
/// `ActivateGeneration` of role metadata-tikv, the member's budget `InstallUnit` (SEAM-19 §3.8's starting values, as
/// no preset names the unit) and a `UnitControl` restart with a fresh token, bound in that order to the `running`
/// record, the `activating` record and (both) the `active` record; the journal holds `activating` then `active` of
/// generation 1; the broker saw the drain before the resume, and the store's scheduler is removed at the end.
#[test]
fn a_third_party_runtime_roll_drains_activates_restarts_and_resumes() {
    use nv_stx_config::role_activation::ActivationState;
    use nv_stx_metadata::broker::RollAction;
    let d = tmp("su-tpr-roll");
    stage_releases(&d.0, &[(ArtifactKind::ThirdPartyRuntime, TIKV_RT, "8.5.8")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let broker = RollBroker::new(gate_view(&["127.0.0.1", "192.0.2.2", "192.0.2.3"], 3));
    h.packages.as_ref().unwrap().set_broker(broker.clone());
    let digest = ArtifactDigest(sha256(TIKV_RT));
    let (s, _, b) = plan(
        &h,
        Some(&admin),
        SU_KEY,
        &plan_body("third-party-runtime", &digest.to_string()),
    );
    assert_eq!(s, 201, "{b}");
    let id = upgrade_id(&b);
    let (s, _, b) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!(s, 202, "{b}");
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "activated", "{v}");
    let seen = helper.seen.lock().unwrap().clone();
    let verbs: Vec<_> = seen.iter().map(|r| r.action.verb()).collect();
    assert_eq!(
        verbs,
        [
            "install_release",
            "activate_generation",
            "install_unit",
            "unit_control"
        ]
    );
    assert_eq!(
        tikv_activations(&h),
        [
            (1, ActivationState::Activating),
            (1, ActivationState::Active)
        ]
    );
    let ra: Vec<u64> = journal_frames(&h)
        .iter()
        .filter(|f| f.record_type == nv_stx_config::role_activation::RECORD_TYPE)
        .map(|f| f.seq)
        .collect();
    let running = su_ops(&h).iter().find(|(_, r)| r.rev == 2).unwrap().0;
    assert_eq!(seen[0].journal_seq, running);
    assert_eq!(
        seen[1].journal_seq, ra[0],
        "ActivateGeneration under the boundary"
    );
    assert_eq!(seen[2].journal_seq, ra[1]);
    assert_eq!(
        seen[3].journal_seq, ra[1],
        "the restart under the active record"
    );
    assert!(matches!(
        &seen[1].action,
        HelperAction::ActivateGeneration { target: nv_stx_config::helper::ActivationTarget::Role(ServiceRole::MetadataTikv), artifact, generation: 0 } if *artifact == digest
    ));
    match &seen[2].action {
        HelperAction::InstallUnit { unit, dropin } => {
            assert_eq!(unit.as_str(), "nv-stx-tikv.service");
            assert_eq!(
                Some(dropin),
                nv_stx_config::preset::meta_role_default("nv-stx-tikv.service").as_ref()
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        &seen[3].action,
        HelperAction::UnitControl { unit, op: nv_stx_config::helper::UnitOp::Restart, instance_token: Some(_), .. }
            if unit.as_str() == "nv-stx-tikv.service"
    ));
    let actions = broker.actions();
    let drain = actions
        .iter()
        .position(|a| *a == RollAction::Drain)
        .unwrap();
    assert_eq!(actions.last(), Some(&RollAction::Resume), "{actions:?}");
    assert!(drain < actions.len() - 1);
    assert!(
        !*broker.evicting.lock().unwrap(),
        "the scheduler is removed"
    );
}

/// OQ-D0-17 (B) slice 3, the gate again at start (SEAM-19 §3.19 step (2)). DENY: planned on a quorum-safe view, but
/// by the start a store is down (PD's view now a 1+1 cluster): the roll's own gate refuses immediately before the
/// drain. Nothing is drained, journalled at the boundary, activated, stopped or restarted (the helper took only the
/// inert `InstallRelease`; no `RoleActivation` record), and the upgrade ends `failed` `DEP_ROLL_QUORUM_UNSAFE`.
#[test]
fn a_third_party_runtime_start_whose_gate_fails_now_stops_nothing() {
    use nv_stx_metadata::broker::RollAction;
    let d = tmp("su-tpr-deny");
    stage_releases(&d.0, &[(ArtifactKind::ThirdPartyRuntime, TIKV_RT, "8.5.8")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let broker = RollBroker::new(gate_view(&["127.0.0.1", "192.0.2.2", "192.0.2.3"], 3));
    h.packages.as_ref().unwrap().set_broker(broker.clone());
    let digest = ArtifactDigest(sha256(TIKV_RT)).to_string();
    let (s, _, b) = plan(
        &h,
        Some(&admin),
        SU_KEY,
        &plan_body("third-party-runtime", &digest),
    );
    assert_eq!(s, 201, "{b}");
    let id = upgrade_id(&b);
    *broker.view.lock().unwrap() = gate_view(&["127.0.0.1"], 1);
    let (s, _, b) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!(s, 202, "{b}");
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "failed", "{v}");
    assert_eq!(v["failure"]["detail_code"], "DEP_ROLL_QUORUM_UNSAFE", "{v}");
    assert_eq!(helper.verbs(), ["install_release"]);
    assert!(tikv_activations(&h).is_empty());
    assert!(
        !broker.actions().contains(&RollAction::Drain),
        "{:?}",
        broker.actions()
    );
    assert!(!*broker.evicting.lock().unwrap());
}

/// Executes the inert `InstallRelease`; refuses the activation (after the drain).
fn refuses_activation(r: &HelperRequest) -> (Outcome, Option<&'static str>) {
    match r.action {
        HelperAction::InstallRelease { .. } => (Outcome::Executed, None),
        _ => (Outcome::Refused, Some("DEP_ARTIFACT_DIGEST_MISMATCH")),
    }
}

/// #3375 review M1 (Rob's q134: no operator step), ALLOW: a TiKV roll is drained, its activation refused, and its
/// abort's resume fails at the broker, so the upgrade ends `failed` `DEP_HELPER_REFUSED` with the store still under
/// PD's evict-leader scheduler (no start resumes a `failed` upgrade). Once the broker answers again, the agent's
/// reconcile reads the store and resumes it as that roll (holder = the upgrade's operation ID): the scheduler is gone.
/// A second look for the same failed roll makes no broker call.
#[test]
fn a_failed_roll_whose_resume_failed_is_reconciled_by_itself() {
    use nv_stx_metadata::broker::RollAction;
    let d = tmp("su-tpr-reconcile");
    stage_releases(&d.0, &[(ArtifactKind::ThirdPartyRuntime, TIKV_RT, "8.5.8")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, refuses_activation);
    let (_, admin) = tokens(&h);
    let broker = RollBroker::new(gate_view(&["127.0.0.1", "192.0.2.2", "192.0.2.3"], 3));
    *broker.fail_resume.lock().unwrap() = true;
    let p = h.packages.as_ref().unwrap();
    p.set_broker(broker.clone());
    let id = plan_tpr(&h, &admin, SU_KEY, TIKV_RT);
    let (s, _, b) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!(s, 202, "{b}");
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "failed", "{v}");
    assert_eq!(v["failure"]["detail_code"], "DEP_HELPER_REFUSED", "{v}");
    assert!(
        *broker.evicting.lock().unwrap(),
        "the failed resume left the scheduler"
    );
    // the broker answers again: the reconcile removes it, as the failed roll
    *broker.fail_resume.lock().unwrap() = false;
    let before = broker.actions().len();
    let clear = crate::mgmt::package::meta_roll::reconcile_left_scheduler(p, None);
    assert_eq!(clear.map(|c| c.to_text()), Some(id.clone()));
    assert!(
        !*broker.evicting.lock().unwrap(),
        "the scheduler is removed"
    );
    assert_eq!(
        broker.actions()[before..],
        [RollAction::Read, RollAction::Resume]
    );
    let op = OperationId::parse_text(&id).unwrap();
    assert_eq!(
        broker.calls.lock().unwrap().last().unwrap().holder,
        *op.as_bytes()
    );
    // the same failed roll, known clear: no broker call
    let n = broker.actions().len();
    assert_eq!(
        crate::mgmt::package::meta_roll::reconcile_left_scheduler(p, clear),
        clear
    );
    assert_eq!(broker.actions().len(), n);
}

/// #3375 review M1, DENY: the reconcile never resumes a store while a third-party-runtime upgrade is unsettled (started,
/// its helper never answered: `awaiting_reconciliation`, whose own resume settles the store), nor when no roll of this
/// node ever failed (a scheduler the agent did not leave): no broker call either time, and PD's scheduler stays.
#[test]
fn the_reconcile_leaves_an_unsettled_roll_and_a_scheduler_no_failed_roll_left() {
    let d = tmp("su-tpr-reconcile-deny");
    stage_releases(&d.0, &[(ArtifactKind::ThirdPartyRuntime, TIKV_RT, "8.5.8")]);
    // no helper: the upgrade's InstallRelease is never answered
    let h = install_host(&d.0, Duration::from_millis(300));
    let (_, admin) = tokens(&h);
    let broker = RollBroker::new(gate_view(&["127.0.0.1", "192.0.2.2", "192.0.2.3"], 3));
    *broker.evicting.lock().unwrap() = true;
    let p = h.packages.as_ref().unwrap();
    p.set_broker(broker.clone());
    // no upgrade at all
    assert_eq!(
        crate::mgmt::package::meta_roll::reconcile_left_scheduler(p, None),
        None
    );
    let id = plan_tpr(&h, &admin, SU_KEY, TIKV_RT);
    let (s, _, b) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!(s, 202, "{b}");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while revs(&h, &id).last().map(|r| r.1) != Some(OperationState::AwaitingReconciliation)
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        revs(&h, &id).last().map(|r| r.1),
        Some(OperationState::AwaitingReconciliation)
    );
    assert_eq!(
        crate::mgmt::package::meta_roll::reconcile_left_scheduler(p, None),
        None
    );
    assert!(broker.actions().is_empty(), "{:?}", broker.actions());
    assert!(*broker.evicting.lock().unwrap(), "PD's scheduler stays");
}

/// A second TiKV release of the same member (another staged artifact).
const TIKV_RT2: &[u8] =
    br#"{"artifact_kind":"third-party-runtime","name":"tikv-next","units":[{"unit":"nv-stx-tikv.service"}]}"#;

/// Plans one third-party-runtime upgrade of `rt` under `key`; its operation ID.
fn plan_tpr(h: &Arc<ClaimHost>, admin: &str, key: &str, rt: &[u8]) -> String {
    let digest = ArtifactDigest(sha256(rt)).to_string();
    let (s, _, b) = plan(
        h,
        Some(admin),
        key,
        &plan_body("third-party-runtime", &digest),
    );
    assert_eq!(s, 201, "{b}");
    upgrade_id(&b)
}

/// Pilot review HIGH-2 (a), one metadata member roll at a time on a node. DENY: a third-party-runtime upgrade is
/// unsettled (started, its helper never answered: `awaiting_reconciliation`), so the start of a second one is refused
/// `ERR_FAILED_PREREQUISITE` before anything is journalled or spawned: the second stays `queued` (one rev), nothing more
/// reaches the helper's queue and the broker sees no roll call of it.
#[test]
fn a_second_third_party_runtime_start_while_one_is_unsettled_is_refused_before_any_write() {
    let d = tmp("su-tpr-one");
    stage_releases(
        &d.0,
        &[
            (ArtifactKind::ThirdPartyRuntime, TIKV_RT, "8.5.8"),
            (ArtifactKind::ThirdPartyRuntime, TIKV_RT2, "8.5.9"),
        ],
    );
    // no helper: the first upgrade's InstallRelease is never answered
    let h = install_host(&d.0, Duration::from_millis(300));
    let (_, admin) = tokens(&h);
    let broker = RollBroker::new(gate_view(&["127.0.0.1", "192.0.2.2", "192.0.2.3"], 3));
    h.packages.as_ref().unwrap().set_broker(broker.clone());
    let first = plan_tpr(&h, &admin, SU_KEY, TIKV_RT);
    let second = plan_tpr(&h, &admin, "ik_service_upgrade_plan_02", TIKV_RT2);
    let (s, _, b) = start(&h, Some(&admin), START_KEY, &first);
    assert_eq!(s, 202, "{b}");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while revs(&h, &first).last().map(|r| r.1) != Some(OperationState::AwaitingReconciliation)
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        revs(&h, &first).last().map(|r| r.1),
        Some(OperationState::AwaitingReconciliation)
    );
    let (frames, helper_queue) = (journal_frames(&h).len(), queued(&d.0));
    let (s, _, b) = start(&h, Some(&admin), "ik_service_upgrade_start_2", &second);
    assert_ne!(s, 202, "{b}");
    assert_eq!(detail(&b), "ERR_FAILED_PREREQUISITE", "{s} {b}");
    assert_eq!(revs(&h, &second), vec![(1, OperationState::Queued)]);
    assert_eq!(journal_frames(&h).len(), frames, "nothing journalled");
    assert_eq!(queued(&d.0), helper_queue, "nothing asked of the helper");
    assert!(broker.actions().is_empty(), "{:?}", broker.actions());
}

/// Pilot review HIGH-2 (a). ALLOW: once the first third-party-runtime upgrade has ended (`failed`: the helper refused
/// its install), a second one's start is accepted and runs.
#[test]
fn a_third_party_runtime_start_after_the_first_ended_is_accepted() {
    let d = tmp("su-tpr-next");
    stage_releases(
        &d.0,
        &[
            (ArtifactKind::ThirdPartyRuntime, TIKV_RT, "8.5.8"),
            (ArtifactKind::ThirdPartyRuntime, TIKV_RT2, "8.5.9"),
        ],
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, refuses_with_mismatch);
    let (_, admin) = tokens(&h);
    let broker = RollBroker::new(gate_view(&["127.0.0.1", "192.0.2.2", "192.0.2.3"], 3));
    h.packages.as_ref().unwrap().set_broker(broker.clone());
    let first = plan_tpr(&h, &admin, SU_KEY, TIKV_RT);
    let second = plan_tpr(&h, &admin, "ik_service_upgrade_plan_02", TIKV_RT2);
    let (s, _, b) = start(&h, Some(&admin), START_KEY, &first);
    assert_eq!(s, 202, "{b}");
    assert_eq!(settled_upgrade(&h, &admin, &first)["state"], "failed");
    let (s, _, b) = start(&h, Some(&admin), "ik_service_upgrade_start_2", &second);
    assert_eq!(s, 202, "{b}");
    assert_eq!(revs(&h, &second)[1], (2, OperationState::Running));
    assert_eq!(settled_upgrade(&h, &admin, &second)["state"], "failed");
}

/// Journals one development-verified native dependency at development epoch 7 (the node stays in production at its
/// own epoch, so the record is not eligible: S1.8 ruling R2) and its staged tree.
fn stage_dev(d: &Path, manifest: &[u8]) {
    let h = host(d, card_facts());
    let p = h.packages.as_ref().unwrap();
    let rec = StagedArtifactRecord {
        artifact: sha256(manifest),
        kind: ArtifactKind::NativeDependency,
        name: "libdev".to_owned(),
        version: "1.0.0".to_owned(),
        mode: Mode::Development,
        development_epoch: Some(7),
        signature_status: SignatureCode::NotRequiredDevelopment,
        provenance_status: ProvenanceCode::Unverified,
        signers: Vec::new(),
        builder: None,
        trust_generation: 1,
        trust_timestamp_sequence: None,
        platform_match: vec![PlatformFact::Triple],
        verified_at_journal_seq: 1,
        verifier_version: VERIFIER_VERSION.to_owned(),
        staged_state: StagedState::Staged,
        upload_id: PackageUploadId::from_bytes([1; 16]).unwrap(),
        owner: PrincipalId::from_bytes([2; 16]).unwrap(),
        release_id: "dev-1.0.0".to_owned(),
        removal: None,
    };
    p.journal
        .lock()
        .unwrap()
        .append_batch(&[(
            staged_rec::RECORD_TYPE,
            staged_rec::PAYLOAD_VERSION,
            staged_rec::encode(&rec).unwrap(),
        )])
        .unwrap();
    let digest = ArtifactDigest(sha256(manifest));
    let staged_dir = d.join("packages/staged");
    fs::create_dir_all(staged_dir.join(digest.to_string())).unwrap();
    staged_manifest::write(&staged_dir, &digest, manifest, "t").unwrap();
}

/// SEAM-19 §3.19 step (1) and INV-DEP-14. DENY, each journalling nothing: a digest no staged record names, a malformed
/// digest (422 on `staged_artifact_digest`), a development-verified native dependency outside its epoch
/// (`DEP_DEV_ONLY_ARTIFACT`), a body with an extra member or none at all (`MGT_FIELD_INVALID`), and a plan without an
/// `Idempotency-Key` (400). PRESERVE: the production-verified native dependency is planned.
#[test]
fn an_unstaged_or_ineligible_digest_is_refused() {
    const DEV: &[u8] = br#"{"artifact_kind":"native-dependency","name":"libdev"}"#;
    let d = tmp("su-unstaged");
    stage_releases(&d.0, &[(ArtifactKind::NativeDependency, NATIVE, "1.0.0")]);
    stage_dev(&d.0, DEV);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let before = journal_frames(&h).len();
    let unknown = ArtifactDigest(sha256(b"never staged")).to_string();
    let dev = ArtifactDigest(sha256(DEV)).to_string();
    for (n, (body, code)) in [
        (
            plan_body("native-dependency", &unknown),
            "MGT_FIELD_INVALID",
        ),
        (
            plan_body("native-dependency", "sha256:XYZ"),
            "MGT_FIELD_INVALID",
        ),
        (
            plan_body("native-dependency", &dev),
            "DEP_DEV_ONLY_ARTIFACT",
        ),
        (
            serde_json::to_vec(&serde_json::json!({
                "artifact_kind": "native-dependency",
                "staged_artifact_digest": native().to_string(),
                "drain": {"mode": "not_required"},
            }))
            .unwrap(),
            "MGT_FIELD_INVALID",
        ),
        (b"{}".to_vec(), "MGT_FIELD_INVALID"),
    ]
    .into_iter()
    .enumerate()
    {
        let (s, _, b) = plan(
            &h,
            Some(&admin),
            &format!("ik_service_unstaged_{n:06}"),
            &body,
        );
        assert_eq!(detail(&b), code, "{n}: {s} {b}");
    }
    let (s, _, b) = ask(
        &h,
        request(
            "POST",
            SERVICE_UPGRADES_PATH,
            Some(&admin),
            "",
            &plan_body("native-dependency", &native().to_string()),
        ),
    );
    assert_eq!(s, 400, "no Idempotency-Key: {b}");
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    let (s, _, b) = plan(
        &h,
        Some(&admin),
        SU_KEY,
        &plan_body("native-dependency", &native().to_string()),
    );
    assert_eq!(s, 201, "{b}");
}

/// SEAM-17 INV-MGT-10, SEAM-20 §3.16. ALLOW: the same key and body replay the plan's 201 and the start's 202
/// (`Idempotent-Replayed`, the same body and entity tag), after the upgrade has moved on and after a restart (a new
/// host over the same journal: the `0x0042` records are the store); the replays journal nothing and ask the helper
/// nothing more. DENY: the plan's key with another body, and the start's key on the plan's route, are
/// `ERR_IDEMPOTENCY_KEY_REUSED`.
#[test]
fn a_replay_answers_again_after_a_restart_and_a_reused_key_conflicts() {
    let d = tmp("su-replay");
    stage_releases(
        &d.0,
        &[
            (ArtifactKind::NativeDependency, NATIVE, "1.0.0"),
            (ArtifactKind::NativeDependency, NATIVE2, "2.0.0"),
        ],
    );
    let body = plan_body("native-dependency", &native().to_string());
    let (plan_first, start_first, id) = {
        let h = install_host(&d.0, Duration::from_secs(10));
        let _helper = FakeHelper::start(&d.0, executes);
        let (_, admin) = tokens(&h);
        let (s, head, b) = plan(&h, Some(&admin), SU_KEY, &body);
        assert_eq!(s, 201, "{b}");
        assert!(!head.contains("idempotent-replayed"), "{head}");
        let id = upgrade_id(&b);
        let (s, _, b2) = start(&h, Some(&admin), START_KEY, &id);
        assert_eq!(s, 202, "{b2}");
        assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "installed");
        (b, b2, id)
    };
    // give the worker thread its last instant to drop its hold of the store
    std::thread::sleep(Duration::from_millis(200));
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let admin = login(&h);
    let before = journal_frames(&h).len();
    let (s, head, b) = plan(&h, Some(&admin), SU_KEY, &body);
    assert_eq!(
        (s, &b),
        (201, &plan_first),
        "the plan replays after a restart"
    );
    assert!(head.contains("idempotent-replayed: true"), "{head}");
    assert!(head.contains("etag: \"r1\""), "{head}");
    let (s, head, b) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!(
        (s, &b),
        (202, &start_first),
        "the start replays after a restart"
    );
    assert!(head.contains("idempotent-replayed: true"), "{head}");
    assert_eq!(
        journal_frames(&h).len(),
        before,
        "a replay journals nothing"
    );
    // DENY: the plan's key with another body; the start's key on another route
    let other = plan_body(
        "native-dependency",
        &ArtifactDigest(sha256(NATIVE2)).to_string(),
    );
    let (_, _, b) = plan(&h, Some(&admin), SU_KEY, &other);
    assert_eq!(detail(&b), "ERR_IDEMPOTENCY_KEY_REUSED", "{b}");
    let (_, _, b) = plan(&h, Some(&admin), START_KEY, &body);
    assert_eq!(detail(&b), "ERR_IDEMPOTENCY_KEY_REUSED", "{b}");
    assert_eq!(
        journal_frames(&h).len(),
        before,
        "a conflict journals nothing"
    );
    std::thread::sleep(Duration::from_millis(50));
    assert!(helper.verbs().is_empty(), "no second InstallRelease");
}

/// SEAM-17 INV-MGT-21 (owner ruling of 13 November 2026: a service upgrade is a plugin/provider change, MVP §20
/// "Plugin changes"). ALLOW: the plan's 201 and the start's 202 each carry exactly one warning, equal to the
/// plugin-installation routes' own `plugin_change_warning()` (code `plugin_change_compatibility`, the MVP §20 L1456 text
/// byte for byte, nothing to confirm) and pass the card's `ServiceUpgradeView::check_served`, and their replays are the
/// same bodies, warning included. DENY: the view (`GET`) is no change and has no `warnings` member, planned and
/// installed.
#[test]
fn the_plan_and_the_start_carry_the_plugin_change_warning_and_the_view_none() {
    let d = tmp("su-warning");
    stage_releases(&d.0, &[(ArtifactKind::NativeDependency, NATIVE, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let want =
        serde_json::to_value(vec![nv_stx_mgmt_api::installation::plugin_change_warning()]).unwrap();
    let carries_the_warning = |route: &str, b: &str| {
        let v = json(b);
        assert_eq!(v["warnings"], want, "{route}: {v}");
        assert_eq!(
            v["warnings"][0]["code"], PLUGIN_CHANGE_WARNING_CODE,
            "{route}"
        );
        // the text on the wire is the constant's bytes, once
        assert_eq!(
            b.matches(PLUGIN_CHANGE_WARNING_TEXT).count(),
            1,
            "{route}: {b}"
        );
        // the card's own rule on what it serves, the warning rule included
        let typed: ServiceUpgradeView = serde_json::from_str(b).unwrap();
        assert_eq!(typed.check_served(), Ok(()), "{route}: {b}");
    };
    let body = plan_body("native-dependency", &native().to_string());
    let (s, _, planned) = plan(&h, Some(&admin), SU_KEY, &body);
    assert_eq!(s, 201, "{planned}");
    carries_the_warning("plan", &planned);
    let id = upgrade_id(&planned);
    let (s, _, b) = show(&h, Some(&admin), &id);
    assert_eq!(s, 200, "{b}");
    assert_eq!(json(&b)["state"], "planned");
    assert!(json(&b).get("warnings").is_none(), "the view: {b}");
    assert!(!b.contains(PLUGIN_CHANGE_WARNING_TEXT), "{b}");
    let (s, _, started) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!(s, 202, "{started}");
    carries_the_warning("start", &started);
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "installed", "{v}");
    assert!(v.get("warnings").is_none(), "the view: {v}");
    // the replays: the first answers, warning and all
    let (s, head, again) = plan(&h, Some(&admin), SU_KEY, &body);
    assert_eq!((s, &again), (201, &planned));
    assert!(head.contains("idempotent-replayed: true"), "{head}");
    let (s, head, again) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!((s, &again), (202, &started));
    assert!(head.contains("idempotent-replayed: true"), "{head}");
}

fn refuses_with_mismatch(_: &HelperRequest) -> (Outcome, Option<&'static str>) {
    (Outcome::Refused, Some("DEP_ARTIFACT_DIGEST_MISMATCH"))
}

/// The `DELETE …/staged/{digest}` of `digest` with the admin `token` and `key`: (status, body).
fn remove_staged(
    h: &Arc<ClaimHost>,
    token: &str,
    key: &str,
    digest: &ArtifactDigest,
) -> (u16, String) {
    let (s, _, b) = ask(
        h,
        request(
            "DELETE",
            &format!("{STAGED_PATH}/{digest}"),
            Some(token),
            &key_header(Some(key)),
            b"",
        ),
    );
    (s, b)
}

/// The helper's refusal is the upgrade's failure, and the staged-removal pin follows the state. ALLOW: a refused
/// `InstallRelease` journals `failed` with the helper's registered code, which the view's `failure` names (no
/// installed path); the failed upgrade's artifact can then be removed (204). DENY: a planned upgrade's artifact and an
/// installed upgrade's artifact are 409 `EXT_PACKAGE_REFERENCED` and stay staged.
#[test]
fn a_helper_refusal_fails_the_upgrade_and_only_a_failed_one_releases_its_artifact() {
    let d = tmp("su-refused");
    stage_releases(
        &d.0,
        &[
            (ArtifactKind::NativeDependency, NATIVE, "1.0.0"),
            (ArtifactKind::NativeDependency, NATIVE2, "2.0.0"),
        ],
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let native2 = ArtifactDigest(sha256(NATIVE2));
    // a planned upgrade pins its artifact
    let (s, _, b) = plan(
        &h,
        Some(&admin),
        "ik_service_refused_plan2",
        &plan_body("native-dependency", &native2.to_string()),
    );
    assert_eq!(s, 201, "{b}");
    let (s, b) = remove_staged(&h, &admin, "ik_service_refused_rm_02", &native2);
    assert_eq!(s, 409, "a planned upgrade pins its artifact: {b}");
    assert_eq!(detail(&b), "EXT_PACKAGE_REFERENCED", "{b}");
    // the helper refuses the install
    {
        let _helper = FakeHelper::start(&d.0, refuses_with_mismatch);
        let (s, _, b) = plan(
            &h,
            Some(&admin),
            SU_KEY,
            &plan_body("native-dependency", &native().to_string()),
        );
        assert_eq!(s, 201, "{b}");
        let id = upgrade_id(&b);
        let (s, _, b) = start(&h, Some(&admin), START_KEY, &id);
        assert_eq!(s, 202, "{b}");
        let v = settled_upgrade(&h, &admin, &id);
        assert_eq!(v["state"], "failed", "{v}");
        assert_eq!(
            v["failure"]["detail_code"], "DEP_ARTIFACT_DIGEST_MISMATCH",
            "{v}"
        );
        assert!(v.get("installed_path").is_none(), "{v}");
        let last = su_ops(&h)
            .into_iter()
            .rev()
            .find(|(_, r)| r.operation_id.to_text() == id)
            .unwrap()
            .1;
        assert_eq!(
            (last.state, last.error_detail_code.as_deref()),
            (OperationState::Failed, Some("DEP_ARTIFACT_DIGEST_MISMATCH"))
        );
    }
    // ALLOW: a failed upgrade no longer pins its artifact
    let (s, b) = remove_staged(&h, &admin, "ik_service_refused_rm_01", &native());
    assert_eq!(s, 204, "{b}");
    // DENY: an installed upgrade pins it
    let _helper = FakeHelper::start(&d.0, executes);
    let (s, _, b) = start(&h, Some(&admin), "ik_service_refused_start2", &{
        su_ops(&h)
            .into_iter()
            .find(|(_, r)| r.target.ends_with(&native2.to_string()))
            .unwrap()
            .1
            .operation_id
            .to_text()
    });
    assert_eq!(s, 202, "{b}");
    let id2 = upgrade_id(&b);
    assert_eq!(settled_upgrade(&h, &admin, &id2)["state"], "installed");
    let (s, b) = remove_staged(&h, &admin, "ik_service_refused_rm_03", &native2);
    assert_eq!(s, 409, "an installed upgrade pins its artifact: {b}");
    assert_eq!(detail(&b), "EXT_PACKAGE_REFERENCED", "{b}");
    assert!(
        staged(&d.0).contains(&native2.to_string()),
        "the installed dependency's artifact stays staged"
    );
}

/// The pilot review's HIGH: a restart never installs a planned upgrade that was not started. DENY: after a plan and a
/// restart (a new host over the same journal, whose open reconciles the operation store, then the agent's start-time
/// [`resume`]) the upgrade is still `planned`, its operation has only its `queued` rev, nothing is queued for the
/// helper and no `dep.upgrade.started` is journalled. ALLOW: the `/start` then answers 202 and the upgrade reaches
/// `installed` with one `InstallRelease`.
#[test]
fn a_restart_leaves_a_planned_upgrade_planned_until_its_start() {
    let d = tmp("su-planned-restart");
    stage_releases(&d.0, &[(ArtifactKind::NativeDependency, NATIVE, "1.0.0")]);
    let id = {
        let h = install_host(&d.0, Duration::from_secs(10));
        let (_, admin) = tokens(&h);
        let (s, _, b) = plan(
            &h,
            Some(&admin),
            SU_KEY,
            &plan_body("native-dependency", &native().to_string()),
        );
        assert_eq!(s, 201, "{b}");
        upgrade_id(&b)
    };
    let h = install_host(&d.0, Duration::from_secs(10));
    resume(h.packages.as_ref().unwrap());
    std::thread::sleep(Duration::from_millis(200));
    let admin = login(&h);
    let (s, _, b) = show(&h, Some(&admin), &id);
    assert_eq!(
        (s, json(&b)["state"].as_str()),
        (200, Some("planned")),
        "{b}"
    );
    assert_eq!(revs(&h, &id), vec![(1, OperationState::Queued)]);
    assert_eq!(queued(&d.0), 0, "nothing asked of the helper");
    assert_eq!(
        su_audits(&h).iter().map(|a| a.1).collect::<Vec<_>>(),
        vec![85],
        "no start audited"
    );
    // ALLOW
    let helper = FakeHelper::start(&d.0, executes);
    let (s, _, b) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!(s, 202, "{b}");
    assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "installed");
    assert_eq!(helper.verbs(), vec!["install_release"]);
}

/// SEAM-20 INV-ERR-13 and the restart rule. A helper that never answers leaves the upgrade `installing` (the operation
/// `awaiting_reconciliation`, never failed or installed). After a restart (a new host over the same journal) the view
/// still says `installing`, and the agent's start-time [`resume`] asks `InstallRelease` again, bound to the latest
/// record's seq; the helper's answer then settles it `installed`.
#[test]
fn no_helper_result_stays_installing_and_a_restart_reinstalls() {
    let d = tmp("su-restart");
    stage_releases(&d.0, &[(ArtifactKind::NativeDependency, NATIVE, "1.0.0")]);
    let id = {
        let h = install_host(&d.0, Duration::from_millis(300));
        let (_, admin) = tokens(&h);
        let (s, _, b) = plan(
            &h,
            Some(&admin),
            SU_KEY,
            &plan_body("native-dependency", &native().to_string()),
        );
        assert_eq!(s, 201, "{b}");
        let id = upgrade_id(&b);
        let (s, _, b) = start(&h, Some(&admin), START_KEY, &id);
        assert_eq!(s, 202, "{b}");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while revs(&h, &id).last().map(|r| r.1) != Some(OperationState::AwaitingReconciliation)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            revs(&h, &id),
            vec![
                (1, OperationState::Queued),
                (2, OperationState::Running),
                (3, OperationState::AwaitingReconciliation)
            ]
        );
        assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "installing");
        id
    };
    std::thread::sleep(Duration::from_millis(200));
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let (s, _, b) = show(&h, Some(&admin), &id);
    assert_eq!(
        (s, json(&b)["state"].as_str()),
        (200, Some("installing")),
        "{b}"
    );
    let helper = FakeHelper::start(&d.0, executes);
    resume(h.packages.as_ref().unwrap());
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "installed", "{v}");
    assert_eq!(
        revs(&h, &id).last().unwrap(),
        &(4, OperationState::Succeeded)
    );
    let awaiting_seq = su_ops(&h).into_iter().find(|(_, r)| r.rev == 3).unwrap().0;
    // the first attempt's request was still queued: the fake helper answers it too, then the restart's
    let seen = helper.seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .all(|r| r.action == HelperAction::InstallRelease { artifact: native() }),
        "{seen:?}"
    );
    assert!(
        seen.iter().any(|r| r.journal_seq == awaiting_seq),
        "the restart's request is bound to the latest record: {seen:?}"
    );
}

/// SEAM-19 §3.15 in development mode, end to end through the upload routes (the GO's "staging works" check): a
/// native-dependency `.nvx` written by `nv-stx-package`'s writer (unsigned; no entrypoint, a `0444` file outside
/// `bin/`, the config descriptor and SBOM of the generic fixture) is reserved, uploaded, completed and `verified` in
/// `Development` (epoch 2), staged with a `0x8030` record of kind `native-dependency`; the service-upgrade plan then
/// takes it (201, its signature status `not_required_development`).
#[test]
fn a_native_dependency_is_staged_through_the_upload_routes_in_development() {
    let d = tmp("su-upload");
    let (h, c) = dev_pkg_host_with(&d.0, generic_facts());
    let (_, admin) = tokens(&h);
    c.dev
        .enable(
            crate::devmode::tests::ROOT,
            &crate::devmode::tests::request(Some("area")),
        )
        .unwrap();
    let config: &[u8] = br#"{"additionalProperties":false,"type":"object"}"#;
    let sbom: &[u8] = br#"{"bomFormat":"CycloneDX","components":[],"specVersion":"1.6"}"#;
    let lib: &[u8] = b"nv-stx native-dependency fixture (not ELF)\n";
    let template: ArtifactManifest = serde_json::from_value(serde_json::json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": "native-dependency",
        "name": "nv-stx-fixture",
        "version": "0.3.0",
        "release_id": "fixture-0.3.0",
        "publisher": {"display": "nv-stx golden fixtures", "id": "fixture-publisher"},
        "execution_class": "integration-adapter",
        "target": {
            "bsp": [], "cards": [], "cpu_features": ["sse4.2"], "deployment_profile": "generic-host",
            "glibc_max": "2.35", "kernel_min": "5.15", "os": [], "triple": "x86_64-unknown-linux-gnu"
        },
        "abi": {},
        "files": [],
        "dependencies": [],
        "privileges": {},
        "resources": {"cpu_milli": 0, "disk_bytes": 0, "hugepages_2m": 0, "memlock_bytes": 0, "memory_bytes": 0},
        "config": {"descriptor_path": "share/config.schema.json", "schema_sha256": hex(&sha256(config))},
        "build": {
            "lockfile_sha256": "2".repeat(64),
            "records": [],
            "source_revision": "0123456789abcdef0123456789abcdef01234567",
            "source_tree_sha256": "1".repeat(64),
            "toolchain_rustc": "rustc 1.98.1 (48a229cea 2026-09-01)\nbinary: rustc\nhost: aarch64-unknown-linux-gnu\nrelease: 1.98.1"
        },
        "sbom": {"format": "cyclonedx-json", "path": "share/sbom.cdx.json"},
        "license": {"redistribution": false, "spdx": "LicenseRef-nv-stx-fixture"},
        "development_only": false,
        "security_version": 1,
        "total_size_bytes": 0
    }))
    .unwrap();
    let files = vec![
        WriterFile {
            path: "lib/libfixture.so".to_owned(),
            mode: FileMode::ReadOnly,
            source: &lib,
        },
        WriterFile {
            path: "share/config.schema.json".to_owned(),
            mode: FileMode::ReadOnly,
            source: &config,
        },
        WriterFile {
            path: "share/sbom.cdx.json".to_owned(),
            mode: FileMode::ReadOnly,
            source: &sbom,
        },
    ];
    let w = ArtifactWriter::new(template, files).unwrap();
    let digest = w.artifact_digest().to_string();
    let mut artifact = Vec::new();
    w.write_to(&mut artifact, &[]).unwrap();
    let body = reservation("native-dependency", "0.3.0", &digest, artifact.len());
    let v = upload(&h, &admin, "ik_su_upload_0123456789", &body, &artifact);
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(v["verification"]["artifact_digest"], digest.as_str(), "{v}");
    assert_eq!(staged(&d.0), vec![digest.clone()]);
    let recs = staged_records(&c);
    assert_eq!(recs.len(), 1);
    assert_eq!(
        (recs[0].kind, recs[0].mode, recs[0].development_epoch),
        (ArtifactKind::NativeDependency, Mode::Development, Some(2))
    );
    let (s, _, b) = plan(
        &h,
        Some(&admin),
        SU_KEY,
        &plan_body("native-dependency", &digest),
    );
    assert_eq!(s, 201, "{b}");
    let v = json(&b);
    assert_eq!(v["state"], "planned", "{v}");
    assert_eq!(v["signature_status"], "not_required_development", "{v}");
}
