//! WP-D1-03 T6a: `POST /v1/system/upgrades`, `POST /v1/system/upgrades/{id}/start` and
//! `GET /v1/system/upgrades/{id}` (`crate::mgmt::upgrades`) over a real packages store and host journal, with the plan
//! and restart facts from a test double (`crate::upgrade::reconcile::tests::Facts`; the product has no source yet).
//! A restart is a new host over the same directory, reconciled at start as `lifecycle::serve` does.

use nv_stx_config::upgrade_record as urec;
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::envelope::{BodyDescriptor, ChannelResponse};
use nv_stx_errors::con;
use nv_stx_mgmt_api::upgrade::{Loaded, UPGRADES_PATH, UpgradeView};
use nv_stx_types::id::{ConsoleBindingId, RequestId};

use super::*;
use crate::mgmt::console::delegation::{HttpCall, node_route_delegable};
use crate::mgmt::console::dispatch;
use crate::upgrade::reconcile::tests::Facts;

const CORE_MANIFEST: &[u8] = br#"{"artifact_kind":"core","name":"nv-stx-core"}"#;
const PLUGIN_MANIFEST: &[u8] = br#"{"artifact_kind":"plugin","name":"p"}"#;
const KEY: &str = "ik_upgrade_plan_0001";
const START_KEY: &str = "ik_upgrade_start_0001";

fn core() -> ArtifactDigest {
    ArtifactDigest(sha256(CORE_MANIFEST))
}

fn plugin() -> ArtifactDigest {
    ArtifactDigest(sha256(PLUGIN_MANIFEST))
}

/// Facts whose plan checks all pass at generations (`core`, `config`), and nothing past the boundary.
fn at(core: u64, config: u64) -> Facts {
    Facts {
        core,
        config,
        loaded: Loaded::Unknown,
        updater_active: Some(false),
        progress: Some(nv_stx_config::updater_journal::UpdaterProgress::default()),
    }
}

/// The restart facts after the updater installed the target: the core now loaded is `loaded`.
fn after_install(loaded: Loaded) -> Facts {
    Facts {
        core: 0,
        config: 0,
        loaded,
        updater_active: Some(false),
        progress: Some(nv_stx_config::updater_journal::UpdaterProgress {
            last_step: None,
            boundary_passed: true,
            reached_installed: true,
            failed_code: None,
        }),
    }
}

/// Journals a production-verified `core` and `plugin` and their staged trees under `d` (through a plain host).
fn stage(d: &Path) {
    stage_these(
        d,
        &[
            (core(), ArtifactKind::Core, CORE_MANIFEST),
            (plugin(), ArtifactKind::Plugin, PLUGIN_MANIFEST),
        ],
    );
}

/// Journals each production-verified `(digest, kind, manifest)` and its staged tree under `d`.
fn stage_these(d: &Path, these: &[(ArtifactDigest, ArtifactKind, &[u8])]) {
    let h = host(d, card_facts());
    let p = h.packages.as_ref().unwrap();
    let mut journal = p.journal.lock().unwrap();
    for (digest, kind) in these.iter().map(|(d, k, _)| (*d, *k)) {
        let rec = StagedArtifactRecord {
            artifact: digest.0,
            kind,
            name: "nv-stx-fixture".to_owned(),
            version: "0.3.0".to_owned(),
            mode: Mode::Production,
            development_epoch: None,
            signature_status: SignatureCode::Verified,
            provenance_status: ProvenanceCode::Verified,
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
            release_id: "fixture-0.3.0".to_owned(),
            removal: None,
        };
        journal
            .append_batch(&[(
                staged_rec::RECORD_TYPE,
                staged_rec::PAYLOAD_VERSION,
                staged_rec::encode(&rec).unwrap(),
            )])
            .unwrap();
    }
    drop(journal);
    for (digest, m) in these.iter().map(|(d, _, m)| (*d, *m)) {
        let staged_dir = d.join("packages/staged");
        fs::create_dir_all(staged_dir.join(digest.to_string()).join("bin")).unwrap();
        staged_manifest::write(&staged_dir, &digest, m, "t").unwrap();
    }
}

/// A claim host over `d` whose packages store takes the upgrade facts `s` and queues into `d/queue`.
fn upgrade_host(d: &Path, s: Facts) -> Arc<ClaimHost> {
    upgrade_host_with(d, Arc::new(s))
}

/// [`upgrade_host`] with any upgrade sources.
fn upgrade_host_with(
    d: &Path,
    s: Arc<dyn crate::upgrade::reconcile::UpgradeSources>,
) -> Arc<ClaimHost> {
    let store = Arc::new(Mutex::new(
        Store::open_settled_with(&d.join("journal"), *node().as_bytes(), BUDGETS).unwrap(),
    ));
    let j: Arc<Mutex<dyn Journal>> = store;
    let trust = d.join("trust");
    fs::create_dir_all(&trust).unwrap();
    fs::write(trust.join("policy.json"), fixture("policy-fixture.json")).unwrap();
    let packages = d.join("packages");
    fs::create_dir_all(&packages).unwrap();
    fs::create_dir_all(d.join("queue")).unwrap();
    let p = PackageHost::open(
        &packages,
        trust.join("policy.json"),
        card_facts(),
        NOW_MS,
        Arc::clone(&j),
    )
    .unwrap()
    .with_upgrade_sources(s, d.join("queue"));
    let h = ClaimHost::open(j, node(), 1_762_400_000_000).unwrap().0;
    Arc::new(h.with_packages(Some(Arc::new(p))))
}

/// The administrator's unrestricted session on a host whose node is already claimed (after a restart).
fn login(h: &Arc<ClaimHost>) -> String {
    let body = format!(r#"{{"mechanism":"local","username":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, _, b) = ask(h, req.into_bytes());
    assert_eq!(status, 201, "{b}");
    json(&b)["access_token"].as_str().unwrap().to_owned()
}

/// A plan body for `digest`; `config` `None` leaves `expected_config_generation` out.
fn plan_body(digest: &ArtifactDigest, core_gen: &str, config: Option<&str>) -> Vec<u8> {
    let mut v = serde_json::json!({
        "artifact_kind": "core",
        "staged_artifact_digest": digest.to_string(),
        "expected_core_generation": core_gen,
        "expected_development_epoch": "1",
        "drain": {"mode": "not_required"},
    });
    if let Some(c) = config {
        v["expected_config_generation"] = serde_json::json!(c);
    }
    serde_json::to_vec(&v).unwrap()
}

fn post(
    h: &Arc<ClaimHost>,
    token: &str,
    target: &str,
    key: &str,
    body: &[u8],
) -> (u16, String, String) {
    ask(
        h,
        request(
            "POST",
            target,
            Some(token),
            &format!("idempotency-key: {key}\r\n"),
            body,
        ),
    )
}

fn view(h: &Arc<ClaimHost>, token: &str, id: &str) -> (u16, serde_json::Value) {
    let (s, _, b) = ask(
        h,
        request(
            "GET",
            &format!("{UPGRADES_PATH}/{id}"),
            Some(token),
            "",
            b"",
        ),
    );
    (s, json(&b))
}

fn upgrade_records(h: &Arc<ClaimHost>) -> Vec<urec::CoreUpgradeRecord> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == urec::RECORD_TYPE)
        .map(|f| urec::decode(&f.payload, f.payload_version).unwrap())
        .collect()
}

fn queued(d: &Path) -> usize {
    fs::read_dir(d.join("queue")).unwrap().count()
}

/// The field a `MGT_FIELD_INVALID` problem names.
fn field(body: &str) -> String {
    json(body)["field_errors"][0]["field_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// A staged core, planned and started through the routes; the host is dropped (the core restarts). Returns the
/// directory and the upgrade's ID.
fn started(tag: &str) -> (TmpDir, String) {
    let d = tmp(tag);
    stage(&d.0);
    let h = upgrade_host(&d.0, at(0, 0));
    let (_, admin) = tokens(&h);
    let (s, _, b) = post(
        &h,
        &admin,
        UPGRADES_PATH,
        KEY,
        &plan_body(&core(), "0", Some("0")),
    );
    assert_eq!(s, 201, "{b}");
    let id = json(&b)["upgrade_id"].as_str().unwrap().to_owned();
    let (s, _, b) = post(
        &h,
        &admin,
        &format!("{UPGRADES_PATH}/{id}/start"),
        START_KEY,
        b"",
    );
    assert_eq!(s, 202, "{b}");
    assert_eq!(json(&b)["state"], "started");
    (d, id)
}

/// SEAM-14 INV-AUZ-13 on the upgrade routes. DENY: no session is the 401; the claim's restricted (not node.admin)
/// session is `AUZ_DENIED` on plan, start and view, and journals nothing. ALLOW: the administrator's unrestricted
/// session plans (201, a `planned` view that passes `UpgradeView::check`). The list stays the Reserved row (501).
#[test]
fn the_upgrade_routes_need_an_unrestricted_node_admin() {
    let d = tmp("upgrade-authz");
    stage(&d.0);
    let h = upgrade_host(&d.0, at(0, 0));
    let (restricted, admin) = tokens(&h);
    let body = plan_body(&core(), "0", Some("0"));
    let (s, _, b) = ask(
        &h,
        request(
            "POST",
            UPGRADES_PATH,
            None,
            &format!("idempotency-key: {KEY}\r\n"),
            &body,
        ),
    );
    assert_eq!((s, detail(&b)), (401, "AUZ_TOKEN_INVALID".to_owned()));
    let (s, _, b) = post(&h, &restricted, UPGRADES_PATH, KEY, &body);
    assert_eq!((s, detail(&b)), (403, "AUZ_DENIED".to_owned()));
    let unknown = "op_01h00000000000000000000009";
    let (s, _, b) = post(
        &h,
        &restricted,
        &format!("{UPGRADES_PATH}/{unknown}/start"),
        START_KEY,
        b"",
    );
    assert_eq!((s, detail(&b)), (403, "AUZ_DENIED".to_owned()));
    assert_eq!(view(&h, &restricted, unknown).0, 403);
    assert!(upgrade_records(&h).is_empty());
    // ALLOW
    let (s, _, b) = post(&h, &admin, UPGRADES_PATH, KEY, &body);
    assert_eq!(s, 201, "{b}");
    let v: UpgradeView = serde_json::from_str(&b).unwrap();
    v.check().unwrap();
    assert_eq!(v.state.as_str(), "planned");
    assert_eq!(v.request.expected_config_generation.get(), 0);
    assert_eq!(upgrade_records(&h).len(), 1);
    // the list is still planned, and an unknown upgrade the concealed 404
    let (s, _, b) = ask(&h, request("GET", UPGRADES_PATH, Some(&admin), "", b""));
    assert_eq!(
        (s, detail(&b)),
        (501, "ERR_FEATURE_PLANNED".to_owned()),
        "{b}"
    );
    assert_eq!(view(&h, &admin, unknown).0, 404);
}

/// The plan (SEAM-17 §3.15; XO ruling of 9 November 2026 on `expected_config_generation`). DENY, each journalling
/// nothing: no `Idempotency-Key`; `expected_config_generation` missing (or a number, or `"00"`), named as the field;
/// an artifact that is not staged, or staged but not a core (`MGT_FIELD_INVALID`, field `staged_artifact_digest`);
/// an explicit `"0"` on a node at config generation 5, and `"4"` there (`ERR_REVISION_CONFLICT`); a core generation
/// that is not the node's; the same key with another body (`ERR_IDEMPOTENCY_KEY_REUSED`). ALLOW: an explicit `"0"` on
/// a node with no config applied is planned, `"5"` at 5 too, and the first plan's key and body replay its answer.
#[test]
fn a_plan_needs_a_staged_core_and_an_explicit_config_generation() {
    let d = tmp("upgrade-plan");
    stage(&d.0);
    {
        let h = upgrade_host(&d.0, at(0, 0));
        let (_, admin) = tokens(&h);
        let refused = |key: &str, body: &[u8]| {
            let (s, _, b) = post(&h, &admin, UPGRADES_PATH, key, body);
            (s, detail(&b), field(&b))
        };
        let (s, _, b) = ask(
            &h,
            request(
                "POST",
                UPGRADES_PATH,
                Some(&admin),
                "",
                &plan_body(&core(), "0", Some("0")),
            ),
        );
        assert_eq!(
            (s, detail(&b)),
            (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
        );
        let ecg = (
            "MGT_FIELD_INVALID".to_owned(),
            "expected_config_generation".to_owned(),
        );
        let (_, c, f) = refused("ik_upgrade_plan_missing", &plan_body(&core(), "0", None));
        assert_eq!((c, f), ecg);
        let mut number: serde_json::Value =
            serde_json::from_slice(&plan_body(&core(), "0", Some("0"))).unwrap();
        number["expected_config_generation"] = serde_json::json!(0);
        let (_, c, f) = refused(
            "ik_upgrade_plan_number",
            &serde_json::to_vec(&number).unwrap(),
        );
        assert_eq!((c, f), ecg);
        let (_, c, f) = refused(
            "ik_upgrade_plan_leading",
            &plan_body(&core(), "0", Some("00")),
        );
        assert_eq!((c, f), ecg);
        let digest_field = (
            "MGT_FIELD_INVALID".to_owned(),
            "staged_artifact_digest".to_owned(),
        );
        let unstaged = ArtifactDigest([0xdd; 32]);
        let (_, c, f) = refused(
            "ik_upgrade_plan_unstaged",
            &plan_body(&unstaged, "0", Some("0")),
        );
        assert_eq!((c, f), digest_field);
        let (_, c, f) = refused(
            "ik_upgrade_plan_plugin",
            &plan_body(&plugin(), "0", Some("0")),
        );
        assert_eq!((c, f), digest_field);
        let (_, c, _) = refused(
            "ik_upgrade_plan_corewrong",
            &plan_body(&core(), "3", Some("0")),
        );
        assert_eq!(c, "ERR_REVISION_CONFLICT");
        assert!(upgrade_records(&h).is_empty());
        // ALLOW: "0" on a node with no config applied
        let first = plan_body(&core(), "0", Some("0"));
        let (s, head, b) = post(&h, &admin, UPGRADES_PATH, KEY, &first);
        assert_eq!(s, 201, "{b}");
        assert!(!head.to_ascii_lowercase().contains("idempotent-replayed"));
        assert_eq!(upgrade_records(&h).len(), 1);
        // the same key and body replay the first answer; another body under it is a reuse
        let (s2, head2, b2) = post(&h, &admin, UPGRADES_PATH, KEY, &first);
        assert_eq!((s2, b2), (201, b));
        assert!(
            head2
                .to_ascii_lowercase()
                .contains("idempotent-replayed: true"),
            "{head2}"
        );
        let (_, c, _) = refused(KEY, &plan_body(&core(), "0", Some("1")));
        assert_eq!(c, "ERR_IDEMPOTENCY_KEY_REUSED");
        assert_eq!(upgrade_records(&h).len(), 1);
    }
    // a node at config generation 5 (a restart with other facts over the same journal)
    let h = upgrade_host(&d.0, at(0, 5));
    let admin = login(&h);
    let before = upgrade_records(&h).len();
    for (key, g) in [
        ("ik_upgrade_plan_zero_at5", "0"),
        ("ik_upgrade_plan_four_at5", "4"),
    ] {
        let (s, _, b) = post(
            &h,
            &admin,
            UPGRADES_PATH,
            key,
            &plan_body(&core(), "0", Some(g)),
        );
        assert_eq!(detail(&b), "ERR_REVISION_CONFLICT", "{s} {b}");
    }
    assert_eq!(upgrade_records(&h).len(), before);
    // ALLOW: N at N
    let (s, _, b) = post(
        &h,
        &admin,
        UPGRADES_PATH,
        "ik_upgrade_plan_five_at5",
        &plan_body(&core(), "0", Some("5")),
    );
    assert_eq!(s, 201, "{b}");
    assert_eq!(json(&b)["request"]["expected_config_generation"], "5");
    assert_eq!(upgrade_records(&h).len(), before + 1);
}

/// The start (#1473's start path, not forked). ALLOW: a planned upgrade starts: 202 with the `started` view, exactly
/// one updater request queued and one `0x8041` record appended; the same key and body replay that answer and queue
/// nothing. DENY: a second start under another key (no longer planned) is `ERR_FAILED_PREREQUISITE`; a planned
/// upgrade whose node generation moved after the plan is `ERR_REVISION_CONFLICT`; an unknown ID is the concealed 404;
/// a body with members is `MGT_FIELD_INVALID`; none of them queues or journals anything.
#[test]
fn a_start_queues_one_request_and_a_replay_queues_nothing() {
    let d = tmp("upgrade-start");
    stage(&d.0);
    {
        let h = upgrade_host(&d.0, at(0, 0));
        let (_, admin) = tokens(&h);
        let (_, _, b) = post(
            &h,
            &admin,
            UPGRADES_PATH,
            KEY,
            &plan_body(&core(), "0", Some("0")),
        );
        let id = json(&b)["upgrade_id"].as_str().unwrap().to_owned();
        let target = format!("{UPGRADES_PATH}/{id}/start");
        let (s, _, b) = post(&h, &admin, &target, START_KEY, br#"{"x":1}"#);
        assert_eq!(detail(&b), "MGT_FIELD_INVALID", "{s}");
        let unknown = format!("{UPGRADES_PATH}/op_01h00000000000000000000009/start");
        assert_eq!(
            post(&h, &admin, &unknown, "ik_upgrade_start_unknown", b"").0,
            404
        );
        assert_eq!((upgrade_records(&h).len(), queued(&d.0)), (1, 0));
        // ALLOW
        let (s, head, b) = post(&h, &admin, &target, START_KEY, b"");
        assert_eq!(s, 202, "{b}");
        assert!(!head.to_ascii_lowercase().contains("idempotent-replayed"));
        let v: UpgradeView = serde_json::from_str(&b).unwrap();
        v.check().unwrap();
        assert_eq!(v.state.as_str(), "started");
        let recs = upgrade_records(&h);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[1].state, urec::StateCode::Started);
        assert_eq!(recs[1].upgrade_id.to_text(), id);
        assert_eq!(queued(&d.0), 1);
        // the replay: the first answer, nothing queued or journalled
        let (s2, head2, b2) = post(&h, &admin, &target, START_KEY, b"");
        assert_eq!((s2, b2), (202, b));
        assert!(
            head2
                .to_ascii_lowercase()
                .contains("idempotent-replayed: true"),
            "{head2}"
        );
        assert_eq!((upgrade_records(&h).len(), queued(&d.0)), (2, 1));
        // DENY: started already; and while it is in flight no other plan is made (#1473's history check)
        let (_, _, b) = post(&h, &admin, &target, "ik_upgrade_start_again", b"");
        assert_eq!(detail(&b), "ERR_FAILED_PREREQUISITE");
        let (_, _, b) = post(
            &h,
            &admin,
            UPGRADES_PATH,
            "ik_upgrade_plan_second",
            &plan_body(&core(), "0", Some("0")),
        );
        assert_eq!(detail(&b), "ERR_FAILED_PREREQUISITE");
        assert_eq!((upgrade_records(&h).len(), queued(&d.0)), (2, 1));
    }
    // the node's config generation moved after the plan: its start is a revision conflict, nothing queued
    let d = tmp("upgrade-start-moved");
    stage(&d.0);
    let id = {
        let h = upgrade_host(&d.0, at(0, 0));
        let (_, admin) = tokens(&h);
        let (_, _, b) = post(
            &h,
            &admin,
            UPGRADES_PATH,
            KEY,
            &plan_body(&core(), "0", Some("0")),
        );
        json(&b)["upgrade_id"].as_str().unwrap().to_owned()
    };
    let h = upgrade_host(&d.0, at(0, 7));
    let admin = login(&h);
    let (_, _, b) = post(
        &h,
        &admin,
        &format!("{UPGRADES_PATH}/{id}/start"),
        START_KEY,
        b"",
    );
    assert_eq!(detail(&b), "ERR_REVISION_CONFLICT");
    assert_eq!((upgrade_records(&h).len(), queued(&d.0)), (1, 0));
}

/// SEAM-19 §3.18.2 through the view, after a simulated restart (a new host, reconciled at start). PRESERVE: the target
/// loaded reads `committing`, then `completed` with `loaded_digest_after_restart` = the target once management is
/// ready. DENY: another core loaded is `failed_after_boundary` (`DEP_LOADED_DIGEST_MISMATCH`), and an unknown loaded
/// core `activation_uncertain` with an `outcome_unknown` problem reconciled by the operation, never `completed`.
#[test]
fn the_view_is_reconciled_after_a_restart() {
    let to = core();
    // completed
    let (d, id) = started("upgrade-restart-done");
    let h = upgrade_host(&d.0, after_install(Loaded::Known(to.0)));
    h.packages.as_ref().unwrap().reconcile_upgrades(true);
    let admin = login(&h);
    let (s, v) = view(&h, &admin, &id);
    assert_eq!((s, v["state"].as_str()), (200, Some("committing")), "{v}");
    h.packages.as_ref().unwrap().set_management_ready();
    let (_, v) = view(&h, &admin, &id);
    assert_eq!(v["state"], "completed", "{v}");
    assert_eq!(v["loaded_digest_after_restart"], to.to_string());
    let typed: UpgradeView = serde_json::from_value(v).unwrap();
    typed.check().unwrap();
    // failed_after_boundary
    let (d, id) = started("upgrade-restart-other");
    let h = upgrade_host(&d.0, after_install(Loaded::Known([7; 32])));
    h.packages.as_ref().unwrap().reconcile_upgrades(true);
    let admin = login(&h);
    let (_, v) = view(&h, &admin, &id);
    assert_eq!(v["state"], "failed_after_boundary", "{v}");
    assert_eq!(
        v["failure"]["detail_code"], "DEP_LOADED_DIGEST_MISMATCH",
        "{v}"
    );
    serde_json::from_value::<UpgradeView>(v)
        .unwrap()
        .check()
        .unwrap();
    // activation_uncertain
    let (d, id) = started("upgrade-restart-unknown");
    let h = upgrade_host(&d.0, after_install(Loaded::Unknown));
    h.packages.as_ref().unwrap().reconcile_upgrades(true);
    h.packages.as_ref().unwrap().set_management_ready();
    let admin = login(&h);
    let (_, v) = view(&h, &admin, &id);
    assert_eq!(v["state"], "activation_uncertain", "{v}");
    assert_eq!(v["failure"]["code"], "outcome_unknown");
    assert_eq!(v["failure"]["effect"], "unknown");
    assert_eq!(v["failure"]["reconcile"]["id"], id.as_str());
    serde_json::from_value::<UpgradeView>(v)
        .unwrap()
        .check()
        .unwrap();
}

/// The M1 fold, card half: a console that dials back while the upgrade is `committing` sees `completed` at its next
/// `GET` once management is ready within the gate, with no restart, no reconnect and no reconcile call besides the
/// route's own. DENY: before readiness the same `GET` still reads `committing` (never a premature `completed`).
#[test]
fn a_committing_upgrade_completes_at_the_next_look_after_readiness() {
    let to = core();
    let (d, id) = started("upgrade-committing");
    let h = upgrade_host(&d.0, after_install(Loaded::Known(to.0)));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.reconcile_upgrades(true);
    let admin = login(&h);
    for _ in 0..2 {
        let (_, v) = view(&h, &admin, &id);
        assert_eq!(v["state"], "committing", "{v}");
    }
    // readiness lands (as set_management_ready records it), and only the next GET reconciles
    p.upgrade_mem().ready = true;
    let records = upgrade_records(&h).len();
    let (_, v) = view(&h, &admin, &id);
    assert_eq!(v["state"], "completed", "{v}");
    // planned, started, installing, committing, completed
    assert_eq!(v["revision"], "5");
    assert_eq!(upgrade_records(&h).len(), records + 1);
    // HELLO keys 15-16 from here on: the measured target and core_generation 1 (0 before the completion)
    assert_eq!(p.core_facts(), (to.0, Some(1)));
}

/// HELLO keys 15-16 (`PackageHost::core_facts`) on a node that never completed an upgrade: the measured core, or all
/// zero while it is unknown, and core_generation 0.
#[test]
fn the_hello_core_facts_are_the_measured_core_and_the_journal_generation() {
    let d = tmp("upgrade-hello");
    let h = upgrade_host(&d.0, after_install(Loaded::Unknown));
    assert_eq!(
        h.packages.as_ref().unwrap().core_facts(),
        ([0; 32], Some(0))
    );
    drop(h);
    let h = upgrade_host(&d.0, after_install(Loaded::Known([5; 32])));
    assert_eq!(
        h.packages.as_ref().unwrap().core_facts(),
        ([5; 32], Some(0))
    );
}

fn ch(
    h: &Arc<ClaimHost>,
    group: ActionGroup,
    method: &'static str,
    path: String,
    key: Option<&str>,
    body: &[u8],
) -> ChannelResponse {
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let c = HttpCall {
        method,
        path,
        group,
        operation_key: key.map(str::to_owned),
        headers: Vec::new(),
        body: body.to_vec(),
    };
    rt().block_on(async move {
        dispatch::http(
            c,
            RequestId::from_bytes([7; 16]).unwrap(),
            ConsoleBindingId::from_bytes([0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x52])
                .unwrap(),
            Some(&p),
        )
        .await
    })
}

fn ch_body(r: &ChannelResponse) -> serde_json::Value {
    match &r.body {
        BodyDescriptor::Inline(b) => serde_json::from_slice(b).unwrap(),
        BodyDescriptor::Empty => serde_json::Value::Null,
    }
}

/// SEAM-23 §3.12 checks 6 and 10 for the upgrade routes and `GET /v1/system/config`. DENY: the registry rows are
/// delegable only in their own group (`core_upgrade`; `observe` for the config), so another group fails check 6;
/// dispatch refuses an upgrade route in another group with `CON_ACTION_NOT_DELEGATED`, journalling nothing; a
/// channel config read with no config source is `ERR_DEPENDENCY_UNAVAILABLE`, never an empty view. ALLOW: in
/// `core_upgrade` the console delegate plans (201), reads (200) and starts (202, one request queued), and a replay of
/// the start queues nothing.
#[test]
fn the_upgrade_routes_over_the_channel_need_core_upgrade() {
    use nv_stx_mgmt_api::route::resolve;
    for (m, path, group) in [
        ("POST", UPGRADES_PATH.to_owned(), ActionGroup::CoreUpgrade),
        (
            "GET",
            format!("{UPGRADES_PATH}/op_01h00000000000000000000009"),
            ActionGroup::CoreUpgrade,
        ),
        (
            "POST",
            format!("{UPGRADES_PATH}/op_01h00000000000000000000009/start"),
            ActionGroup::CoreUpgrade,
        ),
        (
            "GET",
            nv_stx_mgmt_api::config::CONFIG_PATH.to_owned(),
            ActionGroup::Observe,
        ),
    ] {
        let (row, _) = resolve(m, &path).unwrap();
        assert!(node_route_delegable(row, group, false, false), "{path}");
        for other in [
            ActionGroup::Observe,
            ActionGroup::Packages,
            ActionGroup::CoreUpgrade,
        ] {
            if other != group {
                assert!(
                    !node_route_delegable(row, other, false, false),
                    "{path} {other:?}"
                );
            }
        }
    }
    let (row, _) = resolve("GET", UPGRADES_PATH).unwrap();
    assert!(!node_route_delegable(
        row,
        ActionGroup::CoreUpgrade,
        false,
        false
    ));
    let d = tmp("upgrade-channel");
    stage(&d.0);
    let h = upgrade_host(&d.0, at(0, 0));
    let plan = plan_body(&core(), "0", Some("0"));
    // DENY
    let r = ch(
        &h,
        ActionGroup::Packages,
        "POST",
        UPGRADES_PATH.to_owned(),
        Some(KEY),
        &plan,
    );
    assert_eq!(
        r.error.as_ref().map(|e| e.code),
        Some(con::CON_ACTION_NOT_DELEGATED.get())
    );
    assert!(upgrade_records(&h).is_empty());
    let r = ch(
        &h,
        ActionGroup::Observe,
        "GET",
        nv_stx_mgmt_api::config::CONFIG_PATH.to_owned(),
        None,
        b"",
    );
    assert_eq!(
        r.error.as_ref().map(|e| e.code),
        Some(err::ERR_DEPENDENCY_UNAVAILABLE.get())
    );
    // ALLOW
    let r = ch(
        &h,
        ActionGroup::CoreUpgrade,
        "POST",
        UPGRADES_PATH.to_owned(),
        Some(KEY),
        &plan,
    );
    assert_eq!(r.http_status, 201, "{r:?}");
    let id = ch_body(&r)["upgrade_id"].as_str().unwrap().to_owned();
    let r = ch(
        &h,
        ActionGroup::CoreUpgrade,
        "GET",
        format!("{UPGRADES_PATH}/{id}"),
        None,
        b"",
    );
    assert_eq!(
        (r.http_status, ch_body(&r)["state"].as_str()),
        (200, Some("planned"))
    );
    let start = format!("{UPGRADES_PATH}/{id}/start");
    let r = ch(
        &h,
        ActionGroup::CoreUpgrade,
        "POST",
        start.clone(),
        Some(START_KEY),
        b"",
    );
    assert_eq!(
        (r.http_status, ch_body(&r)["state"].as_str()),
        (202, Some("started")),
        "{r:?}"
    );
    assert_eq!(queued(&d.0), 1);
    let again = ch(
        &h,
        ActionGroup::CoreUpgrade,
        "POST",
        start,
        Some(START_KEY),
        b"",
    );
    assert_eq!(again.http_status, 202);
    assert_eq!(ch_body(&again), ch_body(&r));
    assert_eq!(queued(&d.0), 1);
}

/// WP-D1-03 task 1, end to end on real inputs (not a test double): a full core manifest targeting the card, staged
/// and journalled under a temp root, planned and started through the routes over the card's own sources
/// (`CardSources`: the store's admitted platform facts, the kept manifest, the host journal, `statvfs` of the packages
/// directory; systemd reports every role slice inactive). ALLOW: the plan passes all six checks (201) and the start
/// queues the updater's request (202). DENY: on the same inputs with a role slice running, the plan fails closed
/// (`drain`) and queues nothing.
#[test]
fn a_plan_on_the_cards_real_sources_passes_and_its_start_queues_the_request() {
    use crate::upgrade::sources::tests::{Systemd, card_sources, core_manifest};
    let manifest = core_manifest("aarch64-unknown-linux-gnu", &"00".repeat(32), 4096);
    let digest = ArtifactDigest(sha256(&manifest));
    let sources = |d: &Path, sd| {
        Arc::new(card_sources(
            card_facts(),
            d.join("packages/staged"),
            d.join("packages"),
            sd,
        ))
    };
    // ALLOW
    let d = tmp("upgrade-card-sources");
    stage_these(&d.0, &[(digest, ArtifactKind::Core, &manifest)]);
    let h = upgrade_host_with(&d.0, sources(&d.0, Systemd::State("inactive")));
    let (_, admin) = tokens(&h);
    let (s, _, b) = post(
        &h,
        &admin,
        UPGRADES_PATH,
        KEY,
        &plan_body(&digest, "0", Some("0")),
    );
    assert_eq!(s, 201, "{b}");
    assert!(
        json(&b)["checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["result"] == "pass"),
        "{b}"
    );
    let id = json(&b)["upgrade_id"].as_str().unwrap().to_owned();
    let (s, _, b) = post(
        &h,
        &admin,
        &format!("{UPGRADES_PATH}/{id}/start"),
        START_KEY,
        b"",
    );
    assert_eq!(
        (s, json(&b)["state"].as_str()),
        (202, Some("started")),
        "{b}"
    );
    assert_eq!(queued(&d.0), 1);
    // DENY: a running role slice fails the plan closed
    let d = tmp("upgrade-card-sources-busy");
    stage_these(&d.0, &[(digest, ArtifactKind::Core, &manifest)]);
    let h = upgrade_host_with(&d.0, sources(&d.0, Systemd::State("active")));
    let (_, admin) = tokens(&h);
    let (s, _, b) = post(
        &h,
        &admin,
        UPGRADES_PATH,
        KEY,
        &plan_body(&digest, "0", Some("0")),
    );
    assert!(s >= 400, "{s} {b}");
    assert_eq!(queued(&d.0), 0);
}
