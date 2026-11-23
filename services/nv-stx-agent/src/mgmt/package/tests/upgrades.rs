//! WP-D1-03 T6a: `POST /v1/system/upgrades`, `POST /v1/system/upgrades/{id}/start` and
//! `GET /v1/system/upgrades/{id}` (`crate::mgmt::upgrades`) over a real packages store and host journal, with the plan
//! and restart facts from a test double (`crate::upgrade::reconcile::tests::Facts`; the product has no source yet).
//! A restart is a new host over the same directory, reconciled at start as `lifecycle::serve` does.
//! `settle`: q134's self-settle of an upgrade left after the boundary.

mod settle;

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
        exe_sha256: None,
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
        exe_sha256: None,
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
    stage_mode(d, these, Mode::Production, None);
}

/// [`stage_these`], verified at `mode` (and, for development, `development_epoch`).
fn stage_mode(
    d: &Path,
    these: &[(ArtifactDigest, ArtifactKind, &[u8])],
    mode: Mode,
    development_epoch: Option<u64>,
) {
    let h = host(d, card_facts());
    let p = h.packages.as_ref().unwrap();
    let mut journal = p.journal.lock().unwrap();
    for (digest, kind) in these.iter().map(|(d, k, _)| (*d, *k)) {
        let rec = StagedArtifactRecord {
            artifact: digest.0,
            kind,
            name: "nv-stx-fixture".to_owned(),
            version: "0.3.0".to_owned(),
            mode,
            development_epoch,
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

/// S2.3 G1: the readiness driver completes a `committing` upgrade with no `GET` at all. DENY: before readiness it
/// never completes it (the committing gate decides), and it stops at its pass bound. PRESERVE: with nothing mid-way
/// it runs no pass.
#[test]
fn the_readiness_driver_completes_a_committing_upgrade_without_a_get() {
    let to = core();
    let (d, id) = started("upgrade-driver");
    let h = upgrade_host(&d.0, after_install(Loaded::Known(to.0)));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.reconcile_upgrades(true);
    let records = upgrade_records(&h).len();
    // DENY: not ready yet, so every pass leaves it committing, and the driver stops at its bound
    let slept = std::cell::Cell::new(0u32);
    let sleep = || slept.set(slept.get() + 1);
    assert_eq!(p.drive_upgrade_reconcile(3, &sleep), 3);
    assert_eq!((upgrade_records(&h).len(), slept.get()), (records, 3));
    // ALLOW: readiness lands (without set_management_ready's own pass); the driver alone completes it
    p.upgrade_mem().ready = true;
    assert_eq!(p.drive_upgrade_reconcile(90, &sleep), 1);
    assert_eq!(upgrade_records(&h).len(), records + 1);
    let admin = login(&h);
    let (_, v) = view(&h, &admin, &id);
    assert_eq!(v["state"], "completed", "{v}");
    assert_eq!(v["revision"], "5");
    // PRESERVE: nothing mid-way, so no pass and no sleep
    let before = slept.get();
    assert_eq!(p.drive_upgrade_reconcile(90, &sleep), 0);
    assert_eq!(slept.get(), before);
}

/// S2.3 task 5: `signature_policy` is a real check, the staged record's eligibility at the persisted mode and epoch.
/// DENY: a development-only core on a production node is refused (`DEP_DEV_ONLY_ARTIFACT`, ruling R2: nothing
/// journalled, nothing queued) by the plan route and the local verb; the check itself fails a development core outside
/// its epoch. ALLOW: a production core passes it, and a development core at its own epoch.
#[test]
fn signature_policy_is_a_real_check() {
    use crate::devmode::ModeState;
    use crate::mgmt::package::signature_policy_check;
    use crate::upgrade::start::Check;
    const DEV_MANIFEST: &[u8] = br#"{"artifact_kind":"core","name":"nv-stx-dev-core"}"#;
    let dev = ArtifactDigest(sha256(DEV_MANIFEST));
    let d = tmp("upgrade-real-checks");
    stage(&d.0);
    stage_mode(
        &d.0,
        &[(dev, ArtifactKind::Core, DEV_MANIFEST)],
        Mode::Development,
        Some(1),
    );
    let h = upgrade_host(&d.0, at(0, 0));
    let (_, admin) = tokens(&h);
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let queue = d.0.join("queue");
    let (_, _, b) = post(
        &h,
        &admin,
        UPGRADES_PATH,
        KEY,
        &plan_body(&dev, "0", Some("0")),
    );
    assert_eq!(detail(&b), "DEP_DEV_ONLY_ARTIFACT", "{b}");
    assert_eq!(
        p.start_core_update(&dev, &queue, (1, 1), p.upgrade_sources())
            .unwrap_err(),
        CoreUpdateRefusal::Code(dep::DEP_DEV_ONLY_ARTIFACT)
    );
    assert!(upgrade_records(&h).is_empty());
    assert_eq!(queued(&d.0), 0);
    // the check itself, as the start path re-decides it under the mode lock
    let state = |mode, epoch| ModeState {
        mode,
        epoch: nv_stx_types::generation::DevelopmentEpoch::new(epoch).unwrap(),
    };
    let fails = |c: Check| matches!(c, Check::Fail(code, d) if code == dep::DEP_DEV_ONLY_ARTIFACT && d.starts_with("signature_policy: "));
    let production = state(nv_stx_config::devmode::NodeMode::Production, 2);
    let development = state(nv_stx_config::devmode::NodeMode::Development, 2);
    assert!(fails(signature_policy_check(
        Mode::Development,
        Some(2),
        production
    )));
    assert!(fails(signature_policy_check(
        Mode::Development,
        Some(1),
        development
    )));
    assert!(matches!(
        signature_policy_check(Mode::Development, Some(2), development),
        Check::Pass(_)
    ));
    assert!(matches!(
        signature_policy_check(Mode::Production, None, production),
        Check::Pass(_)
    ));
    // ALLOW: a production core passes it
    p.start_core_update(&core(), &queue, (1, 1), p.upgrade_sources())
        .unwrap();
    let r = upgrade_records(&h).pop().unwrap();
    assert_eq!(r.state, urec::StateCode::Started);
    assert_eq!(r.checks[3].result, urec::CheckResult::Pass);
    assert_eq!(queued(&d.0), 1);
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

// ------------------------------------------------------------------------------------ WP-D0-10 task 2: J1 audit

/// The decoded `dep.upgrade.planned` and `dep.upgrade.started` events of `h`'s host journal, in journal order, each
/// with its frame's seq. Every `0x0100` frame must decode.
fn upgrade_audit(h: &Arc<ClaimHost>) -> Vec<(u64, nv_stx_telemetry::audit::proto::AuditEvent)> {
    use nv_stx_telemetry::audit::kinds::{DEP_UPGRADE_PLANNED, DEP_UPGRADE_STARTED};
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .map(|f| {
            let d = nv_stx_telemetry::audit::decode(&f.payload)
                .unwrap_or_else(|e| panic!("audit frame {} does not decode: {e:?}", f.seq));
            (f.seq, d.event().clone())
        })
        .filter(|(_, e)| e.kind_code == DEP_UPGRADE_PLANNED || e.kind_code == DEP_UPGRADE_STARTED)
        .collect()
}

/// Asserts that the frame at `audit_seq` closes the batch the `0x8041` record of `state` for `id` opens (one
/// `fdatasync`): the record is the frame just before it, flagged batch start, and the audit frame is the batch's end.
fn same_batch(h: &Arc<ClaimHost>, audit_seq: u64, id: &str, state: urec::StateCode) {
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    let frames = journal_frames(h);
    let at = |seq: u64| frames.iter().find(|f| f.seq == seq).unwrap();
    let rec = at(audit_seq - 1);
    assert_eq!(rec.record_type, urec::RECORD_TYPE);
    let r = urec::decode(&rec.payload, rec.payload_version).unwrap();
    assert_eq!((r.upgrade_id.to_text(), r.state), (id.to_owned(), state));
    assert_ne!(
        rec.flags & FLAG_BATCH_START,
        0,
        "the record opens the batch"
    );
    assert_eq!(
        rec.flags & FLAG_BATCH_END,
        0,
        "the record does not close it"
    );
    assert_ne!(
        at(audit_seq).flags & FLAG_BATCH_END,
        0,
        "the audit record closes the record's batch"
    );
}

/// `principal`'s `local` actor, as an event carries it.
fn principal_actor(e: &nv_stx_telemetry::audit::proto::AuditEvent) -> (Vec<u8>, String) {
    use nv_stx_telemetry::audit::proto::actor::Actor as A;
    match e.actor.as_ref().and_then(|a| a.actor.as_ref()) {
        Some(A::Principal(p)) => (p.principal_id.clone(), p.realm.clone()),
        other => panic!("not a principal actor: {other:?}"),
    }
}

/// `GET /v1/system/audit` with `token`: its `dep.upgrade.*` items.
fn audit_items(h: &Arc<ClaimHost>, token: &str) -> Vec<serde_json::Value> {
    let (s, _, b) = ask(
        h,
        request(
            "GET",
            &format!("{}?page_size=500", nv_stx_mgmt_api::audit::AUDIT_PATH),
            Some(token),
            "",
            b"",
        ),
    );
    assert_eq!(s, 200, "{b}");
    let v = json(&b);
    assert!(v["next_cursor"].is_null(), "one page holds this journal");
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| {
            i["kind"]
                .as_str()
                .is_some_and(|k| k.starts_with("dep.upgrade."))
        })
        .cloned()
        .collect()
}

/// WP-D0-10 task 2; SEAM-17 INV-MGT-07 and §3.23, SEAM-18 INV-TEL-02 and INV-TEL-43: the plan and the start each leave
/// exactly one J1 record, in the batch of their own `0x8041` record. DENY, each writing no record: a refused plan
/// (no `expected_config_generation`), a refused start (an unknown upgrade; a body), a replay of the plan and of the
/// start under their keys, and a second start of a started upgrade. ALLOW: `dep.upgrade.planned` (action 82) after
/// the 201 and `dep.upgrade.started` (action 78) after the 202, each with the caller's principal, the upgrade as
/// target and operation, the request's ID, origin `http_node`, mode production and the digests; both read back
/// through `GET /v1/system/audit`, and both survive a journal reopen (a new host over the same directory).
#[test]
fn the_upgrade_plan_and_start_each_write_one_audit_record_in_their_batch() {
    use nv_stx_telemetry::audit::kinds::{DEP_UPGRADE_PLANNED, DEP_UPGRADE_STARTED};
    use nv_stx_telemetry::audit::proto::{
        MgtOrigin, audit_details::Details, audit_outcome::Outcome, mode_stamp::Mode,
    };
    let d = tmp("upgrade-audit");
    stage(&d.0);
    let (id, principal) = {
        let h = upgrade_host(&d.0, at(0, 0));
        let (_, admin) = tokens(&h);
        let (s, _, me) = ask(
            &h,
            request("GET", nv_stx_mgmt_api::auth::ME_PATH, Some(&admin), "", b""),
        );
        assert_eq!(s, 200, "{me}");
        let principal =
            PrincipalId::parse_text(json(&me)["principal_id"].as_str().unwrap()).unwrap();
        // DENY: a refused plan writes nothing
        let (_, _, b) = post(
            &h,
            &admin,
            UPGRADES_PATH,
            "ik_upgrade_audit_refused",
            &plan_body(&core(), "0", None),
        );
        assert_eq!(detail(&b), "MGT_FIELD_INVALID");
        assert!(upgrade_audit(&h).is_empty());
        // ALLOW: the plan
        let first = plan_body(&core(), "0", Some("0"));
        let (s, _, b) = post(&h, &admin, UPGRADES_PATH, KEY, &first);
        assert_eq!(s, 201, "{b}");
        let id = json(&b)["upgrade_id"].as_str().unwrap().to_owned();
        let op = OperationId::parse_text(&id).unwrap();
        let events = upgrade_audit(&h);
        assert_eq!(events.len(), 1, "one record per plan");
        let (seq, e) = &events[0];
        same_batch(&h, *seq, &id, urec::StateCode::Planned);
        assert_eq!((e.kind_code, e.action), (DEP_UPGRADE_PLANNED, 82));
        assert_eq!(
            principal_actor(e),
            (principal.as_bytes().to_vec(), "local".to_owned())
        );
        let t = e.target.as_ref().unwrap();
        assert_eq!(
            (t.resource_kind.as_str(), t.resource_id.as_slice()),
            ("core_upgrade", op.as_bytes().as_slice())
        );
        assert_eq!(e.operation_id, op.as_bytes().to_vec());
        assert_eq!(
            e.request_id.len(),
            16,
            "the request's ID reconciles the batch"
        );
        assert!(matches!(
            e.outcome.as_ref().and_then(|o| o.outcome.as_ref()),
            Some(Outcome::Succeeded(_))
        ));
        assert!(matches!(
            e.mode.as_ref().and_then(|m| m.mode.as_ref()),
            Some(Mode::Production(_))
        ));
        match e.details.as_ref().and_then(|x| x.details.as_ref()) {
            Some(Details::DepUpgradePlanned(m)) => {
                let c = m.common.as_ref().unwrap();
                assert_eq!(
                    (c.origin, c.operation_name.as_str(), c.accepted_async),
                    (MgtOrigin::HttpNode as i32, "system.upgrades.create", false)
                );
                assert_eq!(m.upgrade_id, op.as_bytes().to_vec());
                assert_eq!(m.to_digest, core().0.to_vec());
                assert_eq!(m.from_digest.len(), 32);
            }
            other => panic!("planned details: {other:?}"),
        }
        // DENY: the plan's replay writes nothing
        let (s, head, _) = post(&h, &admin, UPGRADES_PATH, KEY, &first);
        assert_eq!(s, 201);
        assert!(
            head.to_ascii_lowercase()
                .contains("idempotent-replayed: true")
        );
        assert_eq!(upgrade_audit(&h).len(), 1, "a replay adds no record");
        // DENY: refused starts write nothing
        let target = format!("{UPGRADES_PATH}/{id}/start");
        let (_, _, b) = post(&h, &admin, &target, "ik_upgrade_audit_body", br#"{"x":1}"#);
        assert_eq!(detail(&b), "MGT_FIELD_INVALID");
        let unknown = format!("{UPGRADES_PATH}/op_01h00000000000000000000009/start");
        assert_eq!(
            post(&h, &admin, &unknown, "ik_upgrade_audit_unknown", b"").0,
            404
        );
        assert_eq!(upgrade_audit(&h).len(), 1);
        // ALLOW: the start
        let (s, _, b) = post(&h, &admin, &target, START_KEY, b"");
        assert_eq!(s, 202, "{b}");
        let events = upgrade_audit(&h);
        assert_eq!(events.len(), 2, "one record per start");
        let (seq, e) = &events[1];
        same_batch(&h, *seq, &id, urec::StateCode::Started);
        assert_eq!((e.kind_code, e.action), (DEP_UPGRADE_STARTED, 78));
        assert_eq!(
            principal_actor(e),
            (principal.as_bytes().to_vec(), "local".to_owned())
        );
        assert_eq!(e.operation_id, op.as_bytes().to_vec());
        match e.details.as_ref().and_then(|x| x.details.as_ref()) {
            Some(Details::DepUpgradeStarted(m)) => {
                let c = m.common.as_ref().unwrap();
                assert_eq!(
                    (c.origin, c.operation_name.as_str(), c.accepted_async),
                    (MgtOrigin::HttpNode as i32, "system.upgrades.start", true)
                );
                assert_eq!(m.upgrade_id, op.as_bytes().to_vec());
                assert_eq!(m.to_digest, core().0.to_vec());
                assert!(!m.drain_required, "the plan needs no drain");
            }
            other => panic!("started details: {other:?}"),
        }
        // DENY: the start's replay and a second start write nothing
        let (s, _, _) = post(&h, &admin, &target, START_KEY, b"");
        assert_eq!(s, 202);
        let (_, _, b) = post(&h, &admin, &target, "ik_upgrade_audit_again", b"");
        assert_eq!(detail(&b), "ERR_FAILED_PREREQUISITE");
        assert_eq!(
            upgrade_audit(&h).len(),
            2,
            "a replay or refusal adds no record"
        );
        // the audit list shows who planned and who started the upgrade
        let items = audit_items(&h, &admin);
        let kinds: Vec<(&str, u64)> = items
            .iter()
            .map(|i| (i["kind"].as_str().unwrap(), i["action"].as_u64().unwrap()))
            .collect();
        assert_eq!(
            kinds,
            [("dep.upgrade.planned", 82), ("dep.upgrade.started", 78)]
        );
        for i in &items {
            assert_eq!(i["actor"]["form"], "principal", "{i}");
            assert_eq!(i["actor"]["principal_id"], principal.to_text().as_str());
            assert_eq!(i["target"]["kind"], "core_upgrade");
            assert_eq!(i["target"]["id"], id.as_str());
            assert_eq!(i["operation_id"], id.as_str());
            assert_eq!(i["outcome"]["result"], "succeeded");
        }
        (id, principal)
    };
    // the records survive a journal reopen
    let h = upgrade_host(&d.0, at(0, 0));
    let admin = login(&h);
    let events = upgrade_audit(&h);
    assert_eq!(
        events
            .iter()
            .map(|(_, e)| (e.kind_code, principal_actor(e).0))
            .collect::<Vec<_>>(),
        [
            (DEP_UPGRADE_PLANNED, principal.as_bytes().to_vec()),
            (DEP_UPGRADE_STARTED, principal.as_bytes().to_vec())
        ]
    );
    let items = audit_items(&h, &admin);
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|i| i["target"]["id"] == id.as_str()));
}

/// WP-D0-10 task 2 over the console channel (SEAM-23 §3.12, group `core_upgrade`): the console delegate's plan and
/// start each write one record with the delegate as the actor and origin `console_channel`; the start's replay adds
/// none. DENY: a request in another group (`CON_ACTION_NOT_DELEGATED`) writes none.
#[test]
fn the_upgrade_records_over_the_channel_name_the_console_delegate() {
    use nv_stx_telemetry::audit::proto::{MgtOrigin, audit_details::Details};
    let d = tmp("upgrade-audit-channel");
    stage(&d.0);
    let h = upgrade_host(&d.0, at(0, 0));
    let plan = plan_body(&core(), "0", Some("0"));
    let r = ch(
        &h,
        ActionGroup::Packages,
        "POST",
        UPGRADES_PATH.to_owned(),
        Some(KEY),
        &plan,
    );
    assert!(r.error.is_some());
    assert!(upgrade_audit(&h).is_empty());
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
    let start = format!("{UPGRADES_PATH}/{id}/start");
    for _ in 0..2 {
        let r = ch(
            &h,
            ActionGroup::CoreUpgrade,
            "POST",
            start.clone(),
            Some(START_KEY),
            b"",
        );
        assert_eq!(r.http_status, 202, "{r:?}");
    }
    let delegate = dispatch::delegate_principal(
        ConsoleBindingId::from_bytes([0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x52])
            .unwrap(),
    )
    .unwrap();
    let events = upgrade_audit(&h);
    assert_eq!(events.len(), 2, "one plan, one start, the replay none");
    for (_, e) in &events {
        assert_eq!(principal_actor(e).0, delegate.as_bytes().to_vec());
        assert_eq!(
            e.request_id,
            RequestId::from_bytes([7; 16]).unwrap().as_bytes().to_vec()
        );
        let origin = match e.details.as_ref().and_then(|x| x.details.as_ref()) {
            Some(Details::DepUpgradePlanned(m)) => m.common.as_ref().unwrap().origin,
            Some(Details::DepUpgradeStarted(m)) => m.common.as_ref().unwrap().origin,
            other => panic!("details: {other:?}"),
        };
        assert_eq!(origin, MgtOrigin::ConsoleChannel as i32);
    }
}

/// SEAM-20 INV-ERR-13: a journal I/O error during a plan or start may have left the batch durable, so it is answered
/// `ERR_OUTCOME_UNKNOWN`, never a definite failure a retry would repeat; a refusal before any write stays definite, and
/// a full audit reserve on an audited request is `TEL_AUDIT_RESERVE_FULL` (review MED-1, XO 10 November 2026).
#[test]
fn a_journal_io_error_on_plan_or_start_is_outcome_unknown() {
    use crate::journal::store::PersistError;
    use nv_stx_errors::tel;
    let io = || PersistError::Io(std::io::Error::other("sync failed"));
    for audited in [true, false] {
        assert_eq!(
            upgrade_persist_refusal(&io(), audited),
            CoreUpdateRefusal::Code(err::ERR_OUTCOME_UNKNOWN),
            "audited {audited}"
        );
        assert_eq!(
            upgrade_persist_refusal(&PersistError::Budget, audited),
            CoreUpdateRefusal::Code(err::ERR_PERSISTENCE_FAILED),
            "audited {audited}"
        );
    }
    assert_eq!(
        upgrade_persist_refusal(&PersistError::AuditReserveFull, true),
        CoreUpdateRefusal::Code(tel::TEL_AUDIT_RESERVE_FULL)
    );
}

// ------------------------------------------------------- upgrade-audit review LOW-1: the local `core update` verb

/// The updater requests queued under `d`, parsed.
fn requests(d: &Path) -> Vec<nv_stx_config::core_update::CoreUpdateRequest> {
    fs::read_dir(d.join("queue"))
        .unwrap()
        .map(|e| {
            nv_stx_config::core_update::CoreUpdateRequest::parse(
                &fs::read(e.unwrap().path()).unwrap(),
            )
            .unwrap()
        })
        .collect()
}

/// The journal frame at `seq`.
fn frame_at(h: &Arc<ClaimHost>, seq: u64) -> nv_stx_journal::frame::Frame {
    journal_frames(h)
        .into_iter()
        .find(|f| f.seq == seq)
        .unwrap_or_else(|| panic!("no frame {seq}"))
}

/// Upgrade-audit review LOW-1; SEAM-17 INV-MGT-07, SEAM-18 INV-TEL-02, INV-TEL-43, OD-MGT-13: `nv-stxctl core update`
/// (`PackageHost::start_core_update`, the handler of `POST /local/v1/core/update` on `agent.admin.local`) plans and
/// starts in one call, journals one `0x8041` `started` record and writes exactly one `dep.upgrade.started` event in
/// that record's batch. DENY, each writing no audit record: a non-core artifact (nothing journalled) and a plan with a
/// failing check (journalled `failed_before_boundary`, nothing queued), and a second update while one is in flight.
/// ALLOW: action 79 (`local.core.update`), actor node-root with the caller's gid and pid, origin `local_socket`, the
/// upgrade as target and operation, no request ID (the socket mints none for a success), `accepted_async`, the from
/// and to digests of the started record, no `dep.upgrade.planned`; the reply's and the updater request's
/// `journal_seq` name the `0x8041` record, not the audit frame; the record reads back through `GET /v1/system/audit`
/// as `node_root` and survives a journal reopen.
#[test]
fn the_local_core_update_writes_one_started_record_as_node_root() {
    use nv_stx_telemetry::audit::kinds::DEP_UPGRADE_STARTED;
    use nv_stx_telemetry::audit::proto::{
        MgtOrigin, actor::Actor as A, audit_details::Details, audit_outcome::Outcome,
        mode_stamp::Mode,
    };
    const ROOT_GID: u32 = 4242;
    const ROOT_PID: u32 = 31_999;
    let d = tmp("upgrade-audit-local");
    stage(&d.0);
    let id = {
        let h = upgrade_host(&d.0, at(0, 0));
        let (_, admin) = tokens(&h);
        let p = Arc::clone(h.packages.as_ref().unwrap());
        let queue = d.0.join("queue");
        // DENY: a refusal before any record writes nothing
        assert_eq!(
            p.start_core_update(&plugin(), &queue, (ROOT_GID, ROOT_PID), p.upgrade_sources())
                .unwrap_err(),
            CoreUpdateRefusal::Code(err::ERR_FAILED_PREREQUISITE)
        );
        assert!(upgrade_records(&h).is_empty());
        // DENY: a failing check journals `failed_before_boundary`, and still no audit record
        let Err(CoreUpdateRefusal::Plan { .. }) = p.start_core_update(
            &core(),
            &queue,
            (ROOT_GID, ROOT_PID),
            &crate::upgrade::start::NoSources,
        ) else {
            panic!("a sourceless plan must be refused");
        };
        let recs = upgrade_records(&h);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].state, urec::StateCode::FailedBeforeBoundary);
        assert!(upgrade_audit(&h).is_empty(), "a refusal writes no record");
        assert_eq!(queued(&d.0), 0);
        // ALLOW: the local verb
        let s = p
            .start_core_update(&core(), &queue, (ROOT_GID, ROOT_PID), p.upgrade_sources())
            .unwrap();
        let id = s.upgrade_id.to_text();
        let events = upgrade_audit(&h);
        assert_eq!(events.len(), 1, "one record per local update");
        let (seq, e) = &events[0];
        same_batch(&h, *seq, &id, urec::StateCode::Started);
        assert_eq!((e.kind_code, e.action), (DEP_UPGRADE_STARTED, 79));
        match e.actor.as_ref().and_then(|a| a.actor.as_ref()) {
            Some(A::NodeRoot(r)) => assert_eq!((r.uid, r.gid, r.pid), (0, ROOT_GID, ROOT_PID)),
            other => panic!("not node-root: {other:?}"),
        }
        let t = e.target.as_ref().unwrap();
        assert_eq!(
            (t.resource_kind.as_str(), t.resource_id.as_slice()),
            ("core_upgrade", s.upgrade_id.as_bytes().as_slice())
        );
        assert_eq!(e.operation_id, s.upgrade_id.as_bytes().to_vec());
        assert!(
            e.request_id.is_empty(),
            "the local socket mints no request ID"
        );
        assert!(matches!(
            e.outcome.as_ref().and_then(|o| o.outcome.as_ref()),
            Some(Outcome::Succeeded(_))
        ));
        assert!(matches!(
            e.mode.as_ref().and_then(|m| m.mode.as_ref()),
            Some(Mode::Production(_))
        ));
        let started = upgrade_records(&h).pop().unwrap();
        assert_eq!(started.state, urec::StateCode::Started);
        match e.details.as_ref().and_then(|x| x.details.as_ref()) {
            Some(Details::DepUpgradeStarted(m)) => {
                let c = m.common.as_ref().unwrap();
                assert_eq!(
                    (c.origin, c.operation_name.as_str(), c.accepted_async),
                    (MgtOrigin::LocalSocket as i32, "local.core.update", true)
                );
                assert_eq!(m.upgrade_id, s.upgrade_id.as_bytes().to_vec());
                assert_eq!(m.to_digest, core().0.to_vec());
                assert_eq!(m.from_digest, started.from_digest.to_vec());
                assert_eq!(
                    m.drain_required,
                    matches!(
                        started.drain,
                        nv_stx_config::upgrade_record::Drain::Required { .. }
                    )
                );
            }
            other => panic!("started details: {other:?}"),
        }
        // the reply and the updater's request name the started record, never the audit frame closing its batch
        assert_eq!(s.journal_seq, seq - 1);
        assert_eq!(frame_at(&h, s.journal_seq).record_type, urec::RECORD_TYPE);
        let reqs = requests(&d.0);
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            (reqs[0].journal_seq, reqs[0].upgrade_id),
            (s.journal_seq, s.upgrade_id)
        );
        // DENY: a second update while this one is in flight writes nothing
        assert_eq!(
            p.start_core_update(&core(), &queue, (ROOT_GID, ROOT_PID), p.upgrade_sources())
                .unwrap_err(),
            CoreUpdateRefusal::Code(err::ERR_FAILED_PREREQUISITE)
        );
        assert_eq!(upgrade_audit(&h).len(), 1);
        assert_eq!(queued(&d.0), 1);
        // the audit list shows node-root starting the upgrade
        let items = audit_items(&h, &admin);
        assert_eq!(items.len(), 1, "{items:?}");
        let i = &items[0];
        assert_eq!(i["kind"], "dep.upgrade.started");
        assert_eq!(i["action"], 79);
        assert_eq!(i["actor"]["form"], "node_root", "{i}");
        assert_eq!(i["target"]["kind"], "core_upgrade");
        assert_eq!(i["target"]["id"], id.as_str());
        assert_eq!(i["operation_id"], id.as_str());
        assert_eq!(i["outcome"]["result"], "succeeded");
        id
    };
    // the record survives a journal reopen
    let h = upgrade_host(&d.0, at(0, 0));
    let admin = login(&h);
    let events = upgrade_audit(&h);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1.action, 79);
    let items = audit_items(&h, &admin);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["target"]["id"], id.as_str());
}

/// Upgrade-audit review LOW-1; SEAM-18 INV-TEL-02 (the reserve tier is checked before any side effect). DENY: with the
/// host journal's audit share at `mutation-floor`, the local `core update` is refused `TEL_AUDIT_RESERVE_FULL` and
/// journals nothing (no `0x8041` record, no audit record) and queues nothing; it is never done unaudited. ALLOW (the
/// paired control on a fresh journal): the same call starts and writes its one record.
#[test]
fn a_full_audit_reserve_refuses_the_local_core_update_with_nothing_written() {
    use crate::journal::store::{AUDIT_RECORD, PersistError};
    use nv_stx_errors::tel;
    // ALLOW: a fresh journal
    let ok = tmp("upgrade-audit-local-ok");
    stage(&ok.0);
    let h = upgrade_host(&ok.0, at(0, 0));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.start_core_update(&core(), &ok.0.join("queue"), (0, 1), p.upgrade_sources())
        .unwrap();
    assert_eq!(upgrade_audit(&h).len(), 1);
    // DENY: the audit share at its floor
    let d = tmp("upgrade-audit-local-full");
    stage(&d.0);
    let h = upgrade_host(&d.0, at(0, 0));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    {
        // harness: 60,000-byte audit frames take the audit share to mutation-floor (the first ordinary refusal)
        let mut j = p.journal.lock().unwrap();
        let mut n = 0;
        loop {
            match j.append_batch(&[(AUDIT_RECORD, 1, vec![0; 60_000])]) {
                Ok(_) => n += 1,
                Err(PersistError::AuditReserveFull) => break,
                Err(e) => panic!("harness: {e}"),
            }
            assert!(n < 400, "harness: the floor was never reached");
        }
    }
    let before = journal_frames(&h).len();
    assert_eq!(
        p.start_core_update(&core(), &d.0.join("queue"), (0, 1), p.upgrade_sources())
            .unwrap_err(),
        CoreUpdateRefusal::Code(tel::TEL_AUDIT_RESERVE_FULL)
    );
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert!(upgrade_records(&h).is_empty());
    assert_eq!(queued(&d.0), 0);
}

/// [`core_session`]'s result: the HELLO's key 16, the card's frames after the HELLO, the close, the final core facts.
type CoreSession = (
    u64,
    Vec<(nv_stx_console_proto::frame::FrameHeader, Vec<u8>)>,
    crate::mgmt::console_channel::Close,
    ([u8; 32], Option<u64>),
);

/// When a core upgrade's completion lands in [`core_session`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Completes {
    /// Before the session, after its HELLO was read (row 26r3 attempt 6's order: the HELLO at 00:18:57.707Z, the
    /// completion at the console's GET at 00:18:58.087Z).
    BeforeTheSession,
    /// Inside the live session (the readiness driver; a console GET of the view completes it the same way).
    InTheSession,
    /// Never: the upgrade stays `committing` (the paired control).
    Never,
}

/// Row 26r3 attempt 6 (MAJOR): one console session of a card whose core upgrade is `committing` to `core()`, against an
/// h2 console double that answers the POST and HELLO, waits for the card to be connected and then collects every frame
/// the card sends until its body ends (2 s at most, then the console ends its own stream). The HELLO is read before the
/// completion in every case (the target carries key 16 = 0). Returns the HELLO's key 16, the card's frames after it,
/// the close and the store's core facts at the end.
fn core_session(tag: &str, when: Completes) -> CoreSession {
    use bytes::Bytes;
    use nv_stx_console_proto::binding::ConsoleRole;
    use nv_stx_console_proto::frame::{DEFAULT_MAX_FRAME_BODY, FrameHeader, FrameType, HEADER_LEN};
    use nv_stx_console_proto::hello::{
        ChannelLimits, CredentialStatus, FeatureSet, Hello, HelloAck, ModeCode,
    };
    use nv_stx_console_proto::session::{CHANNEL_CONTENT_TYPE, CHANNEL_SUFFIX};
    use nv_stx_identity::tls::console::ConsolePin;
    use nv_stx_types::id::{ChannelSessionId, ConsoleId};
    use std::num::NonZeroU64;

    use crate::mgmt::console::renew::RenewStore;
    use crate::mgmt::console_channel::{ChannelState, ChannelTarget, exchange_over_state};
    use crate::mgmt::console_double::mk_store;

    fn frame(t: FrameType, body: &[u8]) -> Bytes {
        let h = FrameHeader {
            frame_type: t,
            flags: 0,
            stream_id: 0,
            body_len: u32::try_from(body.len()).unwrap(),
        };
        let mut v = h.to_bytes().to_vec();
        v.extend_from_slice(body);
        Bytes::from(v)
    }

    /// The next whole frame of the card's body other than a PING; `None` once the body ended.
    async fn next(recv: &mut h2::RecvStream, buf: &mut Vec<u8>) -> Option<(FrameHeader, Vec<u8>)> {
        loop {
            if buf.len() >= HEADER_LEN {
                let mut h = [0u8; HEADER_LEN];
                h.copy_from_slice(&buf[..HEADER_LEN]);
                let header = FrameHeader::decode(&h, DEFAULT_MAX_FRAME_BODY).unwrap();
                let end = HEADER_LEN + usize::try_from(header.body_len).unwrap();
                if buf.len() >= end {
                    let body = buf[HEADER_LEN..end].to_vec();
                    buf.drain(..end);
                    if header.frame_type == FrameType::Ping {
                        continue;
                    }
                    return Some((header, body));
                }
            }
            let chunk = recv.data().await?.ok()?;
            let _ = recv.flow_control().release_capacity(chunk.len());
            buf.extend_from_slice(&chunk);
        }
    }

    let to = core();
    let (d, _) = started(tag);
    let h = upgrade_host(&d.0, after_install(Loaded::Known(to.0)));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.reconcile_upgrades(true);
    // the HELLO's keys 15-16 are read now: the target core is running, its upgrade still committing (generation 0)
    assert_eq!(p.core_facts(), (to.0, Some(0)));
    if when == Completes::BeforeTheSession {
        p.set_management_ready();
        assert_eq!(
            p.core_facts(),
            (to.0, Some(1)),
            "completed before the session"
        );
    }
    let now_ms = NOW_MS;
    let t = ChannelTarget {
        binding_id: ConsoleBindingId::from_bytes([0x41; 16]).unwrap(),
        node_id: node(),
        console_id: ConsoleId::from_bytes([0x43; 16]).unwrap(),
        console_url: "https://console.test:8443".to_owned(),
        pin: ConsolePin {
            anchor_sha256: [7; 32],
            spki_sha256: None,
            identity: "console.test".to_owned(),
        },
        g: NonZeroU64::MIN,
        credential_generation: NonZeroU64::MIN,
        // the RN-7 renewal point is days away: no renewal in this session
        credential_not_before: now_ms / 1000,
        credential_not_after: now_ms / 1000 + 7 * 86_400,
        delegation_revision: 1,
        delegated_actions: vec![ActionGroup::Observe, ActionGroup::CoreUpgrade],
        revoked_credential_floor: None,
        desired_state_revision_seen: None,
        key_epoch: 1,
        chain: Vec::new(),
        journal_high_seq: 0,
        console_role: ConsoleRole::Production,
        mode: ModeCode::Production,
        development_epoch: NonZeroU64::MIN,
        loaded_core: to.0,
        core_generation: 0,
        data_ready: false,
    };
    let keys = mk_store(&d.0.join("mk"));
    let renew_journal: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled_with(&d.0.join("renew"), *node().as_bytes(), BUDGETS).unwrap(),
    ));
    let renew = Arc::new(RenewStore::new(
        renew_journal,
        Arc::clone(&keys),
        std::time::Instant::now(),
        now_ms,
    ));
    let ack = HelloAck {
        proto_minor: 0,
        features_required: FeatureSet::EMPTY,
        console_id: t.console_id,
        console_role: ConsoleRole::Production,
        session_id: ChannelSessionId::from_bytes([0x44; 16]).unwrap(),
        binding_generation: t.g,
        credential_status: CredentialStatus::Ok,
        limits: ChannelLimits::DEFAULT,
        heartbeat_ms: NonZeroU64::new(30_000).unwrap(),
        renew_nonce: [5; 32],
        console_time_ms: 0,
        features_enabled: None,
        critical_keys: Vec::new(),
    };
    let state = Arc::new(ChannelState::default());
    let packages = Some(Arc::clone(&p));
    let (hello_gen, frames, close) = rt().block_on(async move {
        let (card_io, console_io) = tokio::io::duplex(1 << 20);
        let st = Arc::clone(&state);
        let pc = Arc::clone(&p);
        let console = tokio::spawn(async move {
            let mut conn = h2::server::handshake(console_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            assert!(req.uri().path().ends_with(CHANNEL_SUFFIX), "{}", req.uri());
            let mut recv = req.into_body();
            let ok = http::Response::builder()
                .status(200)
                .header(http::header::CONTENT_TYPE, CHANNEL_CONTENT_TYPE)
                .body(())
                .unwrap();
            let mut send = respond.send_response(ok, false).unwrap();
            let mut buf = Vec::new();
            let (h, body) = next(&mut recv, &mut buf).await.unwrap();
            assert_eq!(h.frame_type, FrameType::Hello);
            let hello = Hello::decode(&body).unwrap();
            send.send_data(frame(FrameType::HelloAck, &ack.encode().unwrap()), false)
                .unwrap();
            let up = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while !st.is_connected() {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            })
            .await;
            let mut got = Vec::new();
            if up.is_ok() {
                if when == Completes::InTheSession {
                    // the readiness driver's pass, as set_management_ready runs it; a GET of the view is the same pass
                    pc.set_management_ready();
                }
                while let Ok(Some(f)) = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    next(&mut recv, &mut buf),
                )
                .await
                {
                    got.push(f);
                }
            }
            // the card's stream may already be reset: ending this side then fails, harmlessly
            let _ = send.send_data(Bytes::new(), true);
            (hello.core_generation, got)
        });
        let (client, conn) = h2::client::handshake(card_io).await.unwrap();
        tokio::spawn(conn);
        let close = exchange_over_state(client, &t, &keys, renew, packages, &state).await;
        let (g, got) = console.await.unwrap();
        (g, got, close)
    });
    let facts = h.packages.as_ref().unwrap().core_facts();
    (hello_gen, frames, close, facts)
}

/// Row 26r3 attempt 6 (MAJOR, DENY): a core upgrade that completes inside a live console session moves the journal's
/// core_generation (0 -> 1) away from the session's HELLO key 16, which the console plans the next upgrade from
/// (`expected_core_generation`), so a second upgrade in that session (the as-found undo) was refused
/// `ERR_REVISION_CONFLICT` twice on fsp01-bf3 (00:19:41Z, 00:20:38Z). The card must end that session at once with
/// `GOAWAY(CON_SESSION_SUPERSEDED)` (`Close::CoreChanged`), so its reconnect HELLO carries generation 1.
#[test]
fn a_core_upgrade_completing_in_a_live_session_ends_it_for_a_new_hello() {
    use nv_stx_console_proto::frame::FrameType;
    use nv_stx_console_proto::session::GoAway;
    let (sent, frames, close, facts) =
        core_session("upgrade-rehello-live", Completes::InTheSession);
    assert_eq!(sent, 0, "the HELLO was read before the completion");
    assert_eq!(facts, (core().0, Some(1)), "the upgrade completed");
    assert_eq!(
        format!("{close:?}"),
        "CoreChanged",
        "the card must close for a new HELLO"
    );
    // nothing but the card's GOAWAY(CON_SESSION_SUPERSEDED) may reach the console; as on the mode and data-stack
    // closes, h2 may discard that queued frame with the stream's RST_STREAM(CANCEL), which the console reads as the end
    assert!(
        frames.len() <= 1,
        "{:?}",
        frames.iter().map(|f| f.0.frame_type).collect::<Vec<_>>()
    );
    for (h, body) in &frames {
        assert_eq!(h.frame_type, FrameType::GoAway);
        assert_eq!(
            GoAway::decode(body).unwrap().reason,
            con::CON_SESSION_SUPERSEDED.get()
        );
    }
}

/// Row 26r3 attempt 6's replay (MAJOR, DENY): the order on the card, the HELLO built at the restart before the commit
/// completed at the console's first GET of its view. A session whose HELLO key 16 is already stale when it starts ends at
/// once, before any request can be planned from it.
#[test]
fn a_session_whose_hello_predates_a_completed_upgrade_ends_at_once() {
    use nv_stx_console_proto::frame::FrameType;
    let (sent, frames, close, facts) =
        core_session("upgrade-rehello-stale", Completes::BeforeTheSession);
    assert_eq!(
        (sent, facts.1),
        (0, Some(1)),
        "a stale HELLO: key 16 = 0, the journal at 1"
    );
    assert_eq!(format!("{close:?}"), "CoreChanged");
    assert!(
        frames.iter().all(|f| f.0.frame_type == FrameType::GoAway),
        "only the GOAWAY"
    );
}

/// Row 26r3 attempt 6 (ALLOW, the paired control): a session whose core facts did not change since its HELLO stays open
/// and sends nothing (no reconnect churn); it ends only when the console ends its stream.
#[test]
fn a_session_whose_core_facts_did_not_change_stays_open() {
    let (sent, frames, close, facts) = core_session("upgrade-rehello-quiet", Completes::Never);
    assert_eq!((sent, facts), (0, (core().0, Some(0))));
    assert!(
        frames.is_empty(),
        "the card sent {:?}",
        frames.iter().map(|f| f.0.frame_type).collect::<Vec<_>>()
    );
    assert_eq!(format!("{close:?}"), "Ended");
}

/// `dev-only-production.nvx`: the fixture publisher's signed core with `development_only = true` (its expect file,
/// `tools/fixture-ref/nvx.py`: production `DEP_DEV_ONLY_ARTIFACT` at step 14, development `ok`).
#[cfg(feature = "bed-probe-root")]
const DEV_ONLY_DIGEST: &str =
    "sha256:5fd9cd637fa1d8794d2bf90d585d5f9365d745f52f825fd6c62a775d2addcb0a";

/// A claim host over a development-capable test card under `d` (its mode from the card's journal, as the agent
/// reads it) whose packages store trusts `policy-fixture.json`, verifies with the card facts, takes the all-pass
/// upgrade facts and queues into `d/queue`.
#[cfg(feature = "bed-probe-root")]
fn dev_upgrade_host(d: &Path) -> (Arc<ClaimHost>, crate::devmode::tests::DevCard) {
    let c = crate::devmode::tests::dev_card(&d.join("card"), true);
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
        c.dyn_journal(),
    )
    .unwrap()
    .with_devmode(Some(Arc::clone(&c.dev)))
    .with_upgrade_sources(Arc::new(at(0, 0)), d.join("queue"));
    let node = NodeId::from_bytes(crate::devmode::tests::NODE).unwrap();
    let h = ClaimHost::open(c.dyn_journal(), node, 1_762_400_000_000)
        .unwrap()
        .0;
    (Arc::new(h.with_packages(Some(Arc::new(p)))), c)
}

/// SEAM-19 INV-DEP-11, INV-DEP-14 through the agent's own core path (the upload a `core update` delivers, then the
/// start that queues the root updater's request): a `development_only` core (what `cargo xtask package-core
/// --development-only` builds) installs only on a node in development mode, which the agent reads from its own
/// journal. DENY: in `Production` its upload is refused `DEP_DEV_ONLY_ARTIFACT` at step 14 and nothing is staged, so
/// no upgrade starts: no `0x8041` record and no request for the updater. ALLOW: after a local enable the same bytes are
/// verified and staged at the new epoch, and the upgrade starts and queues one request at that epoch.
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_development_only_core_installs_only_in_development_mode() {
    let artifact = fixture("dev-only-production.nvx");
    let digest = ArtifactDigest::from_str(DEV_ONLY_DIGEST).unwrap();
    let body = reservation("core", "0.3.0", DEV_ONLY_DIGEST, artifact.len());
    let d = tmp("upgrade-dev-only");
    let (h, c) = dev_upgrade_host(&d.0);
    let (_, admin) = tokens(&h);
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let queue = d.0.join("queue");
    // DENY: the node is in Production
    assert_eq!(c.dev.state().mode, NodeMode::Production);
    let v = upload(&h, &admin, "ik_devonly_prod_012345", &body, &artifact);
    assert_eq!(
        (
            v["state"].as_str(),
            v["failure"]["code"].as_str(),
            v["failure"]["step"].as_u64()
        ),
        (Some("failed"), Some("DEP_DEV_ONLY_ARTIFACT"), Some(14)),
        "{v}"
    );
    assert!(staged(&d.0).is_empty());
    assert!(staged_records(&c).is_empty());
    assert_eq!(
        p.start_core_update(&digest, &queue, (1, 1), p.upgrade_sources())
            .unwrap_err(),
        CoreUpdateRefusal::Code(err::ERR_CONCEALED_NOT_FOUND)
    );
    let (_, _, b) = post(
        &h,
        &admin,
        UPGRADES_PATH,
        KEY,
        &plan_body(&digest, "0", Some("0")),
    );
    assert_eq!(field(&b), "staged_artifact_digest", "{b}");
    assert!(upgrade_records(&h).is_empty());
    assert_eq!(queued(&d.0), 0);
    // ALLOW: in Development, at the enable's epoch
    let mode = dev_enable(&c);
    assert_eq!(mode.mode, NodeMode::Development);
    let v = upload(&h, &admin, "ik_devonly_dev_0123456", &body, &artifact);
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(staged(&d.0), vec![DEV_ONLY_DIGEST.to_owned()]);
    assert_eq!(
        p.staged_record(&digest)
            .map(|r| (r.mode, r.development_epoch)),
        Ok((Mode::Development, Some(mode.epoch.get())))
    );
    p.start_core_update(&digest, &queue, (1, 1), p.upgrade_sources())
        .unwrap();
    let r = upgrade_records(&h).pop().unwrap();
    assert_eq!(
        (r.state, r.to_digest, r.expected_development_epoch.get()),
        (urec::StateCode::Started, digest.0, mode.epoch.get())
    );
    assert_eq!(queued(&d.0), 1);
}

/// PRESERVE for the test above: the same publisher's signed release core (`valid-signed-fixture.nvx`,
/// `development_only = false`) is verified, staged and started in both modes, so the development-only refusal does
/// not touch a release core.
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_release_core_installs_in_both_modes() {
    let artifact = fixture("valid-signed-fixture.nvx");
    let digest = ArtifactDigest::from_str(SIGNED_DIGEST).unwrap();
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len());
    for development in [false, true] {
        let d = tmp(if development {
            "upgrade-release-dev"
        } else {
            "upgrade-release-prod"
        });
        let (h, c) = dev_upgrade_host(&d.0);
        let (_, admin) = tokens(&h);
        if development {
            dev_enable(&c);
        }
        assert_eq!(
            c.dev.state().mode == NodeMode::Development,
            development,
            "the node's mode"
        );
        let v = upload(&h, &admin, "ik_release_core_012345", &body, &artifact);
        assert_eq!(v["state"], "verified", "development {development}: {v}");
        let p = Arc::clone(h.packages.as_ref().unwrap());
        p.start_core_update(&digest, &d.0.join("queue"), (1, 1), p.upgrade_sources())
            .unwrap();
        assert_eq!(
            upgrade_records(&h).pop().map(|r| r.state),
            Some(urec::StateCode::Started),
            "development {development}"
        );
        assert_eq!(queued(&d.0), 1, "development {development}");
    }
}
