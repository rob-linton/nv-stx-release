//! q134 (XO 22 November 2026: settled by the product, no operator step): a core upgrade left after the unsafe boundary
//! settles by itself (SEAM-19 §3.18.2 R8, `nv_stx_mgmt_api::upgrade::reconcile`), through the real agent: a packages
//! store over a real host journal, restarted as `lifecycle::serve` does (`reconcile_upgrades(true)`, then
//! `set_management_ready`), with the restart facts from the test double. The interrupted upgrade's records are written
//! to the journal directly, as the killed agent left them.

use nv_stx_mgmt_api::observability::ALERTS_PATH;
use nv_stx_mgmt_api::package::STAGED_PATH;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_telemetry::audit::proto::{DepUpgradeSettled, MgtOrigin};

use super::*;
use nv_stx_config::upgrade_from_fingerprint as fpr;
use nv_stx_config::upgrade_record::StateCode as S;

const CORE2_MANIFEST: &[u8] = br#"{"artifact_kind":"core","name":"nv-stx-core-2"}"#;
const CORE3_MANIFEST: &[u8] = br#"{"artifact_kind":"core","name":"nv-stx-core-3"}"#;
/// The upgrade that completed first (bootstrap → `core()`).
const A: &str = "op_01h00000000000000000000011";
/// The upgrade interrupted after the boundary (`core()` → `core2()`).
const X: &str = "op_01h00000000000000000000012";

fn core2() -> ArtifactDigest {
    ArtifactDigest(sha256(CORE2_MANIFEST))
}

fn core3() -> ArtifactDigest {
    ArtifactDigest(sha256(CORE3_MANIFEST))
}

/// One `0x8041` record as the agent writes it: every check passed, the loaded digest where the state requires it.
fn record(
    id: &str,
    from: [u8; 32],
    to: [u8; 32],
    state: S,
    generation: u64,
) -> urec::CoreUpgradeRecord {
    urec::CoreUpgradeRecord {
        upgrade_id: id.parse().unwrap(),
        to_digest: to,
        from_digest: from,
        expected_core_generation: generation,
        expected_config_generation: 0,
        expected_development_epoch: std::num::NonZeroU64::MIN,
        state,
        dep_code: (state == S::FailedAfterBoundary)
            .then(|| "DEP_LOADED_DIGEST_MISMATCH".to_owned()),
        drain: urec::Drain::NotRequired,
        checks: std::array::from_fn(|_| urec::PlanCheckRecord {
            result: urec::CheckResult::Pass,
            detail: None,
        }),
        loaded_digest_after_restart: matches!(state, S::Committing | S::Completed).then_some(to),
    }
}

/// Three staged production cores, `A` completed (bootstrap → `core()`) and `X` (`core()` → `core2()`) left in `x`, as
/// a kill after the boundary leaves the journal.
fn after_boundary(tag: &str, x: S) -> TmpDir {
    let d = tmp(tag);
    stage_these(
        &d.0,
        &[
            (core(), ArtifactKind::Core, CORE_MANIFEST),
            (core2(), ArtifactKind::Core, CORE2_MANIFEST),
            (core3(), ArtifactKind::Core, CORE3_MANIFEST),
        ],
    );
    let h = host(&d.0, card_facts());
    let p = h.packages.as_ref().unwrap();
    let mut j = p.journal.lock().unwrap();
    for r in [
        record(A, [0; 32], core().0, S::Completed, 0),
        record(X, core().0, core2().0, x, 1),
    ] {
        j.append_batch(&[(
            urec::RECORD_TYPE,
            urec::PAYLOAD_VERSION,
            urec::encode(&r).unwrap(),
        )])
        .unwrap();
    }
    d
}

/// The restart facts: the core now loaded is `loaded`, the updater settled and its journal reached "installed".
fn restarted(loaded: Loaded) -> Facts {
    after_install(loaded)
}

/// The latest record of upgrade `id`.
fn latest_of(h: &Arc<ClaimHost>, id: &str) -> urec::CoreUpgradeRecord {
    upgrade_records(h)
        .into_iter()
        .rev()
        .find(|r| r.upgrade_id.to_text() == id)
        .unwrap()
}

/// The `dep.upgrade.settled` events with their frame seq, in journal order.
fn settled_audit(
    h: &Arc<ClaimHost>,
) -> Vec<(
    u64,
    nv_stx_telemetry::audit::proto::AuditEvent,
    DepUpgradeSettled,
)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let e = nv_stx_telemetry::audit::decode(&f.payload)
                .unwrap()
                .event()
                .clone();
            match e.details.as_ref().and_then(|x| x.details.clone()) {
                Some(Details::DepUpgradeSettled(m)) => Some((f.seq, e, m)),
                _ => None,
            }
        })
        .collect()
}

/// Asserts the newest `dep.upgrade.settled` event settled `id` into `state` with `loaded`, from the system agent with
/// action 160 and kind 0x000A000D, in the batch of the settling record.
fn assert_settled(h: &Arc<ClaimHost>, id: &str, state: S, loaded: [u8; 32]) {
    assert_settled_with(h, id, state, &loaded);
}

/// [`assert_settled`] for any `loaded_digest` bytes: empty for the bootstrap core's from-fingerprint settle.
fn assert_settled_with(h: &Arc<ClaimHost>, id: &str, state: S, loaded: &[u8]) {
    use nv_stx_telemetry::audit::proto::actor::Actor as ActorForm;
    let all = settled_audit(h);
    let (seq, e, m) = all.last().expect("a dep.upgrade.settled event");
    assert_eq!(
        (e.kind_code, e.action),
        (nv_stx_telemetry::audit::kinds::DEP_UPGRADE_SETTLED, 160)
    );
    assert_eq!((e.kind_code, e.action), (0x000A_000D, 160));
    assert!(
        matches!(e.actor.as_ref().and_then(|a| a.actor.as_ref()), Some(ActorForm::System(s)) if s.service == "agent"),
        "{e:?}"
    );
    let c = m.common.as_ref().unwrap();
    assert_eq!(
        (c.origin, c.operation_name.as_str()),
        (MgtOrigin::LocalSocket as i32, "agent.upgrade.settle")
    );
    assert_eq!(
        m.upgrade_id,
        id.parse::<OperationId>().unwrap().as_bytes().to_vec()
    );
    assert_eq!(
        (m.state, m.loaded_digest.clone()),
        (u32::from(state.code()), loaded.to_vec())
    );
    same_batch(h, *seq, id, state);
}

/// A plan of `digest` through `POST /v1/system/upgrades`: its status, body and (for a 201) the planned record.
fn plan(h: &Arc<ClaimHost>, admin: &str, key: &str, digest: &ArtifactDigest) -> (u16, String) {
    let (s, _, b) = post(
        h,
        admin,
        UPGRADES_PATH,
        key,
        &plan_body(digest, "0", Some("0")),
    );
    (s, b)
}

/// A plan refused because an upgrade is in flight (`HistoryError::InFlight`, #1473's history check).
fn refused_in_flight(status: u16, body: &str) {
    assert!(!(200..300).contains(&status), "{status} {body}");
    assert_eq!(detail(body), "ERR_FAILED_PREREQUISITE", "{body}");
}

/// The `CoreUpgradeArtifactMissing` alert's (state, detail).
fn artifact_alert(h: &Arc<ClaimHost>, admin: &str) -> (String, String) {
    let (s, _, b) = ask(h, request("GET", ALERTS_PATH, Some(admin), "", b""));
    assert_eq!(s, 200, "{b}");
    let v = json(&b);
    let a = v["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "CoreUpgradeArtifactMissing")
        .unwrap_or_else(|| panic!("no CoreUpgradeArtifactMissing in {b}"))
        .clone();
    (
        a["state"].as_str().unwrap().to_owned(),
        a["detail"].as_str().unwrap().to_owned(),
    )
}

fn delete_staged(
    h: &Arc<ClaimHost>,
    admin: &str,
    key: &str,
    digest: &ArtifactDigest,
) -> (u16, String) {
    let (s, _, b) = ask(
        h,
        request(
            "DELETE",
            &format!("{STAGED_PATH}/{digest}"),
            Some(admin),
            &format!("idempotency-key: {key}\r\n"),
            b"",
        ),
    );
    (s, b)
}

/// ALLOW (L == to, ready): a record left in `committing` is `activation_uncertain` at the restart (INV-DEP-64: a
/// found gate is expired), and the restarted agent's own gate settles it `completed` once management is ready, with a
/// `dep.upgrade.settled` record in its batch. A new plan and its start are then accepted with no operator call, from
/// the core the upgrade installed. DENY: before readiness it waits (b), and a plan is refused (`InFlight`).
#[test]
fn a_record_left_after_the_boundary_completes_by_itself_when_the_target_runs_ready() {
    let d = after_boundary("settle-to-ready", S::Committing);
    let h = upgrade_host(&d.0, restarted(Loaded::Known(core2().0)));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.reconcile_upgrades(true);
    assert_eq!(latest_of(&h, X).state, S::ActivationUncertain);
    let (_, admin) = tokens(&h);
    // DENY: the gate is pending, so it waits and blocks a new plan
    p.reconcile_upgrades(false);
    assert_eq!(latest_of(&h, X).state, S::ActivationUncertain);
    let (s, b) = plan(&h, &admin, "ik_settle_plan_early", &core());
    refused_in_flight(s, &b);
    // ALLOW: readiness within this process's gate completes it
    p.set_management_ready();
    let x = latest_of(&h, X);
    assert_eq!(
        (
            x.state,
            x.dep_code.as_deref(),
            x.loaded_digest_after_restart
        ),
        (S::Completed, None, Some(core2().0))
    );
    assert_settled(&h, X, S::Completed, core2().0);
    assert_eq!(queued(&d.0), 0, "nothing was reinstalled");
    // a new plan and its start, from the core the upgrade installed
    let (s, b) = plan(&h, &admin, "ik_settle_plan_after", &core());
    assert_eq!(s, 201, "{b}");
    let id = json(&b)["upgrade_id"].as_str().unwrap().to_owned();
    assert_eq!(latest_of(&h, &id).from_digest, core2().0);
    let (s, _, b) = post(
        &h,
        &admin,
        &format!("{UPGRADES_PATH}/{id}/start"),
        START_KEY,
        b"",
    );
    assert_eq!(s, 202, "{b}");
    assert_eq!(p.core_facts(), (core2().0, Some(2)));
}

/// DENY (pilot HIGH, SEAM-19 INV-DEP-64): a record an earlier process already left in `activation_uncertain` (the new
/// core's agent exited before readiness: a crash loop) gets no new gate at this start. L == to is then a revert through
/// the updater at the start pass itself, before and without readiness, never a deferral that holds the card; readiness
/// afterwards never completes it, and the revert is queued once.
#[test]
fn a_crash_loop_before_readiness_reverts_and_never_waits_on_a_new_gate() {
    let d = after_boundary("settle-crash-loop", S::ActivationUncertain);
    let h = upgrade_host(&d.0, restarted(Loaded::Known(core2().0)));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.reconcile_upgrades(true);
    let reqs = requests(&d.0);
    assert_eq!(
        reqs.len(),
        1,
        "the start pass queues the revert, not a wait"
    );
    assert_eq!(reqs[0].artifact, core());
    let revert = upgrade_records(&h).pop().unwrap();
    assert_eq!(
        (revert.state, revert.to_digest, revert.from_digest),
        (S::Started, core().0, core().0)
    );
    assert_eq!(latest_of(&h, X).state, S::ActivationUncertain);
    p.set_management_ready();
    p.reconcile_upgrades(false);
    assert_ne!(
        latest_of(&h, X).state,
        S::Completed,
        "no gate of this process"
    );
    assert_eq!(requests(&d.0).len(), 1, "one revert only");
}

/// ALLOW (L == from): the card runs the core it upgraded from, so the record settles `reverted_uncommitted` with
/// nothing reinstalled and a `dep.upgrade.settled` record, and a new plan is accepted from that core.
#[test]
fn a_record_whose_card_runs_from_settles_reverted_and_a_new_plan_is_accepted() {
    for left in [
        S::Committing,
        S::FailedAfterBoundary,
        S::ActivationUncertain,
    ] {
        let d = after_boundary(&format!("settle-from-{}", left.code()), left);
        let h = upgrade_host(&d.0, restarted(Loaded::Known(core().0)));
        let p = Arc::clone(h.packages.as_ref().unwrap());
        p.reconcile_upgrades(true);
        p.set_management_ready();
        let x = latest_of(&h, X);
        assert_eq!(
            (
                x.state,
                x.dep_code.as_deref(),
                x.loaded_digest_after_restart
            ),
            (S::RevertedUncommitted, None, Some(core().0)),
            "{left:?}"
        );
        assert_settled(&h, X, S::RevertedUncommitted, core().0);
        assert_eq!(queued(&d.0), 0, "{left:?}: nothing was reinstalled");
        let (_, admin) = tokens(&h);
        let (s, b) = plan(&h, &admin, "ik_settle_from_plan", &core2());
        assert_eq!(s, 201, "{left:?}: {b}");
        let id = json(&b)["upgrade_id"].as_str().unwrap().to_owned();
        assert_eq!(latest_of(&h, &id).from_digest, core().0);
    }
}

/// ALLOW (L unknown): the agent reinstalls `from_digest` through the same start path and updater an upgrade uses: a new
/// `started` record to `core()` with the system agent's `dep.upgrade.started` record (action 78) and one updater
/// request for that artifact. DENY while it is in flight: no second revert on later passes, a new plan is refused, and
/// neither digest of the unsettled upgrade can be removed. After the restart onto `core()` the old record settles
/// `reverted_uncommitted`, the revert completes, a new plan is accepted, and `core2()` becomes removable.
#[test]
fn an_unknown_loaded_core_is_reverted_through_the_updater_and_then_settles() {
    use nv_stx_telemetry::audit::kinds::DEP_UPGRADE_STARTED;
    use nv_stx_telemetry::audit::proto::actor::Actor as ActorForm;
    let d = after_boundary("settle-unknown", S::Committing);
    let h = upgrade_host(&d.0, restarted(Loaded::Unknown));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.reconcile_upgrades(true);
    assert_eq!(latest_of(&h, X).state, S::ActivationUncertain);
    p.set_management_ready();
    // the revert: a started record to core(), audited and queued
    let reqs = requests(&d.0);
    assert_eq!(reqs.len(), 1, "one updater request");
    assert_eq!(reqs[0].artifact, core());
    let revert = upgrade_records(&h).pop().unwrap();
    assert_eq!(
        (revert.state, revert.to_digest, revert.from_digest),
        (S::Started, core().0, core().0)
    );
    assert_ne!(revert.upgrade_id.to_text(), X);
    assert_eq!(reqs[0].upgrade_id, revert.upgrade_id);
    let (seq, e) = upgrade_audit(&h).pop().unwrap();
    assert_eq!((e.kind_code, e.action), (DEP_UPGRADE_STARTED, 78));
    assert!(
        matches!(e.actor.as_ref().and_then(|a| a.actor.as_ref()), Some(ActorForm::System(s)) if s.service == "agent")
    );
    same_batch(&h, seq, &revert.upgrade_id.to_text(), S::Started);
    assert_eq!(latest_of(&h, X).state, S::ActivationUncertain);
    // DENY: one revert only, and the unsettled upgrade still blocks plans and keeps both its digests
    p.reconcile_upgrades(false);
    p.reconcile_upgrades(false);
    assert_eq!(requests(&d.0).len(), 1);
    let (_, admin) = tokens(&h);
    let (s, b) = plan(&h, &admin, "ik_settle_unknown_early", &core2());
    refused_in_flight(s, &b);
    for (k, dg) in [
        ("ik_settle_rm_from_01", core()),
        ("ik_settle_rm_to_0001", core2()),
    ] {
        let (s, b) = delete_staged(&h, &admin, k, &dg);
        assert_eq!(
            (s, detail(&b).as_str()),
            (409, "EXT_PACKAGE_REFERENCED"),
            "{dg}: {b}"
        );
    }
    drop(p);
    drop(h);
    // the updater reinstalled core(); the agent restarts onto it
    let h = upgrade_host(&d.0, restarted(Loaded::Known(core().0)));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.reconcile_upgrades(true);
    let x = latest_of(&h, X);
    assert_eq!(
        (x.state, x.loaded_digest_after_restart),
        (S::RevertedUncommitted, Some(core().0))
    );
    assert_settled(&h, X, S::RevertedUncommitted, core().0);
    p.set_management_ready();
    assert_eq!(
        latest_of(&h, &revert.upgrade_id.to_text()).state,
        S::Completed
    );
    let admin = login(&h);
    // ALLOW: core2() is settled out of use (not loaded, not installed, no unsettled upgrade names it)
    let (s, b) = delete_staged(&h, &admin, "ik_settle_rm_to_0002", &core2());
    assert_eq!(s, 204, "{b}");
    // PRESERVE: the core that runs stays
    let (s, _) = delete_staged(&h, &admin, "ik_settle_rm_from_02", &core());
    assert_eq!(s, 409);
    // ALLOW: a new plan, from the reinstalled core
    let (s, b) = plan(&h, &admin, "ik_settle_unknown_after", &core3());
    assert_eq!(s, 201, "{b}");
    let id = json(&b)["upgrade_id"].as_str().unwrap().to_owned();
    assert_eq!(latest_of(&h, &id).from_digest, core().0);
}

/// DENY: a genuinely in-flight upgrade still refuses a second plan and its digests' removal: `installing` with the
/// updater active (R2) and `committing` whose gate is still pending (this process entered it, not ready yet).
#[test]
fn an_upgrade_in_flight_still_refuses_a_second_plan() {
    for (tag, left, active) in [
        ("settle-inflight-installing", S::Installing, Some(true)),
        ("settle-inflight-committing", S::Restarting, Some(false)),
    ] {
        let d = after_boundary(tag, left);
        let mut facts = restarted(Loaded::Known(core2().0));
        facts.updater_active = active;
        let h = upgrade_host(&d.0, facts);
        let p = Arc::clone(h.packages.as_ref().unwrap());
        p.reconcile_upgrades(true);
        p.reconcile_upgrades(false);
        let want = if left == S::Installing {
            S::Installing
        } else {
            S::Committing
        };
        assert_eq!(latest_of(&h, X).state, want, "{tag}");
        let (_, admin) = tokens(&h);
        let (s, b) = plan(&h, &admin, "ik_settle_inflight_01", &core3());
        refused_in_flight(s, &b);
        let (s, _) = delete_staged(&h, &admin, "ik_settle_inflight_rm", &core2());
        assert_eq!(s, 409, "{tag}");
        assert_eq!(queued(&d.0), 0, "{tag}");
    }
}

/// XO addition (2), ALLOW: `from_digest`'s artifact is gone (its kept manifest lost) and the loaded core verifies as an
/// accepted signed core (`core3()`, staged and production-verified): the record settles `superseded_by_loaded` with
/// key 11 = L and a `dep.upgrade.settled` record, the alert `CoreUpgradeArtifactMissing` fires naming the missing
/// digest, and a new plan is accepted from L.
#[test]
fn a_missing_from_artifact_with_a_verified_loaded_core_settles_superseded() {
    let d = after_boundary("settle-superseded", S::ActivationUncertain);
    fs::remove_file(staged_manifest::path(&d.0.join("packages/staged"), &core())).unwrap();
    let h = upgrade_host(&d.0, restarted(Loaded::Known(core3().0)));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.reconcile_upgrades(true);
    let x = latest_of(&h, X);
    assert_eq!(
        (
            x.state,
            x.dep_code.as_deref(),
            x.loaded_digest_after_restart
        ),
        (S::SupersededByLoaded, None, Some(core3().0))
    );
    assert_settled(&h, X, S::SupersededByLoaded, core3().0);
    assert_eq!(queued(&d.0), 0, "nothing can be reinstalled");
    let (_, admin) = tokens(&h);
    let (state, detail_text) = artifact_alert(&h, &admin);
    assert_eq!(state, "firing", "{detail_text}");
    assert!(detail_text.contains(&core().to_string()), "{detail_text}");
    // generations: a supersede counts as a core change, like a completion
    assert_eq!(p.core_facts(), (core3().0, Some(2)));
    let (s, b) = plan(&h, &admin, "ik_settle_superseded", &core2());
    assert_eq!(s, 201, "{b}");
    let id = json(&b)["upgrade_id"].as_str().unwrap().to_owned();
    assert_eq!(latest_of(&h, &id).from_digest, core3().0);
}

/// XO addition (2), DENY: `from_digest`'s artifact is gone and the loaded core does not verify (unknown, or a digest no
/// staged core has): the record stays unsettled with its DEP code, no record or settle audit is written, the alert
/// fires, and a new plan is refused (`InFlight`).
#[test]
fn a_missing_from_artifact_with_an_untrusted_loaded_core_stays_unsettled() {
    for (tag, loaded) in [
        ("settle-untrusted-other", Loaded::Known([7; 32])),
        ("settle-untrusted-unknown", Loaded::Unknown),
    ] {
        let d = after_boundary(tag, S::FailedAfterBoundary);
        fs::remove_file(staged_manifest::path(&d.0.join("packages/staged"), &core())).unwrap();
        let h = upgrade_host(&d.0, restarted(loaded));
        let p = Arc::clone(h.packages.as_ref().unwrap());
        let before = upgrade_records(&h).len();
        p.reconcile_upgrades(true);
        p.set_management_ready();
        p.reconcile_upgrades(false);
        let x = latest_of(&h, X);
        assert_eq!(
            (x.state, x.dep_code.as_deref()),
            (S::FailedAfterBoundary, Some("DEP_LOADED_DIGEST_MISMATCH")),
            "{tag}"
        );
        assert_eq!(
            upgrade_records(&h).len(),
            before,
            "{tag}: nothing journalled"
        );
        assert!(settled_audit(&h).is_empty(), "{tag}");
        assert_eq!(queued(&d.0), 0, "{tag}");
        let (_, admin) = tokens(&h);
        let (state, detail_text) = artifact_alert(&h, &admin);
        assert_eq!(state, "firing", "{tag}: {detail_text}");
        assert!(
            detail_text.contains(&core().to_string()),
            "{tag}: {detail_text}"
        );
        let (s, b) = plan(&h, &admin, "ik_settle_untrusted_01", &core2());
        refused_in_flight(s, &b);
    }
}

// ------------------------------------------- XO ruling on #3905's MAJOR: the 0x0044 from fingerprint of a dpkg core

/// The SHA-256 of the agent executable of the core that went in by `dpkg -i` (never staged: no kept manifest maps it,
/// so L is `Loaded::Unknown`), as `CardSources::exe_sha256` hashes it at agent start.
const EXE_DPKG: [u8; 32] = [0xC1; 32];
/// Another executable: the card runs something else than the core that started the upgrade.
const EXE_OTHER: [u8; 32] = [0xC2; 32];

/// The restart facts of [`restarted`] with this process's executable hash `exe`.
fn restarted_as(loaded: Loaded, exe: Option<[u8; 32]>) -> Facts {
    let mut f = restarted(loaded);
    f.exe_sha256 = exe;
    f
}

/// A card whose running core went in by `dpkg -i`: `core()` staged, then planned and started through the routes by an
/// agent whose executable hashes to `exe` (`None`: not hashable), from the bootstrap core (no upgrade ever completed, so
/// `from_digest` is all zero). Returns the directory, the host (still up) and the upgrade's ID.
fn started_from_dpkg(tag: &str, exe: Option<[u8; 32]>) -> (TmpDir, Arc<ClaimHost>, String) {
    let d = tmp(tag);
    stage(&d.0);
    let mut facts = at(0, 0);
    facts.exe_sha256 = exe;
    let h = upgrade_host(&d.0, facts);
    let (_, admin) = tokens(&h);
    let (s, b) = plan(&h, &admin, "ik_fp_plan_00000001", &core());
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
    let r = latest_of(&h, &id);
    assert_eq!((r.state, r.from_digest), (S::Started, [0; 32]));
    (d, h, id)
}

/// The decoded `0x0044` records of `frames`, with their seqs.
fn fingerprints(
    frames: &[nv_stx_journal::frame::Frame],
) -> Vec<(u64, fpr::CoreUpgradeFromFingerprint)> {
    frames
        .iter()
        .filter(|f| f.record_type == fpr::RECORD_TYPE)
        .map(|f| (f.seq, fpr::decode(&f.payload, f.payload_version).unwrap()))
        .collect()
}

/// WRITE (XO ruling point 2). A start whose `from_digest` is the bootstrap zero journals one `0x0044` record naming the
/// upgrade and this process's executable SHA-256, in the `started` record's own batch: right after it, inside the batch
/// the audit record closes. The plan wrote none. A start from a real digest (an earlier upgrade completed) writes none.
#[test]
fn a_start_from_the_bootstrap_core_journals_its_from_fingerprint_in_the_started_batch() {
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    let (_d, h, id) = started_from_dpkg("fp-write-zero", Some(EXE_DPKG));
    let frames = journal_frames(&h);
    let fps = fingerprints(&frames);
    assert_eq!(
        fps.len(),
        1,
        "one fingerprint, the start's (the plan wrote none)"
    );
    let (seq, fp) = &fps[0];
    assert_eq!(
        (fp.upgrade_id.to_text(), fp.from_exe_sha256),
        (id.clone(), EXE_DPKG)
    );
    let frame = |s: u64| frames.iter().find(|f| f.seq == s).unwrap();
    let started = frame(seq - 1);
    assert_eq!(started.record_type, urec::RECORD_TYPE);
    let r = urec::decode(&started.payload, started.payload_version).unwrap();
    assert_eq!((r.upgrade_id.to_text(), r.state), (id.clone(), S::Started));
    assert_ne!(
        started.flags & FLAG_BATCH_START,
        0,
        "started opens the batch"
    );
    let mid = frame(*seq);
    assert_eq!(
        mid.flags & (FLAG_BATCH_START | FLAG_BATCH_END),
        0,
        "the fingerprint is inside the started batch"
    );
    let audit = frame(seq + 1);
    assert_eq!(audit.record_type, crate::journal::store::AUDIT_RECORD);
    assert_ne!(
        audit.flags & FLAG_BATCH_END,
        0,
        "the audit record closes it"
    );
    // DENY: a start from a real digest writes none (A completed bootstrap -> core(), so the next from is core())
    let d = tmp("fp-write-real");
    stage_these(
        &d.0,
        &[
            (core(), ArtifactKind::Core, CORE_MANIFEST),
            (core2(), ArtifactKind::Core, CORE2_MANIFEST),
        ],
    );
    {
        let h = host(&d.0, card_facts());
        let p = h.packages.as_ref().unwrap();
        let mut j = p.journal.lock().unwrap();
        j.append_batch(&[(
            urec::RECORD_TYPE,
            urec::PAYLOAD_VERSION,
            urec::encode(&record(A, [0; 32], core().0, S::Completed, 0)).unwrap(),
        )])
        .unwrap();
    }
    let mut facts = at(0, 0);
    facts.exe_sha256 = Some(EXE_DPKG);
    let h = upgrade_host(&d.0, facts);
    let (_, admin) = tokens(&h);
    let (s, b) = plan(&h, &admin, "ik_fp_plan_real_0001", &core2());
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
    let r = latest_of(&h, &id);
    assert_eq!((r.state, r.from_digest), (S::Started, core().0));
    assert!(
        fingerprints(&journal_frames(&h)).is_empty(),
        "no fingerprint for a real from_digest"
    );
}

/// ALLOW (XO ruling point 3): the first upgrade from a dpkg-installed core failed after the boundary and the old core
/// runs again: L is unknown, `from_digest` is zero, and this process's executable is the one the start fingerprinted.
/// The record settles `reverted_uncommitted` with key 11 absent (never the executable hash) and `from_digest` still
/// zero, journalled with its `dep.upgrade.settled` record (empty loaded digest) in its batch; nothing is reinstalled,
/// the `CoreUpgradeArtifactMissing` alert is ok, and a new plan is accepted, again from the bootstrap core.
#[test]
fn a_failed_first_upgrade_from_a_dpkg_core_settles_by_its_from_fingerprint() {
    let (d, h, id) = started_from_dpkg("fp-allow", Some(EXE_DPKG));
    drop(h);
    let h = upgrade_host(&d.0, restarted_as(Loaded::Unknown, Some(EXE_DPKG)));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.reconcile_upgrades(true);
    assert_eq!(latest_of(&h, &id).state, S::ActivationUncertain);
    p.set_management_ready();
    let x = latest_of(&h, &id);
    assert_eq!(
        (
            x.state,
            x.dep_code.as_deref(),
            x.loaded_digest_after_restart,
            x.from_digest
        ),
        (S::RevertedUncommitted, None, None, [0; 32])
    );
    assert_settled_with(&h, &id, S::RevertedUncommitted, &[]);
    let (_, _, m) = settled_audit(&h).pop().unwrap();
    assert_eq!(m.from_digest, vec![0; 32], "from stays zero on the wire");
    assert_eq!(
        requests(&d.0).len(),
        1,
        "only the start's request; nothing reinstalled"
    );
    let admin = login(&h);
    let (state, detail_text) = artifact_alert(&h, &admin);
    assert_eq!(state, "ok", "{detail_text}");
    let (s, b) = plan(&h, &admin, "ik_fp_allow_plan_0001", &core());
    assert_eq!(s, 201, "{b}");
    let next = json(&b)["upgrade_id"].as_str().unwrap().to_owned();
    assert_eq!(latest_of(&h, &next).from_digest, [0; 32]);
}

/// DENY (XO ruling points 3-4): the fingerprint does not decide unless it exists and matches this process's executable.
/// A different executable, no fingerprint journalled (the starting agent could not hash itself), or no hash now: the
/// record stays unsettled (`activation_uncertain`), no `dep.upgrade.settled` record, nothing is completed or
/// reinstalled, the `CoreUpgradeArtifactMissing` alert fires, and a new plan is refused: #3905's behaviour.
#[test]
fn a_from_fingerprint_that_does_not_match_leaves_the_upgrade_unsettled() {
    for (tag, at_start, now) in [
        ("fp-deny-other-exe", Some(EXE_DPKG), Some(EXE_OTHER)),
        ("fp-deny-none-recorded", None, Some(EXE_DPKG)),
        ("fp-deny-unhashable", Some(EXE_DPKG), None),
    ] {
        let (d, h, id) = started_from_dpkg(tag, at_start);
        drop(h);
        let h = upgrade_host(&d.0, restarted_as(Loaded::Unknown, now));
        let p = Arc::clone(h.packages.as_ref().unwrap());
        p.reconcile_upgrades(true);
        p.set_management_ready();
        p.reconcile_upgrades(false);
        let x = latest_of(&h, &id);
        assert_eq!(
            (x.state, x.loaded_digest_after_restart),
            (S::ActivationUncertain, None),
            "{tag}"
        );
        assert!(settled_audit(&h).is_empty(), "{tag}");
        assert!(
            upgrade_records(&h)
                .iter()
                .all(|r| r.upgrade_id.to_text() == id && r.state != S::Completed),
            "{tag}: nothing completes, no revert starts"
        );
        assert_eq!(requests(&d.0).len(), 1, "{tag}: nothing reinstalled");
        let admin = login(&h);
        let (state, detail_text) = artifact_alert(&h, &admin);
        assert_eq!(state, "firing", "{tag}: {detail_text}");
        let (s, b) = plan(&h, &admin, "ik_fp_deny_plan_0001", &core());
        refused_in_flight(s, &b);
    }
}

/// OLDER-READER (XO ruling point 1): `0x0044` is not critical, so a reader that does not know it skips it. The real
/// journal a bootstrap start wrote opens WRITABLE, every frame kept byte for byte, under the frozen 0.43 reader
/// (`journal::old_reader::open043`, the byte-exact 12bfd9671 codec, whose `KNOWN_TYPES` lacks `0x0044`) and under
/// today's scan. The paired negative, through the same 0.43 scan: the same payload as a critical `0x8044` frame makes the
/// journal read-only (`UnknownCritical`), which is why the type is not critical.
#[test]
fn an_older_reader_keeps_a_journal_holding_a_from_fingerprint_writable() {
    use crate::journal::old_reader::{Old, open043};
    let (d, h, _id) = started_from_dpkg("fp-old-reader", Some(EXE_DPKG));
    let frames = journal_frames(&h);
    drop(h);
    let fp_frame = frames
        .iter()
        .find(|f| f.record_type == fpr::RECORD_TYPE)
        .unwrap()
        .clone();
    let Old::Writable(old) = open043(&d.0.join("journal")) else {
        panic!("the 0.43 reader must open the journal writable");
    };
    assert!(
        old.contains(&(
            fp_frame.flags,
            fp_frame.seq,
            fp_frame.record_type,
            fp_frame.payload_version,
            fp_frame.payload.clone()
        )),
        "the 0.43 reader keeps the 0x0044 frame"
    );
    assert_eq!(
        old.iter().map(|f| f.1).max(),
        frames.iter().map(|f| f.seq).max(),
        "and every frame after it"
    );
    // today's reader: a fresh store over the same directory is writable and holds the frame
    let s = Store::open_settled(&d.0.join("journal"), *node().as_bytes()).unwrap();
    assert!(s.read_only().is_none());
    assert!(s.frames().contains(&fp_frame));
    drop(s);
    // the paired negative through the 0.43 scan: bit 15 set is an unknown critical type
    let seg = |ty: u16| -> Vec<u8> {
        [
            crate::frame::Frame {
                flags: 0,
                seq: 1,
                record_type: crate::frame::JOURNAL_HEADER,
                payload_version: 1,
                payload: vec![1; 5],
            },
            crate::frame::Frame {
                flags: crate::frame::FLAG_BATCH_START | crate::frame::FLAG_BATCH_END,
                seq: 2,
                record_type: ty,
                payload_version: fp_frame.payload_version,
                payload: fp_frame.payload.clone(),
            },
        ]
        .iter()
        .flat_map(|f| f.encode().unwrap())
        .collect()
    };
    let keeps = seg(fpr::RECORD_TYPE);
    let r = crate::recover::scan(&[keeps.as_slice()]);
    assert_eq!(r.state, crate::recover::State::Writable);
    assert_eq!(r.frames.len(), 2);
    let critical = seg(fpr::RECORD_TYPE | 0x8000);
    assert!(matches!(
        crate::recover::scan(&[critical.as_slice()]).state,
        crate::recover::State::ReadOnly(crate::recover::ReadOnly::UnknownCritical {
            record_type: 0x8044
        })
    ));
}

/// COMPACTION (XO ruling point 5): `Store::compact` with the `0x0044` owner keeps the fingerprint while its upgrade is
/// unsettled (it still settles from it after the compaction) and drops it once the upgrade is settled; the journal
/// reopens writable each time.
#[test]
fn compaction_keeps_a_from_fingerprint_until_its_upgrade_settles() {
    use crate::upgrade::fingerprint::FromFingerprintFold;
    let (d, h, id) = started_from_dpkg("fp-compact", Some(EXE_DPKG));
    drop(h);
    let compact = |what: &str| -> Vec<(u64, fpr::CoreUpgradeFromFingerprint)> {
        let j = d.0.join("journal");
        let mut s = Store::open_settled(&j, *node().as_bytes()).unwrap();
        let owner = FromFingerprintFold::of(s.frames());
        let r = s.compact(&[&owner, &BootstrapFold]);
        assert!(matches!(r, Ok(Some(_))), "{what}: {r:?}");
        drop(s);
        let s = Store::open_settled(&j, *node().as_bytes()).unwrap();
        assert!(s.read_only().is_none(), "{what}");
        fingerprints(s.frames())
    };
    // unsettled (started): kept
    let kept = compact("unsettled");
    assert_eq!(kept.len(), 1);
    assert_eq!(
        (kept[0].1.upgrade_id.to_text(), kept[0].1.from_exe_sha256),
        (id.clone(), EXE_DPKG)
    );
    // the restart after the failed install settles it from the kept fingerprint
    let h = upgrade_host(&d.0, restarted_as(Loaded::Unknown, Some(EXE_DPKG)));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.reconcile_upgrades(true);
    assert_eq!(latest_of(&h, &id).state, S::ActivationUncertain);
    // still unsettled: a compaction now keeps it too
    drop(p);
    drop(h);
    assert_eq!(compact("activation_uncertain").len(), 1);
    let h = upgrade_host(&d.0, restarted_as(Loaded::Unknown, Some(EXE_DPKG)));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    p.reconcile_upgrades(true);
    p.set_management_ready();
    assert_eq!(latest_of(&h, &id).state, S::RevertedUncommitted);
    drop(p);
    drop(h);
    // settled: dropped, and the settled record stays
    assert!(compact("settled").is_empty(), "dropped once settled");
    let h = upgrade_host(&d.0, restarted_as(Loaded::Unknown, Some(EXE_DPKG)));
    assert_eq!(latest_of(&h, &id).state, S::RevertedUncommitted);
}
