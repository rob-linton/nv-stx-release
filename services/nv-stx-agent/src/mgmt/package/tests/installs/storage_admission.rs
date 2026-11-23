//! Storage admission without an agent restart, PR2 (the XO's q134): `/v1/system/service-upgrades` for `data-service`
//! (`super::super::super::service_upgrades`, module doc "data-service") over a real packages store and host journal.
//! `InstallRelease` is answered by the fake helper thread (`FakeHelper`, the test's queue `d/hq`); the storage
//! launcher the store reaches (`PackageHost::set_storage_launcher`, as `lifecycle::serve` attaches it) is the
//! production `StorageLauncher` over the same host journal, with a stub helper port that records every request it
//! takes, stub systemd and `roles/storage` readers, and the production storage SCC handle.
//!
//! The independent side of each check is the journal and the helper requests: the `0x0040` revs and the `0x0084`
//! `RoleActivation` records decoded with their own codecs, the requests both helpers took, and whether the SCC holds
//! a launch token; never the route's own answer alone.

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicU32;

use nv_stx_config::helper::{ActivationTarget, UnitOp};
use nv_stx_config::role_activation::{self, ActivationState, RoleActivation};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::topology::ServiceRole;

use super::service_upgrades::{
    plan, plan_body, revs, settled_upgrade, show, start, su_ops, upgrade_id,
};
use super::*;
use crate::mgmt::cluster_session::SupervisorStorageScc;
use crate::mgmt::kms_launch::{HelperPort, Launched, RoleDisk, UnitState};
use crate::mgmt::launch_copy::LaunchCopies;
use crate::mgmt::storage_launch::{
    AtStart, Relaunch, STORAGE_UNIT, StorageLauncher, StorageRelease,
};
use crate::mgmt::unit_requests::Answered;

/// A data-service staged record's manifest bytes (the record is journalled by hand; its digest is their SHA-256). It
/// lists the storage role's unit, as every storage release does (`xtask package-service`): since S4.22 storage and the
/// lb share the kind, and the route reads the role from that list (`service_upgrades::data_role`).
const DS: &[u8] = br#"{"artifact_kind":"data-service","name":"nv-stx-storage","units":[{"unit":"nv-stx-storage.service"}]}"#;
const KMS: &[u8] = br#"{"artifact_kind":"kms-service","name":"nv-stx-kms"}"#;
/// The release a PR1-adopted card's link names (never staged here).
const A: ArtifactDigest = ArtifactDigest([0xa1; 32]);

fn ds() -> ArtifactDigest {
    ArtifactDigest(sha256(DS))
}

/// The storage launcher's helper port: records every request and answers `Executed`, except an `ActivateGeneration`
/// while `refuse_activation` is set (refused, as the helper refuses a generation conflict) and the next
/// `silent_launches` token-bearing launches (no result). `on_launch`, when set, runs once inside the next
/// token-bearing launch, before it is answered (a request arriving while that launch is in flight).
#[derive(Default)]
struct RolePort {
    seen: Mutex<Vec<HelperRequest>>,
    refuse_activation: AtomicBool,
    /// `ActivateGeneration` gets no result (the agent stopped before the answer: `activating` stands).
    silent_activation: AtomicBool,
    silent_launches: AtomicU32,
    on_launch: Mutex<Option<Box<dyn FnMut() + Send>>>,
}

impl HelperPort for RolePort {
    fn submit(&self, req: &HelperRequest) -> Answered {
        self.seen.lock().unwrap().push(req.clone());
        if matches!(
            &req.action,
            HelperAction::UnitControl {
                instance_token: Some(_),
                ..
            }
        ) {
            let hook = self.on_launch.lock().unwrap().take();
            if let Some(mut f) = hook {
                f();
            }
        }
        match &req.action {
            HelperAction::ActivateGeneration { .. }
                if self.refuse_activation.load(Ordering::SeqCst) =>
            {
                Answered::Refused(
                    Some("DEP_GENERATION_CONFLICT".into()),
                    "fake helper: expected generation 0, but role storage is at generation 3"
                        .into(),
                )
            }
            HelperAction::ActivateGeneration { .. }
                if self.silent_activation.load(Ordering::SeqCst) =>
            {
                Answered::NoResult("no result within the wait".into())
            }
            HelperAction::UnitControl {
                instance_token: Some(_),
                ..
            } if self
                .silent_launches
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok() =>
            {
                Answered::NoResult("no result within the wait".into())
            }
            _ => Answered::Executed,
        }
    }
}

struct Units(Mutex<Option<bool>>);
impl UnitState for Units {
    fn active(&self, _: &str) -> Option<bool> {
        *self.0.lock().unwrap()
    }
    fn account_installed(&self, _: ServiceRole) -> bool {
        true
    }
}

/// The stub `roles/storage/{active,generation}` reader.
struct Disk(Mutex<(Option<ArtifactDigest>, u64)>);
impl RoleDisk for Disk {
    fn observe(&self) -> Result<(Option<ArtifactDigest>, u64), String> {
        Ok(*self.0.lock().unwrap())
    }
}

struct Release(Option<ArtifactDigest>);
impl StorageRelease for Release {
    fn admitted(&self) -> Result<ArtifactDigest, String> {
        self.0
            .ok_or_else(|| "roles/storage/active: No such file or directory".to_owned())
    }
}

/// A storage card's launcher over `h`'s host journal, attached to its packages store.
struct Storage {
    port: Arc<RolePort>,
    units: Arc<Units>,
    disk: Arc<Disk>,
    scc: Arc<SupervisorStorageScc>,
    launcher: Arc<StorageLauncher>,
}

/// Attaches a storage launcher to `h`'s packages store: `roles/storage` read as `disk`, the helper's reader admitting
/// `release`, systemd reporting the unit not active.
fn storage(
    h: &Arc<ClaimHost>,
    d: &Path,
    disk: (Option<ArtifactDigest>, u64),
    release: Option<ArtifactDigest>,
) -> Storage {
    storage_with(h, d, disk, release, true)
}

/// [`storage`], attached to the packages store only when `attach` (else as `lifecycle::serve` holds it before its
/// start has returned: `StorageLauncher::run_at_start` attaches it).
fn storage_with(
    h: &Arc<ClaimHost>,
    d: &Path,
    disk: (Option<ArtifactDigest>, u64),
    release: Option<ArtifactDigest>,
    attach: bool,
) -> Storage {
    storage_preset(h, d, disk, release, attach, None)
}

/// [`storage_with`] under an admitted preset whose drop-ins are `dropins` (`None`: no preset, as before S4.27).
fn storage_preset(
    h: &Arc<ClaimHost>,
    d: &Path,
    disk: (Option<ArtifactDigest>, u64),
    release: Option<ArtifactDigest>,
    attach: bool,
    dropins: Option<crate::mgmt::unit_requests::PresetDropins>,
) -> Storage {
    let p = h.packages.as_ref().unwrap();
    let state = d.join("agent-state");
    fs::create_dir_all(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let port = Arc::new(RolePort::default());
    let units = Arc::new(Units(Mutex::new(Some(false))));
    let disk = Arc::new(Disk(Mutex::new(disk)));
    let scc = Arc::new(SupervisorStorageScc::new(
        d.join("supervisor/storage/supervisor.sock"),
    ));
    let launcher = Arc::new(StorageLauncher {
        scc: Arc::clone(&scc),
        journal: Arc::clone(&p.journal),
        helper: port.clone(),
        release: Arc::new(Release(release)),
        disk: disk.clone(),
        units: units.clone(),
        copies: Arc::new(LaunchCopies::below(
            &state,
            Some(nv_stx_net::proc_ids::current().unwrap()),
        )),
        node: node(),
        epoch: Arc::new(|| DevelopmentEpoch::new(1)),
        config: None,
        native: None,
        dropins,
        worker_units: &[],
        relaunch: Relaunch::with_pause(Duration::from_millis(1)),
    });
    if attach {
        p.set_storage_launcher(Arc::clone(&launcher));
    }
    Storage {
        port,
        units,
        disk,
        scc,
        launcher,
    }
}

impl Storage {
    fn requests(&self) -> Vec<HelperRequest> {
        self.port.seen.lock().unwrap().clone()
    }
}

/// The storage `RoleActivation` records of `h`'s journal with their seqs, decoded with the one codec.
fn role_records(h: &Arc<ClaimHost>) -> Vec<(u64, RoleActivation)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == role_activation::RECORD_TYPE)
        .map(|f| {
            (
                f.seq,
                role_activation::decode(&f.payload, f.payload_version).unwrap(),
            )
        })
        .filter(|(_, r)| r.role == ServiceRole::Storage)
        .collect()
}

fn srec(state: ActivationState, artifact: ArtifactDigest, generation: u64) -> RoleActivation {
    RoleActivation {
        role: ServiceRole::Storage,
        artifact,
        generation: std::num::NonZeroU64::new(generation).unwrap(),
        state,
    }
}

/// What a storage request asks: ("stop" | "launch" | "activate", journal_seq, release or artifact, expected generation).
fn shape(r: &HelperRequest) -> (&'static str, u64, ArtifactDigest, Option<u64>) {
    match &r.action {
        HelperAction::UnitControl {
            unit,
            op: UnitOp::Stop,
            expected_release,
            instance_token: None,
        } if unit.as_str() == STORAGE_UNIT => ("stop", r.journal_seq, *expected_release, None),
        HelperAction::UnitControl {
            unit,
            op: UnitOp::Restart,
            expected_release,
            instance_token: Some(_),
        } if unit.as_str() == STORAGE_UNIT => ("launch", r.journal_seq, *expected_release, None),
        HelperAction::ActivateGeneration {
            target: ActivationTarget::Role(ServiceRole::Storage),
            artifact,
            generation,
        } => ("activate", r.journal_seq, *artifact, Some(*generation)),
        other => panic!("not a storage request: {other:?}"),
    }
}

/// The seq of the upgrade `id`'s `running` rev.
fn running_seq(h: &Arc<ClaimHost>, id: &str) -> u64 {
    let id = OperationId::parse_text(id).unwrap();
    su_ops(h)
        .into_iter()
        .find(|(_, r)| r.operation_id == id && r.state == OperationState::Running)
        .unwrap()
        .0
}

/// Plans and starts the data-service upgrade of `ds()` as the administrator; returns its ID and the start's status.
fn plan_and_start(h: &Arc<ClaimHost>, admin: &str, n: u32) -> (String, u16) {
    let (s, _, b) = plan(
        h,
        Some(admin),
        &format!("ik_storage_admit_plan_{n:05}"),
        &plan_body("data-service", &ds().to_string()),
    );
    assert_eq!(s, 201, "{b}");
    assert_eq!(json(&b)["request"]["artifact_kind"], "data-service", "{b}");
    let id = upgrade_id(&b);
    let (s, _, b) = start(
        h,
        Some(admin),
        &format!("ik_storage_admit_start_{n:04}"),
        &id,
    );
    assert_eq!(json(&b)["state"], "installing", "{b}");
    (id, s)
}

/// The XO's q134, ALLOW end to end: storage is admitted after the agent's start, with no agent restart. The agent's
/// start ran first (no storage record and no link: nothing launched, no request). The data-service upgrade is
/// planned (201) and started (202) and settles `activated`, never `installed`. The fake helper took one
/// `InstallRelease` of the release; the launcher's helper took exactly the role `Stop` (no token), the
/// `ActivateGeneration { role: storage }` of the release at expected generation 0, bound to the `activating` record
/// journalled after the `running` rev, and one `UnitControl` launch (a restart with a token) bound to the `active`
/// record. The journal holds exactly `activating{1}` then `active{1}` (the agent's start was not re-run: no second
/// reconciliation, no adopt record, no other launch), the operation's revs are queued, running, succeeded, and the
/// storage SCC holds the launch's token. Nothing is owed to the relaunch ticker.
#[test]
fn admission_after_agent_start_launches_storage_with_no_agent_restart() {
    use ActivationState::{Activating, Active};
    let d = tmp("storage-admit");
    stage_releases(&d.0, &[(ArtifactKind::DataService, DS, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let st = storage(&h, &d.0, (None, 0), None);
    // the agent's start: nothing admitted, nothing launched
    assert!(matches!(st.launcher.start(), AtStart::NotAdmitted(_)));
    assert!(st.requests().is_empty());
    assert!(!st.scc.holds_launch());
    let (id, s) = plan_and_start(&h, &admin, 1);
    assert_eq!(s, 202);
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "activated", "{v}");
    assert_eq!(v["lifecycle_state"], "activated");
    assert!(v.get("installed_path").is_none(), "{v}");
    assert!(v.get("failure").is_none(), "{v}");
    assert_eq!(
        revs(&h, &id),
        vec![
            (1, OperationState::Queued),
            (2, OperationState::Running),
            (3, OperationState::Succeeded)
        ]
    );
    let running = running_seq(&h, &id);
    // the install
    assert_eq!(
        helper
            .seen
            .lock()
            .unwrap()
            .clone()
            .iter()
            .map(|r| r.action.clone())
            .collect::<Vec<_>>(),
        vec![HelperAction::InstallRelease { artifact: ds() }]
    );
    // the activation, journal first, then the launch
    let recs = role_records(&h);
    assert_eq!(recs.len(), 2, "{recs:?}");
    assert_eq!(recs[0].1, srec(Activating, ds(), 1));
    assert_eq!(recs[1].1, srec(Active, ds(), 1));
    assert!(recs[0].0 > running, "activating before the running rev");
    let reqs: Vec<_> = st.requests().iter().map(shape).collect();
    assert_eq!(reqs.len(), 3, "{reqs:?}");
    assert_eq!((reqs[0].0, reqs[0].2), ("stop", ds()));
    assert_eq!(reqs[1], ("activate", recs[0].0, ds(), Some(0)));
    assert_eq!(reqs[2], ("launch", recs[1].0, ds(), None));
    assert!(st.scc.holds_launch(), "no launch token is held");
    assert!(!st.launcher.launch_is_owed());
    // the view stays activated
    let (s, _, b) = show(&h, Some(&admin), &id);
    assert_eq!(
        (s, json(&b)["state"].as_str()),
        (200, Some("activated")),
        "{b}"
    );
}

/// DENY: a running storage is never stopped or restarted by this route. With systemd reporting
/// nv-stx-storage.service active, the plan is refused `ERR_FAILED_PREREQUISITE`; so is the start of an upgrade planned
/// while it was not. Each journals nothing (no `0x0040` rev, no `RoleActivation` record) and queues nothing (no
/// `InstallRelease`, no `UnitControl`). A systemd that cannot say is refused the same way. PRESERVE: the planned
/// upgrade is still `planned`.
#[test]
fn a_running_storage_is_not_restarted_and_the_route_refuses() {
    let d = tmp("storage-running");
    stage_releases(&d.0, &[(ArtifactKind::DataService, DS, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let st = storage(&h, &d.0, (None, 0), None);
    let body = plan_body("data-service", &ds().to_string());
    for state in [Some(true), None] {
        *st.units.0.lock().unwrap() = state;
        let before = journal_frames(&h).len();
        let (s, _, b) = plan(&h, Some(&admin), "ik_storage_running_plan_1", &body);
        assert!(s >= 400, "{state:?}: {s} {b}");
        assert_eq!(detail(&b), "ERR_FAILED_PREREQUISITE", "{state:?}: {b}");
        assert_eq!(journal_frames(&h).len(), before, "{state:?}: journalled");
    }
    // planned while storage was stopped, started while it runs
    *st.units.0.lock().unwrap() = Some(false);
    let (s, _, b) = plan(&h, Some(&admin), "ik_storage_running_plan_2", &body);
    assert_eq!(s, 201, "{b}");
    let id = upgrade_id(&b);
    *st.units.0.lock().unwrap() = Some(true);
    let before = journal_frames(&h).len();
    let (_, _, b) = start(&h, Some(&admin), "ik_storage_running_start", &id);
    assert_eq!(detail(&b), "ERR_FAILED_PREREQUISITE", "{b}");
    assert_eq!(journal_frames(&h).len(), before, "the start journalled");
    std::thread::sleep(Duration::from_millis(50));
    assert!(helper.verbs().is_empty(), "{:?}", helper.verbs());
    assert_eq!(queued(&d.0), 0);
    assert!(st.requests().is_empty(), "{:?}", st.requests());
    assert!(role_records(&h).is_empty());
    assert_eq!(revs(&h, &id), vec![(1, OperationState::Queued)]);
}

/// SEAM-14 INV-AUZ-13 and SEAM-17 node authority, for a data-service upgrade on a storage card. DENY: no session is
/// 401 and the claim's restricted session 403 `AUZ_DENIED` on the plan and the start; the cluster listener is 503
/// `AUZ_DEPENDENCY_UNAVAILABLE` even with the administrator's token. None journals or queues anything. ALLOW: the
/// administrator's session plans (201) and starts (202), and the upgrade settles `activated`.
#[test]
fn the_data_service_route_needs_an_unrestricted_node_admin_on_the_node_listener() {
    let d = tmp("storage-authz");
    stage_releases(&d.0, &[(ArtifactKind::DataService, DS, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, executes);
    let (restricted, admin) = tokens(&h);
    let st = storage(&h, &d.0, (None, 0), None);
    let body = plan_body("data-service", &ds().to_string());
    let id = "op_00000000000000000000000001";
    let before = journal_frames(&h).len();
    for (who, token, status, code) in [
        ("no session", None, 401, "AUZ_TOKEN_INVALID"),
        ("restricted", Some(restricted.as_str()), 403, "AUZ_DENIED"),
    ] {
        for (route, (s, _, b)) in [
            ("plan", plan(&h, token, "ik_storage_authz_plan_01", &body)),
            ("start", start(&h, token, "ik_storage_authz_start_1", id)),
        ] {
            assert_eq!(
                (s, detail(&b)),
                (status, code.to_owned()),
                "{who} {route}: {b}"
            );
        }
    }
    let (s, r) = ask_cluster(
        &h,
        request(
            "POST",
            nv_stx_mgmt_api::service_upgrade::SERVICE_UPGRADES_PATH,
            Some(&admin),
            "idempotency-key: ik_storage_authz_plan_02\r\n",
            &body,
        ),
    );
    assert_eq!(
        (s, detail(&r)),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{r}"
    );
    assert_eq!(
        journal_frames(&h).len(),
        before,
        "a refusal journals nothing"
    );
    assert_eq!(queued(&d.0), 0);
    assert!(st.requests().is_empty());
    let (id, s) = plan_and_start(&h, &admin, 3);
    assert_eq!(s, 202);
    assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "activated");
}

/// Kind gating (SEAM-17 §3.12). ALLOW: `data-service` naming a staged data-service is planned (201) on a storage card.
/// DENY, each journalling and queueing nothing: `kms-service` is still 501 `ERR_UNSUPPORTED` on `artifact_kind` (even
/// naming a staged kms-service); `data-service` naming a staged kms-service is 422 on `staged_artifact_digest`; and on a
/// node with no storage launcher attached (not a storage card), `data-service` is `ERR_FAILED_PREREQUISITE`.
#[test]
fn data_service_is_accepted_and_kms_service_is_still_unsupported() {
    let d = tmp("storage-kinds");
    stage_releases(
        &d.0,
        &[
            (ArtifactKind::DataService, DS, "1.0.0"),
            (ArtifactKind::KmsService, KMS, "1.0.0"),
        ],
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let kms = ArtifactDigest(sha256(KMS)).to_string();
    let before = journal_frames(&h).len();
    // no launcher attached: not a storage card
    let (_, _, b) = plan(
        &h,
        Some(&admin),
        "ik_storage_kinds_plan_001",
        &plan_body("data-service", &ds().to_string()),
    );
    assert_eq!(detail(&b), "ERR_FAILED_PREREQUISITE", "{b}");
    let _st = storage(&h, &d.0, (None, 0), None);
    for (n, (kind, digest, status, code, field)) in [
        (
            "kms-service",
            kms.clone(),
            501,
            "ERR_UNSUPPORTED",
            "artifact_kind",
        ),
        (
            "kms-service",
            ds().to_string(),
            501,
            "ERR_UNSUPPORTED",
            "artifact_kind",
        ),
        (
            "data-service",
            kms,
            422,
            "MGT_FIELD_INVALID",
            "staged_artifact_digest",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (s, _, b) = plan(
            &h,
            Some(&admin),
            &format!("ik_storage_kinds_plan_1{n:02}"),
            &plan_body(kind, &digest),
        );
        let p = json(&b);
        assert_eq!(
            (s, p["detail_code"].as_str()),
            (status, Some(code)),
            "{kind}: {b}"
        );
        assert_eq!(p["field_errors"][0]["field_id"], field, "{kind}: {b}");
    }
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(queued(&d.0), 0, "nothing queued");
    let (s, _, b) = plan(
        &h,
        Some(&admin),
        "ik_storage_kinds_plan_200",
        &plan_body("data-service", &ds().to_string()),
    );
    assert_eq!(s, 201, "{b}");
    assert_eq!(json(&b)["state"], "planned");
}

/// Retry, through the route: the activation's launch gets no helper result. The activation itself is done (`active`
/// journalled, the upgrade `activated`), no token is held and a launch is owed; once the helper answers, the relaunch
/// ticker's look relaunches storage bound to the same `active` record and the SCC holds the token, with nothing owed.
#[test]
fn a_launch_with_no_result_is_owed_and_relaunched_once_the_helper_answers() {
    let d = tmp("storage-owed");
    stage_releases(&d.0, &[(ArtifactKind::DataService, DS, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let st = storage(&h, &d.0, (None, 0), None);
    st.port.silent_launches.store(1, Ordering::SeqCst);
    let (id, _) = plan_and_start(&h, &admin, 4);
    assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "activated");
    let active = role_records(&h).last().unwrap().0;
    assert!(!st.scc.holds_launch());
    assert!(st.launcher.launch_is_owed());
    let n = st.requests().len();
    // `roles/storage` now reads as the helper's activation left it: the release at generation 1
    *st.disk.0.lock().unwrap() = (Some(ds()), 1);
    assert_eq!(
        st.launcher.relaunch_owed(),
        Some(AtStart::Launch(Launched::Held))
    );
    let more: Vec<_> = st.requests()[n..].iter().map(shape).collect();
    assert_eq!(more, [("launch", active, ds(), None)]);
    assert!(st.scc.holds_launch());
    assert!(!st.launcher.launch_is_owed());
}

/// The PR1-adopted card (generation 1, no `generation` file): its journal holds the adopt-on-start record
/// `active{storage, A, 1}` and `roles/storage/active` names A. With storage stopped, the route activates the new
/// release at generation 2: `ActivateGeneration` expects generation 1 and is bound to `activating{ds, 2}`, then
/// `active{ds, 2}` and the launch bound to it; the upgrade is `activated`.
#[test]
fn an_adopted_card_is_activated_by_the_route_to_generation_2() {
    use ActivationState::{Activating, Active};
    let d = tmp("storage-adopted");
    stage_releases(&d.0, &[(ArtifactKind::DataService, DS, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let st = storage(&h, &d.0, (Some(A), 0), Some(A));
    // the agent's start adopted the link and launched it; then storage stopped
    assert!(matches!(st.launcher.start(), AtStart::Launch(_)));
    assert_eq!(role_records(&h).len(), 1);
    assert_eq!(role_records(&h)[0].1, srec(Active, A, 1));
    let n = st.requests().len();
    let (id, _) = plan_and_start(&h, &admin, 5);
    assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "activated");
    let recs = role_records(&h);
    assert_eq!(
        recs.iter().map(|(_, r)| r.clone()).collect::<Vec<_>>(),
        vec![
            srec(Active, A, 1),
            srec(Activating, ds(), 2),
            srec(Active, ds(), 2)
        ]
    );
    let reqs: Vec<_> = st.requests()[n..].iter().map(shape).collect();
    assert_eq!(reqs.len(), 3, "{reqs:?}");
    assert_eq!(reqs[0].0, "stop");
    assert_eq!(reqs[1], ("activate", recs[1].0, ds(), Some(1)));
    assert_eq!(reqs[2], ("launch", recs[2].0, ds(), None));
    assert!(st.scc.holds_launch());
}

/// SEAM-19 INV-DEP-21, `installed` vs `activated`: a data-service upgrade whose activation the helper refuses
/// (`ActivateGeneration` refused) is `failed` with `DEP_HELPER_REFUSED`, never `activated` (nor `installed`), although
/// its `InstallRelease` was executed; the journal holds `activating` then `failed`, no `active`, and no launch was
/// queued (no earlier release stands). PRESERVE: once the helper takes activations again, a new upgrade of the same
/// release is `activated`.
#[test]
fn a_failed_activation_is_never_reported_activated() {
    use ActivationState::{Activating, Active, Failed};
    let d = tmp("storage-failed");
    stage_releases(&d.0, &[(ArtifactKind::DataService, DS, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let st = storage(&h, &d.0, (None, 0), None);
    st.port.refuse_activation.store(true, Ordering::SeqCst);
    let (id, _) = plan_and_start(&h, &admin, 6);
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "failed", "{v}");
    assert_eq!(v["failure"]["detail_code"], "DEP_HELPER_REFUSED", "{v}");
    assert!(!v.to_string().contains("activated"), "{v}");
    assert_eq!(helper.verbs(), vec!["install_release"]);
    assert_eq!(
        role_records(&h)
            .into_iter()
            .map(|(_, r)| r)
            .collect::<Vec<_>>(),
        vec![srec(Activating, ds(), 1), srec(Failed, ds(), 1)]
    );
    assert!(
        st.requests().iter().all(|r| shape(r).0 != "launch"),
        "a launch was queued"
    );
    assert!(!st.scc.holds_launch());
    // PRESERVE
    st.port.refuse_activation.store(false, Ordering::SeqCst);
    let (id, _) = plan_and_start(&h, &admin, 7);
    assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "activated");
    assert_eq!(role_records(&h).last().unwrap().1, srec(Active, ds(), 2));
}

/// An admitted preset budgeting exactly `services` (one drop-in each), as `storage_launch`'s P2 tests build theirs.
fn preset_rows(services: &[&str]) -> crate::mgmt::unit_requests::PresetDropins {
    let d = nv_stx_config::preset::PresetDropIn {
        preset: "su-test@1".into(),
        allowed_cpus: None,
        cpu_weight: 100,
        cpu_quota_milli: Some(1500),
        memory_high_bytes: 1_879_048_192,
        memory_max_bytes: 2_147_483_648,
        memlock_bytes: 67_108_864,
        tasks_max: 512,
        nofile_max: 262_144,
        io_weight: 100,
    };
    Arc::new(
        services
            .iter()
            .map(|s| ((*s).to_owned(), d.clone()))
            .collect(),
    )
}

/// The XO's MAJOR of 23 Nov 2026 (q134; nv-stx4's r12 bench: the upgrade settled `Succeeded` while storage was never
/// started). DENY: under an admitted preset with no `nv-stx-storage.service` row, the activation is journalled
/// (`activating{1}`, `active{1}`) but the launch is not sent (SEAM-19 INV-DEP-27) and nothing will retry it: the upgrade
/// is `failed` `DEP_PRESET_UNFIT`, never `activated`; no launch request, no token, no relaunch owed, and the operation's
/// last rev (decoded from the journal) is `failed`. ALLOW: the same upgrade under a preset with the storage row
/// installs its drop-in, launches, holds the token and is `activated`.
#[test]
fn an_activation_the_preset_cannot_launch_is_never_reported_activated() {
    use ActivationState::{Activating, Active};
    // DENY
    let d = tmp("storage-unfit");
    stage_releases(&d.0, &[(ArtifactKind::DataService, DS, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let st = storage_preset(
        &h,
        &d.0,
        (None, 0),
        None,
        true,
        Some(preset_rows(&["nv-stx-lb.service"])),
    );
    let (id, _) = plan_and_start(&h, &admin, 9);
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "failed", "{v}");
    assert_eq!(v["failure"]["detail_code"], "DEP_PRESET_UNFIT", "{v}");
    assert!(!v.to_string().contains("activated"), "{v}");
    assert_eq!(
        role_records(&h)
            .into_iter()
            .map(|(_, r)| r)
            .collect::<Vec<_>>(),
        vec![srec(Activating, ds(), 1), srec(Active, ds(), 1)]
    );
    assert!(
        st.requests().iter().all(|r| !matches!(
            r.action,
            HelperAction::UnitControl {
                instance_token: Some(_),
                ..
            } | HelperAction::InstallUnit { .. }
        )),
        "a launch or a drop-in was queued"
    );
    assert!(!st.scc.holds_launch());
    assert!(!st.launcher.launch_is_owed());
    let uid = OperationId::parse_text(&id).unwrap();
    let last = su_ops(&h)
        .into_iter()
        .filter(|(_, r)| r.operation_id == uid)
        .map(|(_, r)| r.state)
        .next_back();
    assert_eq!(last, Some(OperationState::Failed));
    // ALLOW
    let d = tmp("storage-fit");
    stage_releases(&d.0, &[(ArtifactKind::DataService, DS, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let st = storage_preset(
        &h,
        &d.0,
        (None, 0),
        None,
        true,
        Some(preset_rows(&[STORAGE_UNIT, "nv-stx-lb.service"])),
    );
    let (id, _) = plan_and_start(&h, &admin, 10);
    assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "activated");
    assert!(st.requests().iter().any(|r| matches!(
        &r.action,
        HelperAction::InstallUnit { unit, .. } if unit.as_str() == STORAGE_UNIT
    )));
    assert!(st.scc.holds_launch());
    assert!(!st.launcher.launch_is_owed());
}

/// #4109 review M1 (q134): the relaunch ticker's owed flag is each launch's own. An earlier launch left a relaunch owed
/// (here set as a refused restart leaves it, the ticker not yet looking); the next upgrade's launch is not sent (a
/// preset with no storage row). DENY: that upgrade is `failed` `DEP_PRESET_UNFIT`, never `activated` on the stale flag,
/// and nothing is owed after it.
#[test]
fn a_stale_owed_launch_never_turns_a_launch_not_sent_into_activated() {
    let d = tmp("storage-stale-owed");
    stage_releases(&d.0, &[(ArtifactKind::DataService, DS, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let st = storage_preset(
        &h,
        &d.0,
        (None, 0),
        None,
        true,
        Some(preset_rows(&["nv-stx-lb.service"])),
    );
    st.launcher.relaunch.owed.store(true, Ordering::SeqCst);
    let (id, _) = plan_and_start(&h, &admin, 11);
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "failed", "{v}");
    assert_eq!(v["failure"]["detail_code"], "DEP_PRESET_UNFIT", "{v}");
    assert!(!st.scc.holds_launch());
    assert!(!st.launcher.launch_is_owed());
}

/// #4109 review M2 (q134): the agent stops mid-upgrade. Its `ActivateGeneration` got no result, so `activating{1}`
/// stands and the operation is `awaiting_reconciliation`. A new agent over the same journal, under a preset with no
/// storage row, starts: its reconciliation finds the activation completed on disk and journals `active{1}`, and its
/// launch is not sent. DENY: the resumed upgrade settles `failed` `DEP_PRESET_UNFIT`, never `activated`, with no
/// token held and nothing owed; the journal holds `activating{1}`, `active{1}` and the operation's last rev `failed`.
#[test]
fn a_restart_mid_upgrade_whose_launch_is_not_held_settles_failed() {
    use ActivationState::{Activating, Active};
    let d = tmp("storage-restart-unfit");
    stage_releases(&d.0, &[(ArtifactKind::DataService, DS, "1.0.0")]);
    let id = {
        let h = install_host(&d.0, Duration::from_secs(10));
        let _helper = FakeHelper::start(&d.0, executes);
        let (_, admin) = tokens(&h);
        let st = storage(&h, &d.0, (None, 0), None);
        st.port.silent_activation.store(true, Ordering::SeqCst);
        let (id, _) = plan_and_start(&h, &admin, 12);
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
            role_records(&h)
                .into_iter()
                .map(|(_, r)| r)
                .collect::<Vec<_>>(),
            vec![srec(Activating, ds(), 1)]
        );
        id
    };
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, executes);
    let admin = login(&h);
    // the helper's activation did complete on disk before the agent stopped
    let st = storage_preset(
        &h,
        &d.0,
        (Some(ds()), 1),
        Some(ds()),
        false,
        Some(preset_rows(&["nv-stx-lb.service"])),
    );
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let at = st
        .launcher
        .run_at_start(Some(&p), Duration::from_secs(3600));
    assert!(
        matches!(
            at,
            AtStart::Reconciled(_, Some(Launched::NotHeld(_)))
                | AtStart::Launch(Launched::NotHeld(_))
        ),
        "{at:?}"
    );
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "failed", "{v}");
    assert_eq!(v["failure"]["detail_code"], "DEP_PRESET_UNFIT", "{v}");
    assert!(!st.scc.holds_launch());
    assert!(!st.launcher.launch_is_owed());
    assert_eq!(
        role_records(&h)
            .into_iter()
            .map(|(_, r)| r)
            .collect::<Vec<_>>(),
        vec![srec(Activating, ds(), 1), srec(Active, ds(), 1)]
    );
    assert_eq!(
        revs(&h, &id).last().map(|r| r.1),
        Some(OperationState::Failed)
    );
}

/// Review L1, the boot race: the launcher is attached to the packages store only after its start has returned
/// (`StorageLauncher::run_at_start`, the order `lifecycle::serve`'s role-launch thread runs). DENY: a data-service plan
/// made while that start's own launch is in flight (here inside it: the adopted card's restart of A) is refused
/// `ERR_FAILED_PREREQUISITE`, and nothing of it is journalled or queued: the start's one launch is the only storage
/// request, and the journal holds only the adopt-on-start record. ALLOW: once the start has returned, the launcher is
/// attached and the same plan is accepted (201).
#[test]
fn an_admission_before_the_start_returns_is_refused_and_nothing_launches() {
    use ActivationState::Active;
    let d = tmp("storage-boot-race");
    stage_releases(&d.0, &[(ArtifactKind::DataService, DS, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let st = storage_with(&h, &d.0, (Some(A), 0), Some(A), false);
    let body = plan_body("data-service", &ds().to_string());
    let seen: Arc<Mutex<Vec<(u16, String)>>> = Arc::default();
    let (h2, admin2, body2, seen2) = (
        Arc::clone(&h),
        admin.clone(),
        body.clone(),
        Arc::clone(&seen),
    );
    *st.port.on_launch.lock().unwrap() = Some(Box::new(move || {
        let (s, _, b) = plan(&h2, Some(&admin2), "ik_storage_boot_race_plan_1", &body2);
        seen2.lock().unwrap().push((s, detail(&b)));
    }));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    assert!(p.storage_launcher().is_none());
    let at = st
        .launcher
        .run_at_start(Some(&p), Duration::from_secs(3600));
    assert_eq!(at, AtStart::Launch(Launched::Held));
    let during = seen.lock().unwrap().clone();
    assert_eq!(
        during.len(),
        1,
        "the hook did not run inside the start's launch"
    );
    assert_eq!(during[0].1, "ERR_FAILED_PREREQUISITE", "{during:?}");
    let reqs: Vec<_> = st.requests().iter().map(shape).collect();
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    assert_eq!(reqs[0].0, "launch");
    assert_eq!(reqs[0].2, A);
    assert_eq!(
        role_records(&h)
            .into_iter()
            .map(|(_, r)| r)
            .collect::<Vec<_>>(),
        vec![srec(Active, A, 1)]
    );
    assert!(
        su_ops(&h).is_empty(),
        "the refused plan journalled an operation"
    );
    // ALLOW: attached once the start returned
    assert!(p.storage_launcher().is_some());
    let (s, _, b) = plan(&h, Some(&admin), "ik_storage_boot_race_plan_2", &body);
    assert_eq!(s, 201, "{b}");
}

// S4.22 (the XO's option (b); the SEAM-19 co-owner's condition (d), 17 November 2026): the lb shares the kind
// `data-service`, so the route reads the role from the release's kept manifest and dispatches to that role's launcher
// only. The lb launcher here is the production `LbLauncher` over the same host journal, with its own recording helper
// port, stub systemd and `roles/lb` readers, and the production lb SCC handle.

/// An lb release's manifest bytes: the lb role's unit only.
const LBR: &[u8] = br#"{"artifact_kind":"data-service","name":"nv-stx-lb","units":[{"unit":"nv-stx-lb.service"}]}"#;
/// A data-service release naming both role units (ambiguous) and one naming neither.
const BOTH: &[u8] = br#"{"artifact_kind":"data-service","name":"nv-stx-both","units":[{"unit":"nv-stx-storage.service"},{"unit":"nv-stx-lb.service"}]}"#;
const NEITHER: &[u8] = br#"{"artifact_kind":"data-service","name":"nv-stx-none","units":[]}"#;

fn lbr() -> ArtifactDigest {
    ArtifactDigest(sha256(LBR))
}

struct NoLbRelease;
impl crate::mgmt::lb_launch::LbRelease for NoLbRelease {
    fn admitted(&self) -> Result<ArtifactDigest, String> {
        Err("roles/lb/active: No such file or directory".to_owned())
    }
}

/// An lb card's launcher over `h`'s host journal, attached to its packages store: no `roles/lb` link, systemd
/// reporting the unit not active.
struct Lb {
    port: Arc<RolePort>,
    units: Arc<Units>,
    scc: Arc<crate::mgmt::ns_metrics::SupervisorLbScc>,
}

fn lb(h: &Arc<ClaimHost>, d: &Path) -> Lb {
    let p = h.packages.as_ref().unwrap();
    let state = d.join("agent-state-lb");
    fs::create_dir_all(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let port = Arc::new(RolePort::default());
    let units = Arc::new(Units(Mutex::new(Some(false))));
    let scc = Arc::new(crate::mgmt::ns_metrics::SupervisorLbScc::new(
        d.join("supervisor/lb/supervisor.sock"),
    ));
    let launcher = Arc::new(crate::mgmt::lb_launch::LbLauncher {
        scc: Arc::clone(&scc),
        journal: Arc::clone(&p.journal),
        helper: port.clone(),
        release: Arc::new(NoLbRelease),
        trust: Arc::new(crate::mgmt::lb_launch::NoPackages),
        disk: Arc::new(Disk(Mutex::new((None, 0)))),
        units: units.clone(),
        copies: Arc::new(LaunchCopies::below(
            &state,
            Some(nv_stx_net::proc_ids::current().unwrap()),
        )),
        node: node(),
        epoch: Arc::new(|| DevelopmentEpoch::new(1)),
        config: None,
        dropins: None,
        relaunch: Relaunch::with_pause(Duration::from_millis(1)),
    });
    p.set_lb_launcher(launcher);
    Lb { port, units, scc }
}

/// The `RoleActivation` records of `h`'s journal of `role`, decoded with the one codec.
fn role_records_of(h: &Arc<ClaimHost>, role: ServiceRole) -> Vec<RoleActivation> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == role_activation::RECORD_TYPE)
        .map(|f| role_activation::decode(&f.payload, f.payload_version).unwrap())
        .filter(|r| r.role == role)
        .collect()
}

/// What an lb launcher request asks: ("stop" | "launch" | "activate", release or artifact); panics on anything else,
/// so a storage request reaching the lb's port fails the test.
fn lb_shape(r: &HelperRequest) -> (&'static str, ArtifactDigest) {
    match &r.action {
        HelperAction::UnitControl {
            unit,
            op: UnitOp::Stop,
            expected_release,
            instance_token: None,
        } if unit.as_str() == "nv-stx-lb.service" => ("stop", *expected_release),
        HelperAction::UnitControl {
            unit,
            op: UnitOp::Restart,
            expected_release,
            instance_token: Some(_),
        } if unit.as_str() == "nv-stx-lb.service" => ("launch", *expected_release),
        HelperAction::ActivateGeneration {
            target: ActivationTarget::Role(ServiceRole::Lb),
            artifact,
            ..
        } => ("activate", *artifact),
        other => panic!("not an lb request: {other:?}"),
    }
}

/// Plans and starts the data-service upgrade of `digest`; returns its ID and the start's status.
fn plan_and_start_of(
    h: &Arc<ClaimHost>,
    admin: &str,
    n: u32,
    digest: ArtifactDigest,
) -> (String, u16) {
    let (s, _, b) = plan(
        h,
        Some(admin),
        &format!("ik_lb_admit_plan_{n:010}"),
        &plan_body("data-service", &digest.to_string()),
    );
    assert_eq!(s, 201, "{b}");
    let id = upgrade_id(&b);
    let (s, _, _) = start(h, Some(admin), &format!("ik_lb_admit_start_{n:09}"), &id);
    (id, s)
}

/// Condition (d). ALLOW, on a card with both launchers attached: the lb release's upgrade activates the lb only
/// (`activating`/`active` lb records, the lb port's stop, `ActivateGeneration { role: lb }` and launch, its SCC holding
/// the token; no storage record, nothing on the storage port), and the storage release's activates storage only (no
/// further lb record or lb request). Each settles `activated`.
#[test]
fn a_storage_release_activates_storage_only_and_an_lb_release_the_lb_only() {
    use ActivationState::{Activating, Active};
    let d = tmp("lb-admit-dispatch");
    stage_releases(
        &d.0,
        &[
            (ArtifactKind::DataService, DS, "1.0.0"),
            (ArtifactKind::DataService, LBR, "1.0.0"),
        ],
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let _helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let st = storage(&h, &d.0, (None, 0), None);
    let l = lb(&h, &d.0);
    // the lb release: the lb only
    let (id, s) = plan_and_start_of(&h, &admin, 1, lbr());
    assert_eq!(s, 202);
    assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "activated");
    let lb_rec = |state, g| RoleActivation {
        role: ServiceRole::Lb,
        artifact: lbr(),
        generation: std::num::NonZeroU64::new(g).unwrap(),
        state,
    };
    assert_eq!(
        role_records_of(&h, ServiceRole::Lb),
        vec![lb_rec(Activating, 1), lb_rec(Active, 1)]
    );
    assert!(role_records_of(&h, ServiceRole::Storage).is_empty());
    let reqs: Vec<_> = l.port.seen.lock().unwrap().iter().map(lb_shape).collect();
    assert_eq!(
        reqs,
        [("stop", lbr()), ("activate", lbr()), ("launch", lbr())]
    );
    assert!(l.scc.holds_launch());
    assert!(
        st.requests().is_empty(),
        "storage was asked: {:?}",
        st.requests()
    );
    // the storage release: storage only
    let (id, s) = plan_and_start_of(&h, &admin, 2, ds());
    assert_eq!(s, 202);
    assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "activated");
    assert_eq!(
        role_records(&h)
            .into_iter()
            .map(|(_, r)| r)
            .collect::<Vec<_>>(),
        vec![srec(Activating, ds(), 1), srec(Active, ds(), 1)]
    );
    assert_eq!(role_records_of(&h, ServiceRole::Lb).len(), 2);
    assert_eq!(
        l.port.seen.lock().unwrap().len(),
        3,
        "the lb was asked again"
    );
    let reqs: Vec<_> = st.requests().iter().map(shape).collect();
    assert_eq!(reqs.len(), 3, "{reqs:?}");
}

/// Condition (d), DENY: a data-service release naming both role units (ambiguous) or neither is refused at the plan, 422
/// on `staged_artifact_digest`, with nothing journalled and nothing queued on either port. First admission only: with
/// nv-stx-lb.service reported active, the lb release's plan is `ERR_FAILED_PREREQUISITE` and nothing is journalled or
/// queued (a running lb is never stopped); and on a node with no lb launcher attached (not an lb card) the lb release
/// is `ERR_FAILED_PREREQUISITE` too, while the storage release still plans.
#[test]
fn an_ambiguous_or_roleless_release_is_refused_and_a_running_lb_is_not_touched() {
    let d = tmp("lb-admit-deny");
    stage_releases(
        &d.0,
        &[
            (ArtifactKind::DataService, DS, "1.0.0"),
            (ArtifactKind::DataService, LBR, "1.0.0"),
            (ArtifactKind::DataService, BOTH, "1.0.0"),
            (ArtifactKind::DataService, NEITHER, "1.0.0"),
        ],
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    // no lb launcher yet: the lb release is refused, the storage release plans
    let st = storage(&h, &d.0, (None, 0), None);
    let (_, _, b) = plan(
        &h,
        Some(&admin),
        "ik_lb_admit_deny_nolauncher",
        &plan_body("data-service", &lbr().to_string()),
    );
    assert_eq!(detail(&b), "ERR_FAILED_PREREQUISITE", "{b}");
    let l = lb(&h, &d.0);
    let before = journal_frames(&h).len();
    for (n, m) in [BOTH, NEITHER].into_iter().enumerate() {
        let digest = ArtifactDigest(sha256(m));
        let (s, _, b) = plan(
            &h,
            Some(&admin),
            &format!("ik_lb_admit_deny_role_{n:05}"),
            &plan_body("data-service", &digest.to_string()),
        );
        let p = json(&b);
        assert_eq!(
            (s, p["detail_code"].as_str()),
            (422, Some("MGT_FIELD_INVALID")),
            "{b}"
        );
        assert_eq!(
            p["field_errors"][0]["field_id"], "staged_artifact_digest",
            "{b}"
        );
    }
    // a running lb: refused before any write
    *l.units.0.lock().unwrap() = Some(true);
    let (_, _, b) = plan(
        &h,
        Some(&admin),
        "ik_lb_admit_deny_running_1",
        &plan_body("data-service", &lbr().to_string()),
    );
    assert_eq!(detail(&b), "ERR_FAILED_PREREQUISITE", "{b}");
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(queued(&d.0), 0, "nothing queued");
    assert!(l.port.seen.lock().unwrap().is_empty());
    assert!(st.requests().is_empty());
    // PRESERVE: the storage release still plans
    let (s, _, b) = plan(
        &h,
        Some(&admin),
        "ik_lb_admit_deny_storage_ok",
        &plan_body("data-service", &ds().to_string()),
    );
    assert_eq!(s, 201, "{b}");
}
