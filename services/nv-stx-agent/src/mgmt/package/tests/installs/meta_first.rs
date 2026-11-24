//! TPR first install (`super::super::super::meta_first`) through `/v1/system/service-upgrades`, over a real packages
//! store and host journal, the fake helper and a fake host ([`FakeHost`]: `roles/`, systemd, the services directory).
//!
//! The independent side of each check is the journal (the `0x0040` and `RoleActivation` records), the requests the
//! helper took and the bytes on disk, never the route's answer alone.

use std::collections::HashMap;
use std::num::NonZeroU64;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::AtomicU32;

use nv_stx_config::role_activation::{self as ra, ActivationState, RoleActivation};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::OperationId;
use nv_stx_types::topology::ServiceRole;

use super::service_upgrades::{
    NATIVE, PD_RT, START_KEY, SU_KEY, TIKV_RT, gate_view, native, plan, plan_body, settled_upgrade,
    show, start, su_ops, upgrade_id,
};
use super::*;
use crate::mgmt::package::meta_first::{self, Activated, MetaHost, UnitSeen};
use crate::mgmt::package::service_upgrades::Job;

const PD_UNIT: &str = "nv-stx-pd.service";
const TIKV_UNIT: &str = "nv-stx-tikv.service";
const DOWN: UnitSeen = UnitSeen {
    loaded: false,
    active: false,
};
const UP: UnitSeen = UnitSeen {
    loaded: true,
    active: true,
};

/// The host facts double: whether `roles/<dir>/` holds a link, each unit's state (absent: not loaded), the services
/// root, and every wait asked (no wait sleeps). `started` (set by the helper double on a `UnitControl`) turns the
/// restarted unit on.
struct FakeHost {
    links: Mutex<Vec<&'static str>>,
    units: Mutex<HashMap<&'static str, UnitSeen>>,
    root: PathBuf,
    started: Arc<Mutex<Option<&'static str>>>,
    waits: Mutex<Vec<u64>>,
    /// What `unit_enabled` answers, and the units it was asked for.
    enabled: Mutex<Option<bool>>,
    asked_enabled: Mutex<Vec<String>>,
}

impl FakeHost {
    fn new(d: &Path) -> Arc<Self> {
        let root = d.join("services");
        for dir in ["metadata-pd", "metadata-tikv"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        Arc::new(Self {
            links: Mutex::new(Vec::new()),
            units: Mutex::new(HashMap::new()),
            root,
            started: Arc::new(Mutex::new(None)),
            waits: Mutex::new(Vec::new()),
            enabled: Mutex::new(None),
            asked_enabled: Mutex::new(Vec::new()),
        })
    }

    fn unit_is(&self, unit: &'static str, s: UnitSeen) {
        self.units.lock().unwrap().insert(unit, s);
    }
}

impl MetaHost for FakeHost {
    fn role_link(&self, dir: &str) -> Result<bool, String> {
        Ok(self.links.lock().unwrap().contains(&dir))
    }

    fn unit(&self, unit: &str) -> Result<UnitSeen, String> {
        if self.started.lock().unwrap().is_some_and(|s| s == unit) {
            return Ok(UP);
        }
        Ok(self
            .units
            .lock()
            .unwrap()
            .get(unit)
            .copied()
            .unwrap_or(DOWN))
    }

    fn services_root(&self) -> PathBuf {
        self.root.clone()
    }

    fn wait(&self, ms: u64) {
        self.waits.lock().unwrap().push(ms);
    }

    fn unit_enabled(&self, unit: &str) -> Option<bool> {
        self.asked_enabled.lock().unwrap().push(unit.to_owned());
        *self.enabled.lock().unwrap()
    }
}

/// A CP-019 broker double answering every call with `0`'s bytes.
struct Answering(Mutex<Vec<u8>>);

impl crate::mgmt::search::BrokerClient for Answering {
    fn call(&self, _: &[u8]) -> Result<Vec<u8>, crate::mgmt::search::BrokerUnavailable> {
        Ok(self.0.lock().unwrap().clone())
    }
}

/// A fresh host with both member releases staged and `host` attached.
fn first_host(tag: &str) -> (TmpDir, Arc<ClaimHost>, Arc<FakeHost>, String) {
    let d = tmp(tag);
    stage_releases(
        &d.0,
        &[
            (ArtifactKind::ThirdPartyRuntime, TIKV_RT, "8.5.8"),
            (ArtifactKind::ThirdPartyRuntime, PD_RT, "8.5.8"),
        ],
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let host = FakeHost::new(&d.0);
    h.packages.as_ref().unwrap().set_meta_host(host.clone());
    let (_, admin) = tokens(&h);
    (d, h, host, admin)
}

fn dg(m: &[u8]) -> ArtifactDigest {
    ArtifactDigest(sha256(m))
}

fn plan_rt(h: &Arc<ClaimHost>, admin: &str, key: &str, m: &[u8]) -> (u16, String) {
    let (s, _, b) = plan(
        h,
        Some(admin),
        key,
        &plan_body("third-party-runtime", &dg(m).to_string()),
    );
    (s, b)
}

/// Journals one `RoleActivation` record of `role` (generation 1).
fn journal_role(
    h: &Arc<ClaimHost>,
    role: ServiceRole,
    artifact: ArtifactDigest,
    state: ActivationState,
) {
    h.packages
        .as_ref()
        .unwrap()
        .install_txn(|t| {
            Ok(crate::mgmt::role_launch::append(
                t.journal,
                &RoleActivation {
                    role,
                    artifact,
                    generation: NonZeroU64::new(1).unwrap(),
                    state,
                },
            ))
        })
        .unwrap()
        .unwrap();
}

/// Journals an applied desired document whose storage entry names `endpoints` as `metadata.pd_endpoints`.
fn journal_pd_endpoints(h: &Arc<ClaimHost>, endpoints: &[&str]) {
    use nv_stx_config::desired_config as dc;
    let body = serde_json::to_vec(&serde_json::json!({
        "services": [{"service": "storage", "values": {"metadata": {"pd_endpoints": endpoints}}}]
    }))
    .unwrap();
    let doc = dc::check_document(&body).unwrap();
    let bytes = dc::encode(&dc::DesiredRecord {
        document: doc.canonical,
        generation: 1,
        issuer_principal: [0x70; 16],
    })
    .unwrap();
    h.packages
        .as_ref()
        .unwrap()
        .install_txn(|t| {
            t.journal
                .append_batch(&[(dc::RECORD_TYPE, dc::PAYLOAD_VERSION, bytes)])
                .map_err(|_| nv_stx_errors::err::ERR_INTERNAL)
        })
        .unwrap();
}

/// The `RoleActivation` records of `role`: (generation, state).
fn activations(h: &Arc<ClaimHost>, role: ServiceRole) -> Vec<(u64, ActivationState)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == ra::RECORD_TYPE)
        .map(|f| ra::decode(&f.payload, f.payload_version).unwrap())
        .filter(|r| r.role == role)
        .map(|r| (r.generation.get(), r.state))
        .collect()
}

/// A refused plan: `ERR_FAILED_PREREQUISITE`, nothing journalled (every frame), nothing queued for the helper.
fn refused_before_any_write(h: &Arc<ClaimHost>, d: &Path, admin: &str, m: &[u8], why: &str) {
    let before = journal_frames(h).len();
    let (s, b) = plan_rt(h, admin, "ik_tpr_first_refused_01", m);
    assert_eq!(detail(&b), "ERR_FAILED_PREREQUISITE", "{why}: {s} {b}");
    assert_eq!(journal_frames(h).len(), before, "{why}: nothing journalled");
    assert!(su_ops(h).is_empty(), "{why}: no service-upgrade operation");
    assert_eq!(queued(d), 0, "{why}: nothing queued for the helper");
}

/// XO matrix, DENY: each existing-install signal ON ITS OWN (every other one clean) refuses a PD first install with
/// `ERR_FAILED_PREREQUISITE` before any write: (a) a `RoleActivation` record of metadata-pd; (b) `roles/metadata-pd`
/// holding a link; (c) `nv-stx-pd.service` loaded; (d) a CP-019 broker answer; (e) storage's desired
/// `metadata.pd_endpoints` naming a non-loopback PD. ALLOW: a clean host plans (201); so does one whose storage names
/// PD on loopback only (the single-node form, q40).
#[test]
fn tpr_first_install_each_signal_alone_refuses_and_a_clean_host_is_allowed() {
    type Signal = fn(&Arc<ClaimHost>, &FakeHost);
    let signals: [(&str, Signal); 5] = [
        ("(a) role activation", |h, _| {
            journal_role(
                h,
                ServiceRole::MetadataPd,
                dg(PD_RT),
                ActivationState::Active,
            );
        }),
        ("(b) roles link", |_, host| {
            host.links.lock().unwrap().push("metadata-pd");
        }),
        ("(c) unit loaded", |_, host| {
            host.unit_is(
                PD_UNIT,
                UnitSeen {
                    loaded: true,
                    active: false,
                },
            );
        }),
        ("(d) broker answer", |h, _| {
            h.packages
                .as_ref()
                .unwrap()
                .set_broker(Arc::new(Answering(Mutex::new(gate_view(
                    &["127.0.0.1"],
                    1,
                )))));
        }),
        ("(e) pd_endpoints", |h, _| {
            journal_pd_endpoints(h, &["10.0.0.5:2379"]);
        }),
    ];
    for (n, (why, set)) in signals.into_iter().enumerate() {
        let (d, h, host, admin) = first_host(&format!("tpr-first-sig{n}"));
        set(&h, &host);
        refused_before_any_write(&h, &d.0, &admin, PD_RT, why);
    }
    // ALLOW: the clean host
    let (d, h, _host, admin) = first_host("tpr-first-clean");
    let (s, b) = plan_rt(&h, &admin, SU_KEY, PD_RT);
    assert_eq!(s, 201, "{b}");
    assert_eq!(json(&b)["state"], "planned", "{b}");
    assert_eq!(su_ops(&h).len(), 1);
    assert_eq!(queued(&d.0), 0, "a plan asks nothing of the helper");
    // ALLOW: storage names PD on loopback only
    let (_d, h, _host, admin) = first_host("tpr-first-loop");
    journal_pd_endpoints(&h, &["127.0.0.1:2379", "http://[::1]:2379"]);
    let (s, b) = plan_rt(&h, &admin, SU_KEY, PD_RT);
    assert_eq!(s, 201, "{b}");
}

/// XO matrix: TiKV without PD active. DENY on a clean host: no metadata-pd record; metadata-pd `active` in the
/// journal but `nv-stx-pd.service` not active; and the unit active with the role's record `failed`: each
/// `ERR_FAILED_PREREQUISITE`, nothing written. ALLOW: metadata-pd `active` and its unit active plans the TiKV first
/// install (201).
#[test]
fn tpr_first_install_of_tikv_needs_pd_active() {
    let (d, h, host, admin) = first_host("tpr-first-tikv");
    refused_before_any_write(&h, &d.0, &admin, TIKV_RT, "no PD at all");
    journal_role(
        &h,
        ServiceRole::MetadataPd,
        dg(PD_RT),
        ActivationState::Active,
    );
    refused_before_any_write(&h, &d.0, &admin, TIKV_RT, "PD active, its unit not");
    let (d2, h2, host2, admin2) = first_host("tpr-first-tikv-failed");
    journal_role(
        &h2,
        ServiceRole::MetadataPd,
        dg(PD_RT),
        ActivationState::Failed,
    );
    host2.unit_is(PD_UNIT, UP);
    refused_before_any_write(&h2, &d2.0, &admin2, TIKV_RT, "PD failed, its unit active");
    host.unit_is(PD_UNIT, UP);
    let (s, b) = plan_rt(&h, &admin, SU_KEY, TIKV_RT);
    assert_eq!(s, 201, "{b}");
}

/// XO matrix: a mixed state (some signals present, others absent) is `ERR_FAILED_PREREQUISITE`, never a first install
/// and never the roll gate: (a) and (b) without the loaded unit; and a node that sees a cluster (a broker answer and
/// a remote `pd_endpoints`) with no local member.
#[test]
fn tpr_first_install_a_mixed_state_is_refused() {
    let (d, h, host, admin) = first_host("tpr-first-mixed1");
    journal_role(
        &h,
        ServiceRole::MetadataPd,
        dg(PD_RT),
        ActivationState::Active,
    );
    host.links.lock().unwrap().push("metadata-pd");
    refused_before_any_write(&h, &d.0, &admin, PD_RT, "(a)+(b) without (c)");
    let (d, h, _host, admin) = first_host("tpr-first-mixed2");
    h.packages
        .as_ref()
        .unwrap()
        .set_broker(Arc::new(Answering(Mutex::new(gate_view(
            &["127.0.0.1", "192.0.2.2", "192.0.2.3"],
            3,
        )))));
    journal_pd_endpoints(&h, &["192.0.2.2:2379"]);
    refused_before_any_write(&h, &d.0, &admin, PD_RT, "a cluster but no local member");
}

/// XO matrix: a live member ((a), (b) and (c) present) still takes the roll gate. DENY: a 1+1 view is
/// `DEP_ROLL_QUORUM_UNSAFE`, as is no broker at all, nothing written. ALLOW: a quorum-safe 3+3 view plans (201).
#[test]
fn tpr_a_live_member_still_takes_the_roll_gate() {
    let (d, h, host, admin) = first_host("tpr-first-live");
    journal_role(
        &h,
        ServiceRole::MetadataTikv,
        dg(TIKV_RT),
        ActivationState::Active,
    );
    host.links.lock().unwrap().push("metadata-tikv");
    host.unit_is(TIKV_UNIT, UP);
    let before = journal_frames(&h).len();
    let (s, b) = plan_rt(&h, &admin, "ik_tpr_live_nobroker_01", TIKV_RT);
    assert_eq!(detail(&b), "DEP_ROLL_QUORUM_UNSAFE", "no broker: {s} {b}");
    let gate = Arc::new(Answering(Mutex::new(gate_view(&["127.0.0.1"], 1))));
    h.packages.as_ref().unwrap().set_broker(gate.clone());
    let (s, b) = plan_rt(&h, &admin, "ik_tpr_live_oneone_01", TIKV_RT);
    assert_eq!(detail(&b), "DEP_ROLL_QUORUM_UNSAFE", "1+1: {s} {b}");
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(queued(&d.0), 0);
    *gate.0.lock().unwrap() = gate_view(&["127.0.0.1", "192.0.2.2", "192.0.2.3"], 3);
    let (s, b) = plan_rt(&h, &admin, SU_KEY, TIKV_RT);
    assert_eq!(s, 201, "3+3: {b}");
}

/// The helper double of a first install: executes every request; a `UnitControl` restart turns the unit on.
fn first_helper(d: &Path, host: &Arc<FakeHost>) -> FakeHelper {
    let started = Arc::clone(&host.started);
    FakeHelper::start_detailed(d, move |r: &HelperRequest| {
        if let HelperAction::UnitControl { unit, .. } = &r.action {
            *started.lock().unwrap() = [PD_UNIT, TIKV_UNIT]
                .into_iter()
                .find(|u| *u == unit.as_str());
        }
        (
            Outcome::Executed,
            None,
            false,
            "fake helper; enabled".to_owned(),
        )
    })
}

/// ALLOW, end to end through the route: a PD first install on a clean host plans, starts and ends `activated`. The
/// helper took `InstallRelease`, `ActivateGeneration` of role metadata-pd at expected generation 0 (bound to the
/// `activating` record), the budget `InstallUnit` and a `UnitControl` restart with a fresh token, in that order; the
/// journal holds `activating` then `active` of generation 1; `pd.toml` is the compiled single-member loopback rendering,
/// 0440, written before the activation; no broker was asked (none is attached); readiness polled the unit.
#[test]
fn tpr_first_install_of_pd_installs_activates_at_generation_0_renders_and_starts() {
    let (d, h, host, admin) = first_host("tpr-first-job");
    let helper = first_helper(&d.0, &host);
    let (s, b) = plan_rt(&h, &admin, SU_KEY, PD_RT);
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
        activations(&h, ServiceRole::MetadataPd),
        [
            (1, ActivationState::Activating),
            (1, ActivationState::Active)
        ]
    );
    let ra_seqs: Vec<u64> = journal_frames(&h)
        .iter()
        .filter(|f| f.record_type == ra::RECORD_TYPE)
        .map(|f| f.seq)
        .collect();
    assert_eq!(
        seen[1].journal_seq, ra_seqs[0],
        "ActivateGeneration under the activating record"
    );
    assert!(matches!(
        &seen[1].action,
        HelperAction::ActivateGeneration { target: nv_stx_config::helper::ActivationTarget::Role(ServiceRole::MetadataPd), artifact, generation: 0 } if *artifact == dg(PD_RT)
    ));
    assert_eq!(
        seen[3].journal_seq, ra_seqs[1],
        "the start under the active record"
    );
    assert!(matches!(
        &seen[3].action,
        HelperAction::UnitControl { unit, op: nv_stx_config::helper::UnitOp::Restart, instance_token: Some(_), .. }
            if unit.as_str() == PD_UNIT
    ));
    let conf = host.root.join("metadata-pd/pd.toml");
    let text = fs::read_to_string(&conf).unwrap();
    assert_eq!(
        text,
        meta_first::render(nv_stx_topology::meta_quorum::MetaRollTarget::Pd).1
    );
    assert_eq!(
        fs::metadata(&conf).unwrap().permissions().mode() & 0o777,
        0o440
    );
    assert!(
        host.waits.lock().unwrap().len() >= usize::try_from(meta_first::READY_STABLE).unwrap() - 1,
        "readiness polled the unit"
    );
}

/// A job of `artifact` for `role`, bound to the journal's latest record (a direct call of the job's steps).
fn job_of(h: &Arc<ClaimHost>, artifact: ArtifactDigest, role: ServiceRole) -> Job {
    let seq = journal_frames(h).last().map_or(0, |f| f.seq);
    Job {
        upgrade_id: OperationId::generate(&mut crate::mgmt::listener::OsEntropy(
            aws_lc_rs::rand::SystemRandom::new(),
        ))
        .unwrap(),
        node: node(),
        artifact,
        epoch: DevelopmentEpoch::new(1).unwrap(),
        seq,
        kind: ArtifactKind::ThirdPartyRuntime,
        role: Some(role),
        since: seq,
        resumed: false,
    }
}

/// The helper double of the enable: `ActivateGeneration` answers Executed with `NOT enabled` in its detail for its
/// first `fails` asks, then `enabled`; every other request executes.
fn enable_helper(d: &Path, fails: u32) -> (FakeHelper, Arc<AtomicU32>) {
    let asked = Arc::new(AtomicU32::new(0));
    let a = Arc::clone(&asked);
    let helper = FakeHelper::start_detailed(d, move |r: &HelperRequest| {
        let detail = if matches!(r.action, HelperAction::ActivateGeneration { .. }) {
            if a.fetch_add(1, Ordering::SeqCst) < fails {
                "role metadata-pd generation 1 active; nv-stx-pd.service NOT enabled (systemctl failed)".to_owned()
            } else {
                "role metadata-pd generation 1 is already active; nv-stx-pd.service enabled"
                    .to_owned()
            }
        } else {
            "fake helper".to_owned()
        };
        (Outcome::Executed, None, false, detail)
    });
    (helper, asked)
}

/// The XO enable deliverable through the job's activation step (`meta_first::activate_member`): the boundary is
/// journalled, then the activation. ALLOW: an enable that fails once and then succeeds is re-run once after 1 s,
/// bound to the same `activating` record at the same expected generation 0, and ends "enabled after 2 tries" with
/// `active` journalled. DENY (the user is told): an enable that fails on every try is re-run three times (1 s, 4 s,
/// 16 s) and still ends `active` (never `failed`), its status naming that the member will not return after a reboot.
#[test]
fn tpr_an_enable_failure_is_retried_and_reported_and_never_fails_the_activation() {
    for (fails, tries, waits, ends) in [
        (1, 2, vec![1_000], "enabled after 2 tries".to_owned()),
        (
            u32::MAX,
            4,
            meta_first::ENABLE_BACKOFF_MS.to_vec(),
            format!(
                "{} after 4 tries: the member will not return after a reboot",
                meta_first::NOT_ENABLED
            ),
        ),
    ] {
        let (d, h, host, _admin) = first_host(&format!("tpr-enable-{tries}"));
        let (helper, asked) = enable_helper(&d.0, fails);
        let p = h.packages.as_ref().unwrap();
        let planned = p
            .install_txn(|t| {
                Ok(crate::mgmt::role_launch::plan_activation(
                    t.journal,
                    ServiceRole::MetadataPd,
                    dg(PD_RT),
                ))
            })
            .unwrap()
            .unwrap();
        assert_eq!(planned.expected, 0);
        let job = job_of(&h, dg(PD_RT), ServiceRole::MetadataPd);
        let boundary = (planned.seq, planned.record, planned.expected);
        let wait = |ms| host.wait(ms);
        let got = meta_first::activate_member(p, &job, ServiceRole::MetadataPd, &boundary, &wait);
        let Activated::Active { enable, .. } = got else {
            panic!("{tries}: {got:?}");
        };
        assert_eq!(enable, ends);
        assert_eq!(asked.load(Ordering::SeqCst), tries);
        assert_eq!(*host.waits.lock().unwrap(), waits);
        let seen = helper.seen.lock().unwrap().clone();
        assert!(seen.iter().all(|r| r.journal_seq == planned.seq
            && matches!(
                r.action,
                HelperAction::ActivateGeneration { generation: 0, .. }
            )));
        assert_eq!(
            activations(&h, ServiceRole::MetadataPd),
            [
                (1, ActivationState::Activating),
                (1, ActivationState::Active)
            ],
            "{tries}: active, never failed"
        );
    }
}

/// DENY end to end: a PD first install whose enable fails on every try still ends `activated` (the generation is
/// committed), with `active` journalled and no `failed` record; the helper took four activations (the first and three
/// re-runs), all bound to the one `activating` record.
#[test]
fn tpr_a_first_install_whose_enable_always_fails_ends_activated() {
    let (d, h, host, admin) = first_host("tpr-enable-route");
    let started = Arc::clone(&host.started);
    let helper = FakeHelper::start_detailed(&d.0, move |r: &HelperRequest| {
        let detail = match &r.action {
            HelperAction::ActivateGeneration { .. } => {
                "role metadata-pd generation 1 active; nv-stx-pd.service NOT enabled (systemctl failed)".to_owned()
            }
            HelperAction::UnitControl { .. } => {
                *started.lock().unwrap() = Some(PD_UNIT);
                "fake helper".to_owned()
            }
            _ => "fake helper".to_owned(),
        };
        (Outcome::Executed, None, false, detail)
    });
    let (s, b) = plan_rt(&h, &admin, SU_KEY, PD_RT);
    assert_eq!(s, 201, "{b}");
    let id = upgrade_id(&b);
    let (s, _, b) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!(s, 202, "{b}");
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "activated", "{v}");
    assert_eq!(
        activations(&h, ServiceRole::MetadataPd),
        [
            (1, ActivationState::Activating),
            (1, ActivationState::Active)
        ]
    );
    let verbs = helper.verbs();
    assert_eq!(
        verbs
            .iter()
            .filter(|v| **v == "activate_generation")
            .count(),
        1 + meta_first::ENABLE_BACKOFF_MS.len()
    );
}

/// The view's `member_enabled`, read live through the host port (XO option 2). ALLOW: a PD first install that ended
/// `activated` shows `true` while the port says enabled and `false` while it says disabled (or any other word). DENY:
/// while the port cannot answer (a timeout or a spawn error) the member is absent from the JSON, never guessed; a
/// planned upgrade shows none and the port is not asked; every ask names the compiled member unit. PRESERVE: a
/// native-dependency upgrade on a host whose port answers enabled shows no member at all, and the port is never asked.
#[test]
fn tpr_the_view_shows_member_enabled_read_live_only_for_an_activated_member() {
    let (d, h, host, admin) = first_host("tpr-view-enabled");
    let _helper = first_helper(&d.0, &host);
    *host.enabled.lock().unwrap() = Some(true);
    let (s, b) = plan_rt(&h, &admin, SU_KEY, PD_RT);
    assert_eq!(s, 201, "{b}");
    assert!(json(&b).get("member_enabled").is_none(), "{b}");
    let id = upgrade_id(&b);
    let (s, _, b) = show(&h, Some(&admin), &id);
    assert_eq!(s, 200, "{b}");
    assert!(json(&b).get("member_enabled").is_none(), "planned: {b}");
    assert!(
        host.asked_enabled.lock().unwrap().is_empty(),
        "a planned upgrade asks nothing"
    );
    let (s, _, b) = start(&h, Some(&admin), START_KEY, &id);
    assert_eq!(s, 202, "{b}");
    assert!(
        json(&b).get("member_enabled").is_none(),
        "the start's answer: {b}"
    );
    assert_eq!(settled_upgrade(&h, &admin, &id)["state"], "activated");
    for (answer, want) in [
        (Some(true), Some(true)),
        (Some(false), Some(false)),
        (None, None),
    ] {
        *host.enabled.lock().unwrap() = answer;
        let (s, _, b) = show(&h, Some(&admin), &id);
        assert_eq!(s, 200, "{b}");
        assert_eq!(
            json(&b)
                .get("member_enabled")
                .and_then(serde_json::Value::as_bool),
            want,
            "{answer:?}: {b}"
        );
        if want.is_none() {
            assert!(!b.contains("member_enabled"), "not serialized: {b}");
        }
    }
    let asked = host.asked_enabled.lock().unwrap().clone();
    assert!(
        !asked.is_empty() && asked.iter().all(|u| u == PD_UNIT),
        "{asked:?}"
    );
    // PRESERVE: a native dependency never shows a member
    let d = tmp("tpr-view-native");
    stage_releases(&d.0, &[(ArtifactKind::NativeDependency, NATIVE, "1.0.0")]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let host = FakeHost::new(&d.0);
    *host.enabled.lock().unwrap() = Some(true);
    h.packages.as_ref().unwrap().set_meta_host(host.clone());
    let _helper = FakeHelper::start(&d.0, executes);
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
    let v = settled_upgrade(&h, &admin, &id);
    assert_eq!(v["state"], "installed", "{v}");
    assert!(v.get("member_enabled").is_none(), "{v}");
    assert!(host.asked_enabled.lock().unwrap().is_empty());
}
