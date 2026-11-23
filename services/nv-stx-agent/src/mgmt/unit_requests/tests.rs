//! WP-D3-07 slice 4d: the agent's `UnitControl` requests, read back by a fake helper thread that takes each request
//! as `nv-stx-helper drain-queue` does (the shared `HelperRequest::parse`, a 0600 regular file, never a `.json.tmp`) and
//! answers in the helper's result form (`HelperResult::to_json`). The epoch and journal sequence come from a real
//! development state machine over a real host journal (`devmode::tests::dev_card`), never from the test. The helper
//! half (that `drain-queue` executes such a request against the real `JournalEpoch`) is in the helper's
//! `unit_control_tests.rs`.
//!
//! ALLOW: a never-entered (production) card enqueues its hosted Start under epoch 1 and the journal's last sequence,
//! with the admitted release; an installed provider that is not hosted gets a Stop; a refusal is retried once under a
//! new `request_id`. DENY: without the mode state, or without a journal sequence, nothing is enqueued; a hosted
//! provider without an admitted release and an uninstalled one that is not hosted get no request; no answer within
//! the wait is `NoResult` and ends the pass, with nothing stacked beside the queued request.

use super::*;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use nv_stx_config::helper::HelperResult;

use crate::bootstrap_store::Journal as _;

use crate::devmode::tests::{NODE, dev_card};
use crate::release::tests::{D, lay_out};

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A bed: the shared release layout (CP-023 at `<D>`), authn-reference's entrypoint beside it with its own `active`
/// link, and the helper's queue and results directories below `run/`. Removed on drop.
struct Bed(PathBuf);

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bed(tag: &str, authn_installed: bool) -> Bed {
    let d = std::env::temp_dir().join(format!(
        "unitreq-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    lay_out(&d, &[]);
    if authn_installed {
        let exe = d.join(format!("releases/{D}/bin/{}", AUTHN_REF.release.1));
        std::fs::write(&exe, b"exe").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::create_dir_all(d.join("installations/authn-reference")).unwrap();
        std::os::unix::fs::symlink(
            format!("../../releases/{D}"),
            d.join("installations/authn-reference/active"),
        )
        .unwrap();
        std::fs::set_permissions(
            d.join("installations/authn-reference"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    std::fs::create_dir_all(d.join("run/helper/queue")).unwrap();
    std::fs::create_dir_all(d.join("run/helper/results")).unwrap();
    Bed(d)
}

fn uid(b: &Bed) -> u32 {
    std::fs::metadata(&b.0).unwrap().uid()
}

fn producer(b: &Bed) -> Producer {
    Producer {
        wait: Duration::from_secs(10),
        retry: Duration::from_millis(10),
        ..Producer::below(&b.0.join("run"), NodeId::from_bytes(NODE).unwrap())
    }
}

fn plan_for(
    b: &Bed,
    hosted: &'static [&'static str],
) -> Vec<(&'static InterimProviderUnit, UnitOp, ArtifactDigest)> {
    let u = uid(b);
    let root = b.0.clone();
    plan(&|i| hosted.contains(&i), &move |spec| {
        SupervisorConfig::bed(&root, u, spec)
    })
}

/// What the fake helper saw: each request as parsed and its file mode.
#[derive(Default)]
struct Seen {
    requests: Vec<HelperRequest>,
    modes: Vec<u32>,
}

/// A fake `drain-queue`: takes every `<id>.json` (removing it first, as the helper does), parses it with the shared
/// parser and answers `results/<id>.json`; `refuse_first` refuses the first request it sees. Stops when `stop` is set.
fn fake_helper(
    b: &Bed,
    refuse_first: bool,
    stop: Arc<AtomicBool>,
) -> (Arc<Mutex<Seen>>, std::thread::JoinHandle<()>) {
    let queue = b.0.join("run/helper/queue");
    let results = b.0.join("run/helper/results");
    let seen = Arc::new(Mutex::new(Seen::default()));
    let s = Arc::clone(&seen);
    let h = std::thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            for e in std::fs::read_dir(&queue).unwrap() {
                let p = e.unwrap().path();
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                // as the helper does: a `.json.tmp` (the writer's window before its rename) is never taken
                if name.ends_with(".json.tmp") {
                    continue;
                }
                let m = std::fs::symlink_metadata(&p).unwrap();
                let bytes = std::fs::read(&p).unwrap();
                std::fs::remove_file(&p).unwrap();
                let req = HelperRequest::parse(&bytes).unwrap();
                assert_eq!(name, req.file_name());
                let mut g = s.lock().unwrap();
                let refuse = refuse_first && g.requests.is_empty();
                g.modes.push(m.mode() & 0o7777);
                assert!(m.file_type().is_file());
                g.requests.push(req.clone());
                drop(g);
                let res = HelperResult {
                    request_id: req.request_id,
                    outcome: if refuse {
                        Outcome::Refused
                    } else {
                        Outcome::Executed
                    },
                    code: refuse.then(|| "DEP_HELPER_REFUSED".to_owned()),
                    detail: if refuse {
                        "torn tail".into()
                    } else {
                        String::new()
                    },
                    // the helper's torn-tail refusal is transient
                    transient: refuse,
                };
                // as the helper does (`write_atomic`): the result appears whole, through a rename, never as the
                // empty file a plain `fs::write` shows between its create and its write (the agent then reads 0
                // bytes, "the result does not read": the flake seen under full-suite load)
                let tmp = results.join(format!("{}.tmp", req.file_name()));
                std::fs::write(&tmp, res.to_json()).unwrap();
                std::fs::rename(&tmp, results.join(req.file_name())).unwrap();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    (seen, h)
}

fn queue_is_empty(b: &Bed) -> bool {
    std::fs::read_dir(b.0.join("run/helper/queue"))
        .unwrap()
        .next()
        .is_none()
}

/// ALLOW (nv-stx4's SEAM-19 condition): a card that never entered development mode is a production card, and it
/// still enqueues its hosted Start, under the persisted epoch 1 (FIRST) and the host journal's last committed
/// sequence, naming the admitted release `<D>`; CP-023, installed but not hosted, is stopped. One request at a time,
/// each a 0600 regular file, in table order.
#[test]
fn a_never_entered_card_starts_its_hosted_provider_under_epoch_1() {
    let b = bed("start", true);
    let card = dev_card(&b.0.join("card"), false);
    let j: &Mutex<dyn crate::bootstrap_store::Journal> = &*card.journal;
    let (seq, epoch) = inputs(j, Some(&card.dev));
    let last = card.journal.lock().unwrap().frames().last().unwrap().seq;
    assert_eq!(seq, Some(last));
    assert_ne!(last, 0);
    assert_eq!(epoch, Some(DevelopmentEpoch::new(1).unwrap()));
    let stop = Arc::new(AtomicBool::new(false));
    let (seen, h) = fake_helper(&b, false, Arc::clone(&stop));
    let plan = plan_for(&b, &["authn-reference"]);
    let answers = run(&producer(&b), &plan, seq, epoch);
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
    assert_eq!(answers, [Answered::Executed, Answered::Executed]);
    let g = seen.lock().unwrap();
    let got: Vec<(String, &str, String, u64, u64)> = g
        .requests
        .iter()
        .map(|r| {
            let HelperAction::UnitControl {
                unit,
                op,
                expected_release,
                instance_token,
            } = &r.action
            else {
                panic!("not a unit_control request: {:?}", r.action);
            };
            assert!(instance_token.is_none());
            assert_eq!(r.node_id, NodeId::from_bytes(NODE).unwrap());
            (
                unit.as_str().to_owned(),
                op.as_str(),
                expected_release.to_string(),
                r.journal_seq,
                r.expected_development_epoch.get(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "nv-stx-provider@cp-023.socket".to_owned(),
                "stop",
                format!("sha256:{D}"),
                last,
                1
            ),
            (
                "nv-stx-provider@authn-reference.socket".to_owned(),
                "start",
                format!("sha256:{D}"),
                last,
                1
            ),
        ]
    );
    assert_eq!(g.modes, [0o600, 0o600]);
    assert!(queue_is_empty(&b), "no .json.tmp is left behind");
    assert_ne!(g.requests[0].request_id, g.requests[1].request_id);
}

/// DENY (fail closed): without the development state machine (its load failed) or without a journal sequence,
/// nothing is enqueued, whatever the plan.
#[test]
fn without_the_mode_state_or_a_journal_sequence_nothing_is_enqueued() {
    let b = bed("closed", true);
    let card = dev_card(&b.0.join("card"), false);
    let j: &Mutex<dyn crate::bootstrap_store::Journal> = &*card.journal;
    let (seq, epoch) = inputs(j, None);
    assert!(seq.is_some());
    assert_eq!(epoch, None);
    let plan = plan_for(&b, &["authn-reference", "cp-023"]);
    assert_eq!(plan.len(), 2);
    assert!(run(&producer(&b), &plan, seq, epoch).is_empty());
    assert!(queue_is_empty(&b));
    let one = Some(DevelopmentEpoch::new(1).unwrap());
    assert!(run(&producer(&b), &plan, None, one).is_empty());
    assert!(run(&producer(&b), &plan, Some(0), one).is_empty());
    assert!(queue_is_empty(&b));
}

/// The plan: a hosted provider without an admitted release gets no Start (the helper would refuse it); one neither
/// hosted nor installed gets no Stop; nothing hosted and nothing installed is no request at all.
#[test]
fn only_admitted_releases_are_planned() {
    let b = bed("plan", false);
    let p = plan_for(&b, &["authn-reference"]);
    assert_eq!(
        p.iter()
            .map(|(u, op, _)| (u.instance, op.as_str()))
            .collect::<Vec<_>>(),
        [("cp-023", "stop")]
    );
    let p = plan_for(&b, &["cp-023"]);
    assert_eq!(
        p.iter()
            .map(|(u, op, _)| (u.instance, op.as_str()))
            .collect::<Vec<_>>(),
        [("cp-023", "start")]
    );
    std::fs::remove_file(b.0.join("installations/cp-023/active")).unwrap();
    assert!(plan_for(&b, &[]).is_empty());
}

/// cp-020 (its management socket's row): node.toml hosting it, with its admitted release, plans its Start of
/// `nv-stx-provider@cp-020.socket` (the helper starts its management socket with it); not hosted but installed, a Stop;
/// hosted without an admitted release, nothing. The management socket is never a planned unit.
#[test]
fn a_hosted_cp020_is_planned_like_cp023() {
    let b = bed("cp020", false);
    let exe = b.0.join(format!("releases/{D}/bin/{}", CP020.release.1));
    std::fs::write(&exe, b"exe").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o555)).unwrap();
    let ops = |hosted: &'static [&'static str]| -> Vec<(&'static str, &'static str, &'static str)> {
        plan_for(&b, hosted)
            .iter()
            .map(|(u, op, _)| (u.instance, u.socket, op.as_str()))
            .collect()
    };
    // hosted, no admitted release yet: nothing for cp-020
    assert_eq!(
        ops(&["cp-023", "cp-020"]),
        [("cp-023", "nv-stx-provider@cp-023.socket", "start")]
    );
    std::fs::create_dir_all(b.0.join("installations/cp-020")).unwrap();
    std::os::unix::fs::symlink(
        format!("../../releases/{D}"),
        b.0.join("installations/cp-020/active"),
    )
    .unwrap();
    std::fs::set_permissions(
        b.0.join("installations/cp-020"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert_eq!(
        ops(&["cp-020"]),
        [
            ("cp-023", "nv-stx-provider@cp-023.socket", "stop"),
            ("cp-020", "nv-stx-provider@cp-020.socket", "start"),
        ]
    );
    let p = plan_for(&b, &["cp-020"]);
    assert_eq!(p[1].2.to_string(), format!("sha256:{D}"));
    assert_eq!(
        ops(&[]),
        [
            ("cp-023", "nv-stx-provider@cp-023.socket", "stop"),
            ("cp-020", "nv-stx-provider@cp-020.socket", "stop"),
        ]
    );
    assert!(
        plan_for(&b, &["cp-020"])
            .iter()
            .all(|(u, _, _)| !u.socket.contains("provider-mgmt"))
    );
}

/// The drop-in of `service`, from the values of the shipped `dev-combined-bf3-b3220@2` preset's cp-023 budget.
fn dropins_for(services: &[&str]) -> PresetDropins {
    let d = PresetDropIn {
        preset: "dev-combined-bf3-b3220@2".into(),
        allowed_cpus: None,
        cpu_weight: 10,
        cpu_quota_milli: None,
        memory_high_bytes: 469_762_048,
        memory_max_bytes: 536_870_912,
        memlock_bytes: 0,
        tasks_max: 128,
        nofile_max: 4096,
        io_weight: 50,
    };
    Arc::new(
        services
            .iter()
            .map(|s| ((*s).to_owned(), d.clone()))
            .collect(),
    )
}

/// S1.4 (a) ALLOW: with the admitted preset budgeting both provider services, the Start of authn-reference is
/// preceded by the helper's `install_unit` of `nv-stx-provider@authn-reference.service` carrying the budget, under the
/// same `journal_seq` and epoch; cp-023's Stop sends no drop-in. The fake helper sees exactly
/// `[stop cp-023 socket, install_unit authn-reference service, start authn-reference socket]`.
#[test]
fn s14a_a_budgeted_start_sends_its_preset_drop_in_first() {
    let b = bed("dropin", true);
    let card = dev_card(&b.0.join("card"), false);
    let j: &Mutex<dyn crate::bootstrap_store::Journal> = &*card.journal;
    let (seq, epoch) = inputs(j, Some(&card.dev));
    let last = seq.unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (seen, h) = fake_helper(&b, false, Arc::clone(&stop));
    let plan = plan_for(&b, &["authn-reference"]);
    let dropins = dropins_for(&[
        "nv-stx-provider@authn-reference.service",
        "nv-stx-provider@cp-023.service",
    ]);
    let p = producer(&b).with_dropins(Arc::clone(&dropins));
    let answers = run(&p, &plan, seq, epoch);
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
    assert_eq!(answers, [Answered::Executed, Answered::Executed]);
    let g = seen.lock().unwrap();
    let got: Vec<(&str, String, Option<&str>)> = g
        .requests
        .iter()
        .map(|r| {
            assert_eq!(
                (r.journal_seq, r.expected_development_epoch.get()),
                (last, 1)
            );
            match &r.action {
                HelperAction::UnitControl { unit, op, .. } => {
                    ("unit_control", unit.as_str().to_owned(), Some(op.as_str()))
                }
                HelperAction::InstallUnit { unit, dropin } => {
                    assert_eq!(Some(dropin), dropins.get(unit.as_str()));
                    ("install_unit", unit.as_str().to_owned(), None)
                }
                other => panic!("not a unit request: {other:?}"),
            }
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "unit_control",
                "nv-stx-provider@cp-023.socket".to_owned(),
                Some("stop")
            ),
            (
                "install_unit",
                "nv-stx-provider@authn-reference.service".to_owned(),
                None
            ),
            (
                "unit_control",
                "nv-stx-provider@authn-reference.socket".to_owned(),
                Some("start")
            ),
        ]
    );
}

/// S1.4 (a) DENY: when the helper refuses the drop-in, the Start is never sent: the request's answer is the refusal,
/// and the helper saw only the `install_unit`. PRESERVE: a producer without drop-ins (an unbudgeted preset) sends the
/// Start alone.
#[test]
fn s14a_a_refused_drop_in_starts_nothing() {
    let row = INTERIM_PROVIDER_UNITS
        .iter()
        .find(|r| r.instance == "authn-reference")
        .unwrap();
    let release: ArtifactDigest = format!("sha256:{D}").parse().unwrap();
    let one = DevelopmentEpoch::new(1).unwrap();
    let b = bed("dropin-deny", true);
    let stop = Arc::new(AtomicBool::new(false));
    let (seen, h) = fake_helper(&b, true, Arc::clone(&stop));
    let p = producer(&b).with_dropins(dropins_for(&["nv-stx-provider@authn-reference.service"]));
    let a = p.request(row, UnitOp::Start, release, 7, one);
    // PRESERVE on the same helper (which refuses only its first request): no drop-ins, the Start alone
    let a2 = producer(&b).request(row, UnitOp::Start, release, 7, one);
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
    assert!(matches!(a, Answered::Refused(..)), "{a:?}");
    assert_eq!(a2, Answered::Executed);
    let g = seen.lock().unwrap();
    let verbs: Vec<&str> = g.requests.iter().map(|r| r.action.verb()).collect();
    assert_eq!(verbs, ["install_unit", "unit_control"]);
}

/// A refusal (the helper records a transient one like any other) is sent once more under a new `request_id`.
#[test]
fn a_refused_request_is_retried_once_under_a_new_id() {
    let b = bed("retry", true);
    let stop = Arc::new(AtomicBool::new(false));
    let (seen, h) = fake_helper(&b, true, Arc::clone(&stop));
    let plan = plan_for(&b, &["authn-reference", "cp-023"]);
    let one = Some(DevelopmentEpoch::new(1).unwrap());
    let answers = run(&producer(&b), &plan, Some(7), one);
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
    assert_eq!(answers, [Answered::Executed, Answered::Executed]);
    let g = seen.lock().unwrap();
    assert_eq!(g.requests.len(), 3);
    assert_ne!(g.requests[0].request_id, g.requests[1].request_id);
    assert_eq!(g.requests[0].action, g.requests[1].action);
}

/// The merged rule (#1931 with #1808), condition (c): an instance never gets two Starts. node.toml hosts cp-023 and
/// authn-reference, both installed, and the host journal (a real development state machine's) holds cp-023's active,
/// enabled `0x8032` record. This start's plan names both, but [`route`] (what [`start`] runs) keeps only
/// authn-reference, which the journal has never recorded, so the start producer enqueues nothing for cp-023; the
/// provider set ([`super::super::providers::ProviderSet`], whose starter here enqueues through the same
/// [`Producer`]) issues cp-023's one Start, bound to the record's seq. The fake helper sees exactly
/// `[authn-reference start @ the journal's last seq, cp-023 start @ the record's seq]` (the record is the last frame,
/// so both are its seq), and nothing more after.
#[test]
fn merged_rule_a_journal_decided_instance_gets_one_start_from_the_provider_set_only() {
    use nv_stx_config::bootstrap::Providers;
    use nv_stx_config::helper::HostedInstance;
    use nv_stx_config::installation_record::{
        self as irec, DesiredState, InstallationRecord, InstallationState,
    };

    use super::super::providers::{ProviderSet, Starter};

    let b = bed("decided", true);
    let card = dev_card(&b.0.join("card"), false);
    let release: ArtifactDigest = format!("sha256:{D}").parse().unwrap();
    let rec = InstallationRecord {
        installation_id: nv_stx_types::id::InstallationId::from_bytes([0x17; 16]).unwrap(),
        instance: nv_stx_config::installation_record::Instance::Hosted("cp-023".parse().unwrap()),
        artifact: release.0,
        generation: 1,
        state: InstallationState::Active,
        dep_code: None,
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    };
    card.journal
        .lock()
        .unwrap()
        .append_batch(&[(
            irec::RECORD_TYPE,
            rec.payload_version(),
            irec::encode(&rec).unwrap(),
        )])
        .unwrap();
    let record_seq = card.journal.lock().unwrap().frames().last().unwrap().seq;
    let j: &Mutex<dyn crate::bootstrap_store::Journal> = &*card.journal;
    let (seq, epoch) = inputs(j, Some(&card.dev));
    assert_eq!(seq, Some(record_seq));
    let stop = Arc::new(AtomicBool::new(false));
    let (seen, h) = fake_helper(&b, false, Arc::clone(&stop));
    // the start producer: both rows planned (node.toml hosts both), only the unrecorded one run
    let plan = plan_for(&b, &["cp-023", "authn-reference"]);
    assert_eq!(
        plan.iter()
            .map(|(u, op, _)| (u.instance, op.as_str()))
            .collect::<Vec<_>>(),
        [("cp-023", "start"), ("authn-reference", "start")]
    );
    // through the agent's start path (`start`, as serve.rs calls it): the routed plan runs on its own thread
    start(producer(&b), plan, j, Some(&card.dev));
    let until = Instant::now() + Duration::from_secs(10);
    while seen.lock().unwrap().requests.is_empty() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    // the provider set: cp-023 is in its run set from the journal; its supervisor finds no socket, so its ticker
    // issues the Start bound to the record (once per restart interval: one within this test)
    let u = uid(&b);
    let root = b.0.clone();
    let set = Arc::new(
        ProviderSet::new(
            Providers {
                hosted: vec!["cp-023".to_owned(), "authn-reference".to_owned()],
            },
            Box::new(move |spec| SupervisorConfig::bed(&root, u, spec)),
        )
        .with_restart_timing(Duration::from_secs(60), Duration::from_millis(20)),
    );
    let journal: Arc<Mutex<dyn crate::bootstrap_store::Journal>> = card.journal.clone();
    set.reconcile(&journal);
    let (p, e) = (producer(&b), epoch.unwrap());
    let starter: Starter = Arc::new(move |instance: HostedInstance, seq: u64| {
        let row = INTERIM_PROVIDER_UNITS
            .iter()
            .find(|r| r.instance == instance.as_str())
            .unwrap();
        p.request(row, UnitOp::Start, release, seq, e) == Answered::Executed
    });
    set.start_restarts(Arc::clone(&journal), starter);
    let until = Instant::now() + Duration::from_secs(10);
    while seen.lock().unwrap().requests.len() < 2 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    // nothing more: no second Start from either producer
    std::thread::sleep(Duration::from_millis(500));
    set.stop_all();
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
    let g = seen.lock().unwrap();
    let got: Vec<(String, &str, u64)> = g
        .requests
        .iter()
        .map(|r| {
            let HelperAction::UnitControl { unit, op, .. } = &r.action else {
                panic!("not a unit_control request: {:?}", r.action);
            };
            (unit.as_str().to_owned(), op.as_str(), r.journal_seq)
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "nv-stx-provider@authn-reference.socket".to_owned(),
                "start",
                record_seq
            ),
            (
                "nv-stx-provider@cp-023.socket".to_owned(),
                "start",
                record_seq
            ),
        ]
    );
}

/// The merged rule for a journal-decided provider the provider set does not supervise (authn-reference; #1931
/// focused review HIGH, nv-stx7's check): its row is not node.toml's any more, and agent start issues one request
/// bound to its deciding record. ALLOW: a recorded, active and enabled authn-reference gets exactly one Start, under
/// that record's seq (main started a hosted one at every agent start; without this nothing would after a reboot).
/// DENY: once its record is revoked, agent start sends a Stop under the revoked record's seq, never a Start, though
/// node.toml still hosts it.
#[test]
fn merged_rule_a_recorded_authn_reference_gets_its_records_start_or_stop_at_agent_start() {
    use nv_stx_config::installation_record::{
        self as irec, DesiredState, InstallationRecord, InstallationState,
    };

    let b = bed("authn-recorded", true);
    let card = dev_card(&b.0.join("card"), false);
    let release: ArtifactDigest = format!("sha256:{D}").parse().unwrap();
    let active = InstallationRecord {
        installation_id: nv_stx_types::id::InstallationId::from_bytes([0x2a; 16]).unwrap(),
        instance: nv_stx_config::installation_record::Instance::Hosted(
            "authn-reference".parse().unwrap(),
        ),
        artifact: release.0,
        generation: 1,
        state: InstallationState::Active,
        dep_code: None,
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    };
    let append = |rec: &InstallationRecord| {
        let mut j = card.journal.lock().unwrap();
        j.append_batch(&[(
            irec::RECORD_TYPE,
            rec.payload_version(),
            irec::encode(rec).unwrap(),
        )])
        .unwrap();
        j.frames().last().unwrap().seq
    };
    // the authn-reference row only: node.toml hosts it, so #1808's plan alone would Start it under the last seq
    let authn_only = || {
        plan_for(&b, &["authn-reference"])
            .into_iter()
            .filter(|(u, _, _)| u.instance == "authn-reference")
            .collect::<Vec<_>>()
    };
    let j: &Mutex<dyn crate::bootstrap_store::Journal> = &*card.journal;
    let stop = Arc::new(AtomicBool::new(false));
    let (seen, h) = fake_helper(&b, false, Arc::clone(&stop));
    let wait_for = |n: usize| {
        let until = Instant::now() + Duration::from_secs(10);
        while seen.lock().unwrap().requests.len() < n && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let ops = || -> Vec<(String, &'static str, u64)> {
        seen.lock()
            .unwrap()
            .requests
            .iter()
            .map(|r| {
                let HelperAction::UnitControl { unit, op, .. } = &r.action else {
                    panic!("not a unit_control request: {:?}", r.action);
                };
                (unit.as_str().to_owned(), op.as_str(), r.journal_seq)
            })
            .collect()
    };
    // ALLOW: active and enabled: one Start bound to its record
    let active_seq = append(&active);
    start(producer(&b), authn_only(), j, Some(&card.dev));
    wait_for(1);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        ops(),
        [(
            "nv-stx-provider@authn-reference.socket".to_owned(),
            "start",
            active_seq
        )]
    );
    // DENY: revoked: the next agent start sends a Stop under the revoked record, and no Start
    let revoked = InstallationRecord {
        state: InstallationState::Revoked,
        floor: Some(2),
        ..active
    };
    let revoked_seq = append(&revoked);
    start(producer(&b), authn_only(), j, Some(&card.dev));
    wait_for(2);
    std::thread::sleep(Duration::from_millis(300));
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
    assert_eq!(
        ops(),
        [
            (
                "nv-stx-provider@authn-reference.socket".to_owned(),
                "start",
                active_seq
            ),
            (
                "nv-stx-provider@authn-reference.socket".to_owned(),
                "stop",
                revoked_seq
            ),
        ]
    );
}

/// No helper (nv-stx4's SEAM-19 condition on #1808): the first request's wait ends as `NoResult`, it stays queued
/// for the helper's next run, and nothing more is enqueued beside it (the helper would act on one and drop the other).
#[test]
fn no_answer_within_the_wait_ends_the_pass_with_one_request_queued() {
    let b = bed("wait", true);
    let mut p = producer(&b);
    p.wait = Duration::from_millis(150);
    let plan = plan_for(&b, &["cp-023"]);
    assert_eq!(plan.len(), 2);
    let one = Some(DevelopmentEpoch::new(1).unwrap());
    let answers = run(&p, &plan, Some(7), one);
    assert_eq!(
        answers,
        [Answered::NoResult("no result within the wait".into())]
    );
    let queued: Vec<_> = std::fs::read_dir(b.0.join("run/helper/queue"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(queued.len(), 1, "{queued:?}");
    let req = HelperRequest::parse(
        &std::fs::read(b.0.join("run/helper/queue").join(&queued[0])).unwrap(),
    )
    .unwrap();
    let HelperAction::UnitControl { unit, op, .. } = &req.action else {
        panic!("not a unit_control request: {:?}", req.action);
    };
    assert_eq!(
        (unit.as_str(), op.as_str()),
        ("nv-stx-provider@cp-023.socket", "start")
    );
}

/// The shipped `dev-combined-bf3-b3220@3` preset's drop-ins, read from `packaging/` (the file the agent loads on fsp01).
fn s427_p2_shipped_at_3() -> PresetDropins {
    let p = format!(
        "{}/../../packaging/core/share/presets/dev-combined-bf3-b3220@3.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {p} is not readable (NO DATA): {e}"));
    Arc::new(
        nv_stx_config::preset::ResourcePreset::from_json(&text)
            .unwrap()
            .dropins(),
    )
}

/// S4.27 PR-2 ALLOW: `role_preset_request` asks for the role unit's own row of the admitted preset: the storage and lb
/// rows of the shipped `@3` (the lb's `MemoryMax` and `LimitMEMLOCK` spelled out from the preset JSON), and a kms row
/// when the preset carries one.
#[test]
fn s427_p2_allow_role_preset_request_carries_the_role_units_row() {
    let shipped = s427_p2_shipped_at_3();
    for (role, name) in [
        (ServiceRole::Storage, "nv-stx-storage.service"),
        (ServiceRole::Lb, "nv-stx-lb.service"),
    ] {
        let HelperAction::InstallUnit { unit, dropin } =
            role_preset_request(role, &shipped).unwrap()
        else {
            panic!("not an install_unit");
        };
        assert_eq!(unit.as_str(), name);
        assert_eq!(Some(&dropin), shipped.get(name));
        assert_eq!(dropin.preset, "dev-combined-bf3-b3220@3");
    }
    let Ok(HelperAction::InstallUnit { dropin, .. }) =
        role_preset_request(ServiceRole::Lb, &shipped)
    else {
        panic!("no lb request");
    };
    assert_eq!(
        (dropin.memory_max_bytes, dropin.memlock_bytes),
        (2_147_483_648, 205_520_896)
    );
    let kms = dropins_for(&["nv-stx-kms.service"]);
    let Ok(HelperAction::InstallUnit { unit, dropin }) =
        role_preset_request(ServiceRole::Kms, &kms)
    else {
        panic!("no kms request");
    };
    assert_eq!(unit.as_str(), "nv-stx-kms.service");
    assert_eq!(Some(&dropin), kms.get("nv-stx-kms.service"));
}

/// S4.27 PR-2 DENY: a role whose unit the admitted preset has no row for gets no request but `DEP_PRESET_UNFIT` (the
/// shipped `@3` has no kms row; an unbudgeted preset none at all), and a role that is not kms, storage or lb gets none,
/// even when the preset budgets its unit.
#[test]
fn s427_p2_deny_role_preset_request_without_the_row_or_for_another_role() {
    let shipped = s427_p2_shipped_at_3();
    let e = role_preset_request(ServiceRole::Kms, &shipped).unwrap_err();
    assert!(
        e.contains("DEP_PRESET_UNFIT") && e.contains("nv-stx-kms.service"),
        "{e}"
    );
    let empty = PresetDropins::default();
    for role in [ServiceRole::Kms, ServiceRole::Storage, ServiceRole::Lb] {
        let e = role_preset_request(role, &empty).unwrap_err();
        assert!(e.contains("DEP_PRESET_UNFIT"), "{e}");
    }
    assert!(shipped.contains_key("nv-stx-tikv.service"));
    for role in [
        ServiceRole::MetadataTikv,
        ServiceRole::MetadataPd,
        ServiceRole::Agent,
        ServiceRole::Frontend,
    ] {
        assert!(role_preset_request(role, &shipped).is_err(), "{role:?}");
    }
}

/// S4.27 PR-2, the SEAM-19 owner's ruling (missing row = fail closed; §3.8): for EVERY preset file shipped under
/// `packaging/core/share/presets/` and every role unit (kms, storage, lb) its profile places
/// (`nv_stx_config::preset::required_units`), `role_preset_request` over that preset's drop-ins is `Ok`: a shipped
/// preset never places a role it cannot start. An unbudgeted preset (empty-core only) places no role unit. Fails when
/// a shipped preset's profile places a role whose row is missing.
#[test]
fn s427_p2_every_shipped_preset_budgets_each_role_unit_its_profile_places() {
    use nv_stx_config::preset::{ResourcePreset, required_units};
    let dir = format!(
        "{}/../../packaging/core/share/presets",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("harness: {dir} is not readable (NO DATA): {e}"))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    // the oracle is not vacuous: the four presets tools/xtask ships (SHIPPED_PRESETS) at least
    assert!(files.len() >= 4, "{files:?}");
    let roles = [
        (ServiceRole::Kms, "nv-stx-kms.service"),
        (ServiceRole::Storage, "nv-stx-storage.service"),
        (ServiceRole::Lb, "nv-stx-lb.service"),
    ];
    let mut missing = Vec::new();
    let mut checked = 0;
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        let p =
            ResourcePreset::from_json(&text).unwrap_or_else(|e| panic!("{}: {e:?}", f.display()));
        let placed = required_units(p.profile);
        let dropins: PresetDropins = Arc::new(p.dropins());
        if p.budget.is_none() {
            assert!(
                roles.iter().all(|(_, u)| !placed.contains(u)),
                "{}: an unbudgeted preset places a role unit",
                p.id
            );
        }
        for (role, unit) in roles {
            if !placed.contains(&unit) {
                continue;
            }
            checked += 1;
            if let Err(why) = role_preset_request(role, &dropins) {
                missing.push(format!("{} ({:?}) places {unit}: {why}", p.id, p.profile));
            }
        }
    }
    assert!(checked > 0, "no shipped preset places a role unit");
    assert!(missing.is_empty(), "{missing:#?}");
}
