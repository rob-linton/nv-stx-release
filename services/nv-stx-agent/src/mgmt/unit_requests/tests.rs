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
