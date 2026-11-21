//! EX-D0-04 finding F2: the restart reconciliation of an installation left `activating`
//! (`crate::mgmt::installations::reconcile`; SEAM-19 §3.17 "Crash recovery").
//!
//! Each crash test runs a create against a helper that is "killed" at one point after the 202 (it takes the request and
//! never answers, so the first agent journals `awaiting_reconciliation` and leaves the record `activating`, the state
//! a `kill -9` leaves), with the disk as the real `ActivateGeneration` would have left it at that point. A restart is
//! a new host over the same directory, whose start-time reconciliation then runs.
//!
//! - **Before any helper effect** and **after `InstallRelease`** (the EX-D0-04 sequence: a reinstall of the same
//!   release from generation 1): the disk is the previous generation's, so the installation is `failed`
//!   `DEP_UPGRADE_INTERRUPTED`, the previous generation stays active and the disk is unchanged.
//! - **After `ActivateGeneration`, before the journal's completion record**: the disk is at `g` with the record's
//!   release, so the installation is `active{g}`, the operation `succeeded`, and the provider's Start follows.
//! - **A link switched with the generation still at `n`**: neither, so `failed` `DEP_ACTIVATION_UNCERTAIN`; nothing is
//!   reverted.
//!
//! Each then shows the operation's explicit outcome, a later create accepted and the DELETE served. DENY: a restart
//! with nothing in flight queues nothing and journals nothing; a restart with no helper answer decides nothing (and
//! withdraws a stale queued request of the record, which never runs); the restart never asks `ActivateGeneration`.
//!
//! A plugin create left unsettled (S2.7 3e B1: its `installed` record journalled, its `InstallRelease` never answered)
//! is settled the same way, by its `InstallRelease` alone, and then no longer blocks the node.

use std::os::unix::fs::PermissionsExt;

use nv_stx_config::provider_run::current_installation;
use nv_stx_types::generation::DevelopmentEpoch;

use super::removal::delete;
use super::*;
use crate::mgmt::installations::reconcile::{Verdict, decide, reconcile_pending};
use crate::release::{ActivationDisk, ReleaseRoot, activation_disk};

const RELEASE_B: &[u8] = br#"{"artifact_kind":"provider","name":"nv-stx-cp-023-admin","b":1}"#;

fn hex(a: &ArtifactDigest) -> String {
    a.to_string().strip_prefix("sha256:").unwrap().to_owned()
}

fn mode(p: &Path, m: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
}

/// A test directory that is also the bed's release root: 0755 whatever the umask, as the reader requires of every
/// component (a group-writable root is untrusted, and then nothing is decided).
fn bed(tag: &str) -> TmpDir {
    let d = tmp(tag);
    mode(&d.0, 0o755);
    d
}

/// What `ActivateGeneration` leaves in `d/installations/cp-023/`: the `active` link to `releases/<link>` and the
/// `generation` file (each absent for `None`), umask-proof (directories 0755, the file 0444).
fn set_disk(d: &Path, link: Option<&ArtifactDigest>, generation: Option<u64>) {
    let inst = d.join("installations/cp-023");
    fs::create_dir_all(&inst).unwrap();
    for p in [d, &d.join("installations"), &inst] {
        mode(p, 0o755);
    }
    let _ = fs::remove_file(inst.join("active"));
    if let Some(a) = link {
        std::os::unix::fs::symlink(format!("../../releases/{}", hex(a)), inst.join("active"))
            .unwrap();
    }
    let g = inst.join("generation");
    let _ = fs::remove_file(&g);
    if let Some(n) = generation {
        fs::write(&g, format!("{n}\n")).unwrap();
        mode(&g, 0o444);
    }
}

/// The disk as raw text (the link's target, the generation file), for an unchanged-check that does not go through the
/// reader under test.
fn raw_disk(d: &Path) -> (Option<String>, Option<String>) {
    let inst = d.join("installations/cp-023");
    (
        fs::read_link(inst.join("active"))
            .ok()
            .map(|p| p.display().to_string()),
        fs::read_to_string(inst.join("generation")).ok(),
    )
}

/// A helper double that takes each request and asks `f`: `Some(outcome)` answers it, `None` is a helper (or agent)
/// killed after taking it: no result is ever written. Kept requests are recorded.
struct Crashy {
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<HelperRequest>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

type Act = Box<dyn Fn(&HelperRequest) -> Option<Outcome> + Send>;

impl Crashy {
    fn start(d: &Path, f: Act) -> Self {
        let (queue, results) = (d.join("hq"), d.join("hr"));
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (s, v) = (Arc::clone(&stop), Arc::clone(&seen));
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                for e in fs::read_dir(&queue).unwrap().flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if !name.ends_with(".json") {
                        continue;
                    }
                    let Ok(bytes) = fs::read(e.path()) else {
                        continue;
                    };
                    let req = HelperRequest::parse(&bytes).unwrap();
                    // consume first, as the helper does
                    if fs::remove_file(e.path()).is_err() {
                        continue;
                    }
                    if let Some(outcome) = f(&req) {
                        let res = HelperResult {
                            request_id: req.request_id,
                            outcome,
                            code: None,
                            detail: "crashy helper".to_owned(),
                            transient: false,
                        };
                        let tmp = results.join(format!(".{name}"));
                        fs::write(&tmp, res.to_json()).unwrap();
                        fs::rename(&tmp, results.join(&name)).unwrap();
                    }
                    v.lock().unwrap().push(req);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        Self {
            stop,
            seen,
            thread: Some(thread),
        }
    }

    /// The requests once at least `n` were taken (or after 10 s).
    fn after(&self, n: usize) -> Vec<HelperRequest> {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while self.seen.lock().unwrap().len() < n && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Crashy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The real helper's disk effects, answered: `ActivateGeneration{n}` of `a` leaves link `a` and generation `n + 1`.
fn real(d: &Path) -> Act {
    let d = d.to_path_buf();
    Box::new(move |req| {
        if let HelperAction::ActivateGeneration {
            artifact,
            generation,
            ..
        } = &req.action
        {
            set_disk(&d, Some(artifact), Some(generation + 1));
        }
        Some(Outcome::Executed)
    })
}

/// Where the crash falls, after the create's 202.
#[derive(Clone, Copy)]
enum Crash {
    /// The helper takes `InstallRelease` and is gone: nothing on disk changes.
    BeforeAnyEffect,
    /// `InstallRelease` executed; `ActivateGeneration` taken and not run (EX-D0-04's done ring).
    AfterInstallRelease,
    /// `ActivateGeneration` ran to the end; its result never reached a journal record.
    AfterActivateGeneration,
    /// `ActivateGeneration` died between its link rename and its generation write.
    BetweenLinkAndGeneration,
}

fn crashing(d: &Path, at: Crash) -> Act {
    let d = d.to_path_buf();
    Box::new(move |req| match (&req.action, at) {
        (HelperAction::InstallRelease { .. }, Crash::BeforeAnyEffect) => None,
        (HelperAction::InstallRelease { .. }, _) => Some(Outcome::Executed),
        (
            HelperAction::ActivateGeneration { .. },
            Crash::BeforeAnyEffect | Crash::AfterInstallRelease,
        ) => None,
        (
            HelperAction::ActivateGeneration {
                artifact,
                generation,
                ..
            },
            Crash::AfterActivateGeneration,
        ) => {
            set_disk(&d, Some(artifact), Some(generation + 1));
            None
        }
        (
            HelperAction::ActivateGeneration {
                artifact,
                generation,
                ..
            },
            Crash::BetweenLinkAndGeneration,
        ) => {
            set_disk(&d, Some(artifact), (*generation > 0).then_some(*generation));
            None
        }
        _ => Some(Outcome::Executed),
    })
}

/// A first installation of `provider()` settled `active{1}` through the real helper's effects; its ID.
fn first_install(d: &Path, h: &Arc<ClaimHost>, admin: &str) -> String {
    let helper = Crashy::start(d, real(d));
    let (s, _, r) = create(
        h,
        admin,
        "ik_rr_first_000001",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(h, &op).state, OperationState::Succeeded);
    // InstallRelease, ActivateGeneration and the provider's Start: the worker is done with the helper
    assert_eq!(helper.after(3).len(), 3);
    json(&r)["installation_id"].as_str().unwrap().to_owned()
}

/// The interrupted create of `release` from `expected` with the helper crashing at `at`: its installation and
/// operation IDs, after the first agent journalled `awaiting_reconciliation`.
fn interrupted(
    d: &Path,
    h: &Arc<ClaimHost>,
    admin: &str,
    release: &ArtifactDigest,
    expected: &str,
    at: Crash,
) -> (String, String) {
    let helper = Crashy::start(d, crashing(d, at));
    let (s, _, r) = create(h, admin, KEY, &body(release, "cp-023", expected));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        settled_op(h, &op).state,
        OperationState::AwaitingReconciliation
    );
    drop(helper);
    (json(&r)["installation_id"].as_str().unwrap().to_owned(), op)
}

/// The seq of installation `id`'s `activating` record.
fn activating_seq(h: &Arc<ClaimHost>, id: &str) -> u64 {
    journal_frames(h)
        .iter()
        .find(|f| {
            f.record_type == irec::RECORD_TYPE
                && irec::decode(&f.payload, f.payload_version).is_ok_and(|r| {
                    r.installation_id.to_text() == id && r.state == InstallationState::Activating
                })
        })
        .unwrap()
        .seq
}

/// Installation `id`'s records' (state, generation, dep_code), in order.
fn history(h: &Arc<ClaimHost>, id: &str) -> Vec<(InstallationState, u64, Option<String>)> {
    installs(h)
        .into_iter()
        .filter(|r| r.installation_id.to_text() == id)
        .map(|r| (r.state, r.generation, r.dep_code))
        .collect()
}

/// After the reconciliation: a later create is accepted (and settles), and the DELETE of `id` is served (200).
fn unblocked(h: &Arc<ClaimHost>, admin: &str, d: &Path, id: &str, expected: &str) {
    let helper = FakeHelper::start(d, executes);
    let (s, _, r) = delete(h, Some(admin), Some("ik_rr_delete_000001"), id);
    assert_eq!(s, 200, "the DELETE is served: {r}");
    let (s, _, r) = create(
        h,
        admin,
        "ik_rr_later_0000001",
        &body(&provider(), "cp-023", expected),
    );
    assert_eq!(s, 202, "a later install is accepted: {r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(h, &op).state, OperationState::Succeeded);
    drop(helper);
}

/// The pure table (module doc of `reconcile`), every row and the edges where the link alone would mislead.
#[test]
fn the_decision_table() {
    let (a, p) = ([0xA1; 32], [0xB2; 32]);
    let disk = |link: Option<[u8; 32]>, generation: Option<u64>| ActivationDisk {
        link: link.map(ArtifactDigest),
        generation,
    };
    // completion needs both the generation file at g and the link at the record's release
    assert_eq!(
        decide(a, 2, Some(p), &disk(Some(a), Some(2))),
        Verdict::Activated
    );
    assert_eq!(
        decide(a, 1, None, &disk(Some(a), Some(1))),
        Verdict::Activated
    );
    // the previous generation intact (none before a first activation)
    assert_eq!(
        decide(a, 2, Some(p), &disk(Some(p), Some(1))),
        Verdict::BeforeSwitch
    );
    assert_eq!(decide(a, 1, None, &disk(None, None)), Verdict::BeforeSwitch);
    // a reinstall of the same release: the link is the previous one too, and only the generation decides
    assert_eq!(
        decide(a, 2, Some(a), &disk(Some(a), Some(1))),
        Verdict::BeforeSwitch
    );
    assert_eq!(
        decide(a, 2, Some(a), &disk(Some(a), Some(2))),
        Verdict::Activated
    );
    // the link switched, the generation not written: never completion, never "nothing changed"
    assert_eq!(
        decide(a, 2, Some(p), &disk(Some(a), Some(1))),
        Verdict::Uncertain
    );
    assert_eq!(decide(a, 1, None, &disk(Some(a), None)), Verdict::Uncertain);
    // anything else the disk can show
    assert_eq!(
        decide(a, 2, Some(p), &disk(Some(p), Some(2))),
        Verdict::Uncertain
    );
    assert_eq!(
        decide(a, 2, Some(p), &disk(Some(a), Some(3))),
        Verdict::Uncertain
    );
    assert_eq!(
        decide(a, 2, Some(p), &disk(None, Some(1))),
        Verdict::Uncertain
    );
    assert_eq!(
        decide(a, 2, Some(p), &disk(Some(p), None)),
        Verdict::Uncertain
    );
}

/// The reader under the bed's layout: absent entries are `None`; a link and a generation file are read; a generation
/// file that breaks the helper's rule, a writable one, and a link out of `releases/` are errors, never absent.
#[test]
fn the_activation_disk_reader() {
    let d = bed("rr-reader");
    let read = || {
        let root = rustix::fs::open(
            d.0.as_path(),
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        activation_disk(
            &ReleaseRoot {
                root: &root,
                root_path: &d.0,
                state: &[],
                owner_uid: std::os::unix::fs::MetadataExt::uid(&fs::metadata(&d.0).unwrap()),
            },
            "cp-023",
        )
    };
    let none = ActivationDisk {
        link: None,
        generation: None,
    };
    assert_eq!(read(), Ok(none));
    set_disk(&d.0, None, None);
    assert_eq!(read(), Ok(none));
    set_disk(&d.0, Some(&provider()), Some(7));
    assert_eq!(
        read(),
        Ok(ActivationDisk {
            link: Some(provider()),
            generation: Some(7)
        })
    );
    let g = d.0.join("installations/cp-023/generation");
    for bad in ["07\n", "7", "0\n", "x\n", "\n", "9007199254740992\n"] {
        mode(&g, 0o644);
        fs::write(&g, bad).unwrap();
        mode(&g, 0o444);
        assert!(read().is_err(), "{bad:?}");
    }
    mode(&g, 0o644);
    fs::write(&g, "7\n").unwrap();
    mode(&g, 0o666);
    assert!(read().is_err(), "a writable generation file");
    mode(&g, 0o444);
    let link = d.0.join("installations/cp-023/active");
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("../../packages", &link).unwrap();
    assert!(read().is_err(), "a link out of releases/");
}

/// Crash before any helper effect, at generation 0: `failed{1}` `DEP_UPGRADE_INTERRUPTED`, the operation failed with
/// that code and the audit record says so; nothing on disk; the restart asked only `InstallRelease`.
#[test]
fn a_crash_before_any_helper_effect_fails_the_install_and_unblocks_the_node() {
    let d = bed("rr-before");
    stage(&d.0);
    let (id, op) = {
        let h = install_host(&d.0, Duration::from_millis(300));
        let (_, admin) = tokens(&h);
        interrupted(&d.0, &h, &admin, &provider(), "0", Crash::BeforeAnyEffect)
    };
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    // the finding's state, before the reconciliation: in flight, and the node refuses the next create
    assert_eq!(history(&h, &id), [(InstallationState::Activating, 1, None)]);
    let helper = FakeHelper::start(&d.0, executes);
    assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 1);
    assert_eq!(
        history(&h, &id),
        [
            (InstallationState::Activating, 1, None),
            (
                InstallationState::Failed,
                1,
                Some("DEP_UPGRADE_INTERRUPTED".to_owned())
            )
        ]
    );
    let rec = settled_op(&h, &op);
    assert_eq!(
        (rec.state, rec.error_detail_code.as_deref()),
        (OperationState::Failed, Some("DEP_UPGRADE_INTERRUPTED"))
    );
    assert_eq!(
        install_audits(&h).last().unwrap(),
        &(
            kinds::EXT_INSTALLATION_FAILED,
            "DEP_UPGRADE_INTERRUPTED".to_owned()
        )
    );
    assert_eq!(raw_disk(&d.0), (None, None));
    // never an activation at the restart
    assert_eq!(helper.verbs(), ["install_release"]);
    drop(helper);
    unblocked(&h, &admin, &d.0, &id, "0");
}

/// EX-D0-04's sequence: generation 1 active, the same release installed again from 1, the agent killed after
/// `InstallRelease` with no `ActivateGeneration`. `failed{2}` `DEP_UPGRADE_INTERRUPTED`; generation 1 stays the
/// instance's current installation, its record and the disk unchanged.
#[test]
fn a_crash_after_install_release_keeps_the_previous_generation() {
    let d = bed("rr-after-install");
    stage(&d.0);
    let (first, id, op) = {
        let h = install_host(&d.0, Duration::from_millis(300));
        let (_, admin) = tokens(&h);
        let first = first_install(&d.0, &h, &admin);
        let (id, op) = interrupted(
            &d.0,
            &h,
            &admin,
            &provider(),
            "1",
            Crash::AfterInstallRelease,
        );
        (first, id, op)
    };
    let before = raw_disk(&d.0);
    assert_eq!(before.1.as_deref(), Some("1\n"));
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let helper = FakeHelper::start(&d.0, executes);
    assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 1);
    assert_eq!(
        history(&h, &id),
        [
            (InstallationState::Activating, 2, None),
            (
                InstallationState::Failed,
                2,
                Some("DEP_UPGRADE_INTERRUPTED".to_owned())
            )
        ]
    );
    assert_eq!(
        settled_op(&h, &op).error_detail_code.as_deref(),
        Some("DEP_UPGRADE_INTERRUPTED")
    );
    // the previous generation intact: still current, its records untouched, the disk unchanged
    let current = current_installation(&installs(&h), "cp-023").unwrap();
    assert_eq!((current.0.to_text(), current.1), (first.clone(), 1));
    assert_eq!(
        history(&h, &first),
        [
            (InstallationState::Activating, 1, None),
            (InstallationState::Active, 1, None)
        ]
    );
    assert_eq!(raw_disk(&d.0), before);
    assert_eq!(helper.verbs(), ["install_release"]);
    drop(helper);
    unblocked(&h, &admin, &d.0, &id, "1");
}

/// The agent killed after `ActivateGeneration` executed and before its `active` record: the disk shows generation 2
/// at the record's release, so the activation is completed: `active{2}`, the operation `succeeded`,
/// `ext.installation.activated`, and the provider's Start is queued bound to that `active` record.
#[test]
fn a_crash_after_activate_generation_completes_the_journalled_activation() {
    let d = bed("rr-after-activate");
    stage(&d.0);
    let (id, op) = {
        let h = install_host(&d.0, Duration::from_millis(300));
        let (_, admin) = tokens(&h);
        first_install(&d.0, &h, &admin);
        interrupted(
            &d.0,
            &h,
            &admin,
            &provider(),
            "1",
            Crash::AfterActivateGeneration,
        )
    };
    let before = raw_disk(&d.0);
    assert_eq!(before.1.as_deref(), Some("2\n"));
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let helper = FakeHelper::start(&d.0, executes);
    assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 1);
    assert_eq!(
        history(&h, &id),
        [
            (InstallationState::Activating, 2, None),
            (InstallationState::Active, 2, None)
        ]
    );
    let rec = settled_op(&h, &op);
    assert_eq!(
        (rec.state, rec.error_detail_code),
        (OperationState::Succeeded, None)
    );
    assert_eq!(
        install_audits(&h).last().unwrap(),
        &(kinds::EXT_INSTALLATION_ACTIVATED, String::new())
    );
    let current = current_installation(&installs(&h), "cp-023").unwrap();
    assert_eq!((current.0.to_text(), current.1), (id.clone(), 2));
    // the barrier, then the provider's Start bound to the `active` record; never an ActivateGeneration
    let active_seq = journal_frames(&h)
        .iter()
        .rev()
        .find(|f| f.record_type == irec::RECORD_TYPE)
        .unwrap()
        .seq;
    let seen = helper.verbs_after(2);
    assert_eq!(seen, ["install_release", "unit_control"]);
    assert_eq!(helper.seen.lock().unwrap()[1].journal_seq, active_seq);
    assert_eq!(raw_disk(&d.0), before);
    drop(helper);
    unblocked(&h, &admin, &d.0, &id, "2");
}

/// `ActivateGeneration` killed between its link rename and its generation write, for another release than the active
/// one: the link names the new release, the generation is still 1. That is neither the target nor the previous
/// generation: `failed{2}` `DEP_ACTIVATION_UNCERTAIN`, the operation failed with it, and the disk is left as it is
/// (no rollback is invented).
#[test]
fn a_link_switched_without_its_generation_is_uncertain_and_never_completed() {
    let d = bed("rr-mid-switch");
    stage(&d.0);
    let b = stage_provider(&d.0, RELEASE_B, "nv-stx-cp-023-admin-b", "0.4.0");
    let (id, op) = {
        let h = install_host(&d.0, Duration::from_millis(300));
        let (_, admin) = tokens(&h);
        first_install(&d.0, &h, &admin);
        interrupted(&d.0, &h, &admin, &b, "1", Crash::BetweenLinkAndGeneration)
    };
    let before = raw_disk(&d.0);
    assert_eq!(
        before,
        (
            Some(format!("../../releases/{}", hex(&b))),
            Some("1\n".to_owned())
        )
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let helper = FakeHelper::start(&d.0, executes);
    assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 1);
    assert_eq!(
        history(&h, &id),
        [
            (InstallationState::Activating, 2, None),
            (
                InstallationState::Failed,
                2,
                Some("DEP_ACTIVATION_UNCERTAIN".to_owned())
            )
        ]
    );
    let rec = settled_op(&h, &op);
    assert_eq!(
        (rec.state, rec.error_detail_code.as_deref()),
        (OperationState::Failed, Some("DEP_ACTIVATION_UNCERTAIN"))
    );
    assert_eq!(raw_disk(&d.0), before);
    assert_eq!(helper.verbs(), ["install_release"]);
    drop(helper);
    unblocked(&h, &admin, &d.0, &id, "1");
}

/// DENY: a restart with nothing in flight (a clean journal, then a settled installation) reconciles nothing: no helper
/// request, no journal record, the disk unchanged.
#[test]
fn a_restart_with_nothing_in_flight_does_nothing() {
    let d = bed("rr-clean");
    stage(&d.0);
    {
        let h = install_host(&d.0, Duration::from_secs(10));
        let helper = FakeHelper::start(&d.0, executes);
        let frames = journal_frames(&h).len();
        assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 0);
        std::thread::sleep(Duration::from_millis(100));
        assert!(helper.verbs().is_empty());
        assert_eq!(journal_frames(&h).len(), frames);
        let (_, admin) = tokens(&h);
        drop(helper);
        first_install(&d.0, &h, &admin);
    }
    let before = raw_disk(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let frames = journal_frames(&h).len();
    assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 0);
    std::thread::sleep(Duration::from_millis(100));
    assert!(helper.verbs().is_empty());
    assert_eq!(journal_frames(&h).len(), frames);
    assert_eq!(raw_disk(&d.0), before);
}

/// DENY: with no helper answer at the restart nothing is decided (the record stays `activating`, the operation
/// `awaiting_reconciliation`, nothing journalled), and a stale `ActivateGeneration` still queued for the record is
/// withdrawn, so it never runs. ALLOW: the next start, with a helper, decides it.
#[test]
fn no_helper_answer_decides_nothing_and_a_stale_activation_is_withdrawn() {
    let d = bed("rr-no-helper");
    stage(&d.0);
    let (id, op) = {
        let h = install_host(&d.0, Duration::from_millis(300));
        let (_, admin) = tokens(&h);
        interrupted(&d.0, &h, &admin, &provider(), "0", Crash::BeforeAnyEffect)
    };
    {
        let h = install_host(&d.0, Duration::from_millis(300));
        let seq = activating_seq(&h, &id);
        let stale = HelperRequest {
            request_id: OperationId::from_bytes([0x5A; 16]).unwrap(),
            node_id: node(),
            journal_seq: seq,
            expected_development_epoch: DevelopmentEpoch::FIRST,
            action: HelperAction::ActivateGeneration {
                target: nv_stx_config::helper::ActivationTarget::Installation(
                    "cp-023".parse().unwrap(),
                ),
                artifact: provider(),
                generation: 0,
            },
        };
        nv_stx_config::helper::enqueue(&d.0.join("hq"), &stale).unwrap();
        assert_eq!(queued(&d.0), 1);
        let frames = journal_frames(&h).len();
        assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 0);
        assert_eq!(queued(&d.0), 0, "the stale request was withdrawn");
        assert_eq!(journal_frames(&h).len(), frames);
        assert_eq!(history(&h, &id), [(InstallationState::Activating, 1, None)]);
        assert_eq!(
            settled_op(&h, &op).state,
            OperationState::AwaitingReconciliation
        );
    }
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 1);
    assert_eq!(
        history(&h, &id).last().unwrap().0,
        InstallationState::Failed
    );
    assert_eq!(helper.verbs(), ["install_release"]);
}

/// M2 (nv-stx3's review of #2639): a plugin create whose `InstallRelease` never answered (the helper took it and the
/// agent stopped) leaves its `installed` record and its operation `awaiting_reconciliation`. After a restart it still
/// blocks a new create on the node (`installations::in_flight`) and the view says `install_pending`, until the
/// start-time reconciliation asks `InstallRelease` again: the operation then succeeds, the record stays the one
/// `installed` record (DENY: no `ActivateGeneration`, no provider unit, nothing else journalled for it), the view drops
/// the reason, and ALLOW: a new create on the node is accepted and settles.
#[test]
fn a_plugin_create_left_unsettled_is_settled_at_start_and_unblocks_the_node() {
    let d = bed("rr-plugin");
    stage(&d.0);
    let (id, op) = {
        let h = install_host(&d.0, Duration::from_millis(300));
        let (_, admin) = tokens(&h);
        // the helper takes the request and is gone: no answer, ever
        let helper = Crashy::start(&d.0, Box::new(|_: &HelperRequest| None));
        let (s, _, r) = create(&h, &admin, KEY, &plugin_body(&plugin(), "0"));
        assert_eq!(s, 201, "{r}");
        let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
        assert_eq!(
            settled_op(&h, &op).state,
            OperationState::AwaitingReconciliation
        );
        drop(helper);
        (json(&r)["installation_id"].as_str().unwrap().to_owned(), op)
    };
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    // before the reconciliation: in flight, and the view says the release is pending
    let journalled = journal_frames(&h).len();
    let (_, _, r) = create(
        &h,
        &admin,
        "ik_rr_later_0000001",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(detail(&r), "ERR_FAILED_PREREQUISITE", "{r}");
    assert_eq!(journal_frames(&h).len(), journalled);
    let (s, _, r) = super::updates::view(&h, &admin, &id);
    assert_eq!(s, 200, "{r}");
    assert_eq!(
        (&json(&r)["state"], &json(&r)["state_reason"]),
        (
            &serde_json::json!("installed"),
            &serde_json::json!("install_pending")
        ),
        "{r}"
    );
    let helper = FakeHelper::start(&d.0, executes);
    assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 1);
    let rec = settled_op(&h, &op);
    assert_eq!(
        (rec.state, rec.error_detail_code),
        (OperationState::Succeeded, None)
    );
    assert_eq!(history(&h, &id), [(InstallationState::Installed, 1, None)]);
    // the restart asked InstallRelease again, of this release, and nothing else
    assert_eq!(helper.verbs_after(1), ["install_release"]);
    assert_eq!(
        helper.seen.lock().unwrap()[0].action,
        HelperAction::InstallRelease { artifact: plugin() }
    );
    let (s, _, r) = super::updates::view(&h, &admin, &id);
    assert_eq!(s, 200, "{r}");
    assert_eq!(json(&r)["state"], "installed", "{r}");
    assert!(json(&r).get("state_reason").is_none(), "{r}");
    // ALLOW: the node takes a new create again
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_rr_later_0000002",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(s, 202, "a later install is accepted: {r}");
    let later = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &later).state, OperationState::Succeeded);
    drop(helper);
    // a second start finds nothing left to reconcile
    assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 0);
}

/// Field row 43r3 (SEAM-19 INV-DEP-62): a newer core journalled installations of `nvi-99`, a provider this core does
/// not host (an `activating` one and an `active` one), beside this core's own create left in flight. DENY: neither is
/// ever reconciled, activated, listed or viewed (the concealed 404), and the helper is asked only this core's
/// `InstallRelease`; their records stay in the journal unchanged. ALLOW: the store stays readable (before the fix one
/// such record made it `ERR_DEPENDENCY_UNAVAILABLE`), so the known installation is reconciled to `failed`
/// `DEP_UPGRADE_INTERRUPTED`, listed alone, and the node unblocked (its DELETE served, a later create accepted).
#[test]
fn s19_a_newer_cores_provider_record_is_skipped_and_the_rest_reconciles() {
    let d = bed("rr-unknown-instance");
    stage(&d.0);
    let (id, op) = {
        let h = install_host(&d.0, Duration::from_millis(300));
        let (_, admin) = tokens(&h);
        let ids = interrupted(&d.0, &h, &admin, &provider(), "0", Crash::BeforeAnyEffect);
        journal_unknown(
            &h,
            &provider(),
            &[
                (0x71, InstallationState::Activating, 1),
                (0x72, InstallationState::Active, 1),
            ],
        );
        ids
    };
    let unknown_ids = [0x71u8, 0x72].map(|b| InstallationId::from_bytes([b; 16]).unwrap());
    let unknown_frames = |h: &Arc<ClaimHost>| -> Vec<Vec<u8>> {
        journal_frames(h)
            .into_iter()
            .filter(|f| {
                f.record_type == irec::RECORD_TYPE
                    && matches!(
                        irec::decode_classified(&f.payload, f.payload_version),
                        Ok(irec::Decoded::UnknownInstance(_))
                    )
            })
            .map(|f| f.payload)
            .collect()
    };
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let before = unknown_frames(&h);
    assert_eq!(before.len(), 2);
    let helper = FakeHelper::start(&d.0, executes);
    // ALLOW: the known in-flight installation is reconciled, and only it
    assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 1);
    assert_eq!(
        history(&h, &id),
        [
            (InstallationState::Activating, 1, None),
            (
                InstallationState::Failed,
                1,
                Some("DEP_UPGRADE_INTERRUPTED".to_owned())
            )
        ]
    );
    assert_eq!(settled_op(&h, &op).state, OperationState::Failed);
    // DENY: never an activation or a start, of either record
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(helper.verbs(), ["install_release"]);
    assert_eq!(unknown_frames(&h), before, "kept unread and unchanged");
    // DENY: the list offers only the known installation; the view conceals the unknown ones
    let (s, _, r) = ask(
        &h,
        request("GET", INSTALLATIONS_PATH, Some(&admin), "", b""),
    );
    assert_eq!(s, 200, "{r}");
    let listed: Vec<String> = json(&r)["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["installation_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(listed, std::slice::from_ref(&id), "{r}");
    for u in &unknown_ids {
        let (s, _, r) = super::updates::view(&h, &admin, &u.to_text());
        assert_eq!(s, 404, "{r}");
    }
    drop(helper);
    // ALLOW: the node is unblocked
    unblocked(&h, &admin, &d.0, &id, "0");
}

/// S4.22 (card row 43r8) ALLOW: a provider create whose helper took `InstallRelease` and never answered settles
/// `Unknown` (the record `activating`, the operation `awaiting_reconciliation`). With no restart, the
/// `DELETE ?teardown=cancel` first runs the restart reconciliation scoped to that installation: the barrier
/// `InstallRelease` bound to the `activating` record's seq, never an `ActivateGeneration`, and the same settlement
/// `reconcile_pending` gives for this disk state (`a_crash_before_any_helper_effect_fails_the_install_and_unblocks_the_node`):
/// `failed{1}` `DEP_UPGRADE_INTERRUPTED`, the operation failed with it, `ext.installation.failed`. The removal is then
/// decided on the settled record and served (200), and a later reconciliation finds nothing left.
#[test]
fn s422_an_unknown_install_is_reconciled_by_its_delete_without_a_restart() {
    let d = bed("rr-s422-allow");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_millis(300));
    let (_, admin) = tokens(&h);
    // the helper takes the create's InstallRelease and never answers it; it answers everything after
    let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let t = Arc::clone(&taken);
    let helper = Crashy::start(
        &d.0,
        Box::new(move |_: &HelperRequest| {
            (t.fetch_add(1, Ordering::SeqCst) > 0).then_some(Outcome::Executed)
        }),
    );
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let id = json(&r)["installation_id"].as_str().unwrap().to_owned();
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    // the finding's state: unknown, in flight
    assert_eq!(
        settled_op(&h, &op).state,
        OperationState::AwaitingReconciliation
    );
    assert_eq!(history(&h, &id), [(InstallationState::Activating, 1, None)]);
    let seq = activating_seq(&h, &id);
    let (s, _, r) = delete(
        &h,
        Some(&admin),
        Some("ik_s422_delete_0001"),
        &format!("{id}?teardown=cancel"),
    );
    assert_eq!(s, 200, "the DELETE is served without a restart: {r}");
    let hist = history(&h, &id);
    assert_eq!(
        hist[..2],
        [
            (InstallationState::Activating, 1, None),
            (
                InstallationState::Failed,
                1,
                Some("DEP_UPGRADE_INTERRUPTED".to_owned())
            )
        ]
    );
    assert_eq!(hist.len(), 3, "{hist:?}");
    assert_eq!(hist[2].0, InstallationState::Removed);
    let rec = settled_op(&h, &op);
    assert_eq!(
        (rec.state, rec.error_detail_code.as_deref()),
        (OperationState::Failed, Some("DEP_UPGRADE_INTERRUPTED"))
    );
    assert!(install_audits(&h).contains(&(
        kinds::EXT_INSTALLATION_FAILED,
        "DEP_UPGRADE_INTERRUPTED".to_owned()
    )));
    assert_eq!(raw_disk(&d.0), (None, None));
    // the create's InstallRelease, then the reconciliation's barrier bound to the same record; never an activation
    let seen = helper.after(2);
    assert_eq!(
        seen.iter()
            .take(2)
            .map(|r| r.action.verb())
            .collect::<Vec<_>>(),
        ["install_release", "install_release"]
    );
    assert_eq!(seen[1].journal_seq, seq);
    assert!(
        seen.iter()
            .all(|r| r.action.verb() != "activate_generation"),
        "{seen:?}"
    );
    drop(helper);
    // nothing is left for the start-time reconciliation
    assert_eq!(reconcile_pending(h.packages.as_ref().unwrap()), 0);
}

/// S4.22 DENY: a create whose helper is still working (it took `InstallRelease` and has not answered within the wait,
/// so the operation is `running`, never `awaiting_reconciliation`) is not reconciled by a DELETE: both forms are `409`
/// `EXT_INSTALLATION_ACTIVE`, nothing is journalled and no helper request is queued. ALLOW: once the helper answers,
/// the create settles `active` as before.
#[test]
fn s422_a_running_install_is_refused_by_its_delete_and_never_reconciled() {
    let d = bed("rr-s422-deny");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let (taken, open) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let (t, o) = (Arc::clone(&taken), Arc::clone(&open));
    let act = real(&d.0);
    let helper = Crashy::start(
        &d.0,
        Box::new(move |req: &HelperRequest| {
            t.store(true, Ordering::SeqCst);
            while !o.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            act(req)
        }),
    );
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let id = json(&r)["installation_id"].as_str().unwrap().to_owned();
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !taken.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        taken.load(Ordering::SeqCst),
        "the helper took InstallRelease"
    );
    let running = h
        .packages
        .as_ref()
        .unwrap()
        .operation(
            node_principal(),
            true,
            &OperationId::parse_text(&op).unwrap(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(running.state, OperationState::Running);
    let journalled = journal_frames(&h).len();
    for (n, t) in [id.clone(), format!("{id}?teardown=cancel")]
        .into_iter()
        .enumerate()
    {
        let (s, _, r) = delete(&h, Some(&admin), Some(&format!("ik_s422_deny_000{n}")), &t);
        assert_eq!(
            (s, detail(&r)),
            (409, "EXT_INSTALLATION_ACTIVE".to_owned()),
            "{t}: {r}"
        );
    }
    assert_eq!(journal_frames(&h).len(), journalled);
    assert_eq!(history(&h, &id), [(InstallationState::Activating, 1, None)]);
    assert_eq!(queued(&d.0), 0, "no reconciliation barrier was queued");
    // ALLOW: the helper answers, and the create settles as it always did
    open.store(true, Ordering::SeqCst);
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(
        history(&h, &id).last().unwrap().0,
        InstallationState::Active
    );
    let seen = helper.after(3);
    assert_eq!(
        seen.iter()
            .take(2)
            .map(|r| r.action.verb())
            .collect::<Vec<_>>(),
        ["install_release", "activate_generation"]
    );
}
