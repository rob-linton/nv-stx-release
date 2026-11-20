//! S2.2 task 5d-b-2: the desired-state PATCH (`system.plugin_installations.update`) reaches the provider unit through
//! the real route. CP-023 is installed by the create, the fake helper executes every verb, and the provider listens
//! and serves `nvpv/1` (as systemd's socket start would leave it), so its supervisor is `running`. The provider set's
//! ticker runs the reconcile the route asks for (`request_provider_reconcile`).
//!
//! - ALLOW: `PATCH {desired_state: disabled}` by the node administrator is 202 with a desired-disabled `0x8032`
//!   record; the provider leaves supervision and the helper gets exactly one `UnitControl Stop` of
//!   `nv-stx-provider@cp-023.socket` (the helper stops the socket, then the service) bound to that record's seq. Once
//!   the socket is gone, `PATCH {desired_state: enabled}` is 202 with a desired-enabled record; the helper gets
//!   exactly one `UnitControl Start` bound to the new record's seq, and the provider runs again.
//! - DENY (SEAM-14 INV-AUZ-13, SEAM-17 INV-MGT-11): no session (401 `AUZ_TOKEN_INVALID`), the claim's restricted
//!   session (403 `AUZ_DENIED`), the cluster listener (503 `AUZ_DEPENDENCY_UNAVAILABLE`), and a stale `If-Match`
//!   (412 `ERR_REVISION_CONFLICT`) each journal no record and queue no Stop: the provider keeps running.

use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread::JoinHandle;

use nv_stx_config::helper::UnitOp;
use nv_stx_config::installation_record::DesiredState;
use nv_stx_cp_023_admin::provider::{self as cp023, ProviderConfig};

use super::updates::{desired, installed, patch};
use super::*;
use crate::mgmt::providers::{ProviderSet, ProviderState, SupervisorConfig};

/// The provider's socket path in the bed (the supervisor's and the socket unit's).
fn socket(d: &Path) -> PathBuf {
    d.join("run/providers/cp-023/nvpv.sock")
}

/// CP-023 serving `nvpv/1` on its socket, as the started socket unit and its service would.
struct Serving {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<u64>,
}

impl Serving {
    fn start(d: &Path) -> Self {
        let path = socket(d);
        let listener = UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let mut digest = [0u8; 32];
        for (i, b) in digest.iter_mut().enumerate() {
            *b = u8::from_str_radix(&crate::release::tests::D[2 * i..2 * i + 2], 16).unwrap();
        }
        let cfg = ProviderConfig {
            release_digest: digest,
            host_uid: fs::metadata(d).unwrap().uid(),
            frontend: None,
        };
        let thread = std::thread::spawn(move || cp023::serve_listener(&listener, &cfg, &s));
        Self { path, stop, thread }
    }

    /// What the executed Stop does on the card: the service ends and the socket unit removes its path
    /// (`RemoveOnStop=yes`). Returns the sessions it served.
    fn end(self) -> u64 {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        let served = self.thread.join().unwrap();
        fs::remove_file(&self.path).unwrap();
        served
    }
}

/// The bed: a store whose provider set has the route's stopper and starter and a 20 ms ticker, CP-023 installed by
/// the create and running.
struct Bed {
    h: Arc<ClaimHost>,
    set: Arc<ProviderSet>,
    helper: FakeHelper,
    serving: Serving,
    restricted: String,
    admin: String,
    id: String,
    /// Last, so the directory goes after everything that uses it.
    d: TmpDir,
}

fn running_bed(tag: &str) -> Bed {
    let d = tmp(tag);
    stage(&d.0);
    // the admitted release the supervisor derives before it dials (the helper's ActivateGeneration lays it out)
    crate::release::tests::lay_out(&d.0, &[]);
    fs::create_dir_all(d.0.join("run/providers/cp-023")).unwrap();
    let h = install_host(&d.0, Duration::from_secs(10));
    let p = h.packages.as_ref().unwrap();
    let uid = fs::metadata(&d.0).unwrap().uid();
    let dir = d.0.clone();
    let set = Arc::new(
        ProviderSet::new(
            nv_stx_config::bootstrap::Providers::default(),
            Box::new(move |spec| SupervisorConfig::bed(&dir, uid, spec)),
        )
        // the restart interval (and the Stop interval) keeps a second request from racing the test's socket changes
        .with_restart_timing(Duration::from_secs(60), Duration::from_millis(20)),
    );
    p.set_providers(Arc::clone(&set));
    set.set_stopper(crate::mgmt::installations::stopper(p));
    set.start_restarts(
        Arc::clone(&p.journal),
        crate::mgmt::installations::starter(p),
    );
    let serving = Serving::start(&d.0);
    let (restricted, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = installed(&h, &admin);
    assert_eq!(
        helper.verbs_after(3),
        ["install_release", "activate_generation", "unit_control"]
    );
    wait_state(&set, ProviderState::Running);
    Bed {
        h,
        set,
        helper,
        serving,
        restricted,
        admin,
        id,
        d,
    }
}

/// Waits until CP-023's state is `want` (or 40 s: the supervisor's production backoff), then asserts it.
fn wait_state(set: &ProviderSet, want: ProviderState) {
    let deadline = std::time::Instant::now() + Duration::from_secs(40);
    while set.state("cp-023") != want && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(set.state("cp-023"), want);
}

/// The journal's `0x8032` frames: (seq, record), in order. The oracle is the journal's own frames, not the route's
/// answer.
fn install_frames(h: &Arc<ClaimHost>) -> Vec<(u64, InstallationRecord)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == irec::RECORD_TYPE)
        .map(|f| (f.seq, irec::decode(&f.payload, f.payload_version).unwrap()))
        .collect()
}

/// Asserts `req` is the helper's `UnitControl` `op` of CP-023's socket unit, bound to `seq`, with the installed
/// artifact, no instance token and the install's node and epoch (`first`).
fn assert_unit_control(req: &HelperRequest, first: &HelperRequest, op: UnitOp, seq: u64) {
    assert_eq!(req.journal_seq, seq);
    assert_eq!(req.node_id, first.node_id);
    assert_eq!(
        req.expected_development_epoch,
        first.expected_development_epoch
    );
    match &req.action {
        HelperAction::UnitControl {
            unit,
            op: got,
            expected_release,
            instance_token,
        } => {
            // one request: the helper stops the socket, then the service (SEAM-19 §3.17)
            assert_eq!(unit.as_str(), "nv-stx-provider@cp-023.socket");
            assert_eq!(*got, op);
            assert_eq!(*expected_release, provider());
            assert_eq!(*instance_token, None);
        }
        other => panic!("{other:?}"),
    }
}

/// ALLOW: disable through the route stops the provider (one Stop bound to the desired-disabled record), enable
/// through the route starts it again (one Start bound to the desired-enabled record) and it runs.
#[test]
fn s22_5db2_patch_disable_stops_the_provider_and_patch_enable_starts_it_again() {
    let b = running_bed("patch-stop");
    let before = install_frames(&b.h);
    assert_eq!(before.len(), 2);

    // disable at revision 2
    let (s, _, r) = patch(
        &b.h,
        &b.admin,
        Some("ik_patch_disable_0001"),
        &b.id,
        Some("\"r2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    assert_eq!(json(&r)["revision"], "3");
    let frames = install_frames(&b.h);
    assert_eq!(frames.len(), 3);
    let (disabled_seq, rec) = &frames[2];
    assert_eq!(
        (rec.state, rec.desired),
        (InstallationState::Active, DesiredState::Disabled)
    );
    assert_eq!(rec.installation_id.to_text(), b.id);
    // the ticker's reconcile ends supervision and queues the Stop
    wait_state(&b.set, ProviderState::NotInstalled);
    assert_eq!(
        b.helper.verbs_after(4),
        [
            "install_release",
            "activate_generation",
            "unit_control",
            "unit_control"
        ]
    );
    {
        let seen = b.helper.seen.lock().unwrap();
        assert_unit_control(&seen[3], &seen[0], UnitOp::Stop, *disabled_seq);
    }
    // exactly one: an executed Stop is not asked again for the same record while the socket lingers
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(b.helper.verbs().len(), 4);
    // the executed Stop on the card: the service ends and the socket path goes
    let served = b.serving.end();
    assert!(served >= 1, "the provider never served a session");

    // DENY on the disabled installation: a stale If-Match on the enable journals nothing and starts nothing
    let (s, _, r) = patch(
        &b.h,
        &b.admin,
        Some("ik_patch_enable_stale1"),
        &b.id,
        Some("\"r2\""),
        &desired("enabled"),
    );
    assert_eq!((s, detail(&r)), (412, "ERR_REVISION_CONFLICT".to_owned()));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(install_frames(&b.h).len(), 3);
    assert_eq!(b.helper.verbs().len(), 4);
    assert_eq!(b.set.state("cp-023"), ProviderState::NotInstalled);

    // enable at revision 3
    let (s, _, r) = patch(
        &b.h,
        &b.admin,
        Some("ik_patch_enable_0001"),
        &b.id,
        Some("\"r3\""),
        &desired("enabled"),
    );
    assert_eq!(s, 202, "{r}");
    assert_eq!(json(&r)["revision"], "4");
    let frames = install_frames(&b.h);
    assert_eq!(frames.len(), 4);
    let (enabled_seq, rec) = &frames[3];
    assert!(enabled_seq > disabled_seq);
    assert_eq!(
        (rec.state, rec.desired),
        (InstallationState::Active, DesiredState::Enabled)
    );
    // the run set takes CP-023 back; its supervisor finds no socket, and the ticker re-issues the Start
    assert_eq!(
        b.helper.verbs_after(5),
        [
            "install_release",
            "activate_generation",
            "unit_control",
            "unit_control",
            "unit_control"
        ]
    );
    {
        let seen = b.helper.seen.lock().unwrap();
        assert_unit_control(&seen[4], &seen[0], UnitOp::Start, *enabled_seq);
    }
    // the executed Start on the card: the socket listens again, and the supervisor's verified session comes up
    let serving = Serving::start(&b.d.0);
    wait_state(&b.set, ProviderState::Running);
    // exactly one Start: nothing more once the socket is there
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(b.helper.verbs().len(), 5);
    b.set.stop_all();
    assert!(serving.end() >= 1);
    drop(b.helper);
}

/// DENY: a caller without the action (no session, the restricted claim session), the cluster listener, and a stale
/// `If-Match` are refused with the route's codes; each journals no `0x8032` record and queues no Stop, and the
/// provider keeps running.
#[test]
fn s22_5db2_refused_patches_journal_nothing_and_stop_nothing() {
    let b = running_bed("patch-stop-deny");
    let disable = desired("disabled");
    let journalled = journal_frames(&b.h).len();
    let records = install_frames(&b.h).len();
    // no session
    let (s, _, r) = ask(
        &b.h,
        request(
            "PATCH",
            &format!("{INSTALLATIONS_PATH}/{}", b.id),
            None,
            "idempotency-key: ik_patch_deny_0001\r\nif-match: \"r2\"\r\n",
            &disable,
        ),
    );
    assert_eq!((s, detail(&r)), (401, "AUZ_TOKEN_INVALID".to_owned()));
    // the claim's restricted session: not an unrestricted node.admin
    let (s, _, r) = patch(
        &b.h,
        &b.restricted,
        Some("ik_patch_deny_0002"),
        &b.id,
        Some("\"r2\""),
        &disable,
    );
    assert_eq!((s, detail(&r)), (403, "AUZ_DENIED".to_owned()));
    // the cluster listener, even with the administrator's token
    let (s, r) = ask_cluster(
        &b.h,
        request(
            "PATCH",
            &format!("{INSTALLATIONS_PATH}/{}", b.id),
            Some(&b.admin),
            "idempotency-key: ik_patch_deny_0003\r\nif-match: \"r2\"\r\n",
            &disable,
        ),
    );
    assert_eq!(
        (s, detail(&r)),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned())
    );
    // a stale revision, and one ahead of the installation's
    for stale in ["\"r1\"", "\"r3\""] {
        let (s, _, r) = patch(
            &b.h,
            &b.admin,
            Some("ik_patch_deny_0004"),
            &b.id,
            Some(stale),
            &disable,
        );
        assert_eq!(
            (s, detail(&r)),
            (412, "ERR_REVISION_CONFLICT".to_owned()),
            "{stale}"
        );
    }
    // nothing journalled, no Stop queued (the ticker ran many times meanwhile), the provider still runs
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(journal_frames(&b.h).len(), journalled);
    assert_eq!(install_frames(&b.h).len(), records);
    assert_eq!(
        b.helper.verbs(),
        ["install_release", "activate_generation", "unit_control"]
    );
    assert_eq!(b.set.state("cp-023"), ProviderState::Running);
    b.set.stop_all();
    assert!(b.serving.end() >= 1);
    drop(b.helper);
}
