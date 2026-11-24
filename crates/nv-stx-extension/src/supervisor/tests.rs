//! The worker supervisor (WP-D1-07 task 2, first slice): its rules on a scripted launcher, then the real SDK worker
//! (the `seccomp_worker` example) started, served, killed and replaced through the supervised gate (feature
//! `local-launch`). Every DENY is paired with the ALLOW twin on the same supervisor.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // a test module; SEAM-01 §3.11

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nv_stx_extension_api::hooks::BoundedReason;

use super::*;

fn hook() -> HookId {
    HookId::from_name("put.admit").unwrap()
}

fn view<'a>(md: &'a [(&'a [u8], &'a [u8])]) -> MetadataView<'a> {
    MetadataView {
        content_type: b"text/csv",
        user_metadata: md,
    }
}

const DEADLINE: Duration = Duration::from_secs(2);
const DIGEST: [u8; 32] = [0xD1; 32];

fn key(generation: u64) -> WorkerKey {
    WorkerKey {
        binding: [0xB1; 16],
        generation,
        digest: DIGEST,
        namespace: None,
    }
}

/// One scripted worker: answers from `answers` in order (then `Continue`), records its own kill.
struct Fake {
    pid: i32,
    digest: [u8; 32],
    answers: Vec<Result<GateOutcome, ExtError>>,
    killed: Arc<AtomicBool>,
    /// What the broker's session would have observed of each call (WP-D2-04 task 7).
    usage: InvocationUsage,
}

impl LiveWorker for Fake {
    fn digest(&self) -> [u8; 32] {
        self.digest
    }
    fn usage(&self) -> InvocationUsage {
        self.usage
    }
    fn pid(&self) -> i32 {
        self.pid
    }
    fn gate(
        &mut self,
        _hook: HookId,
        _input: MetadataView<'_>,
        _deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        assert!(
            !self.killed.load(Ordering::SeqCst),
            "a killed worker was asked"
        );
        if self.answers.is_empty() {
            Ok(GateOutcome::Continue)
        } else {
            self.answers.remove(0)
        }
    }
    fn pre_publish(
        &mut self,
        _hook: HookId,
        _input: CandidateView<'_>,
        _deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        assert!(
            !self.killed.load(Ordering::SeqCst),
            "a killed worker was asked"
        );
        Ok(PrePublishOutcome::Publish {
            metadata: Vec::new(),
        })
    }
    fn kill(&mut self) {
        self.killed.store(true, Ordering::SeqCst);
    }
}

/// Launches `Fake`s with fresh pids; `next` scripts each launch (`None`: the launch fails), then plain workers.
#[derive(Default)]
struct Launcher {
    launches: AtomicUsize,
    next_pid: AtomicI32,
    #[allow(clippy::type_complexity)]
    next: Mutex<Vec<Option<([u8; 32], Vec<Result<GateOutcome, ExtError>>)>>>,
    kills: Mutex<Vec<(i32, Arc<AtomicBool>)>>,
    /// The settings each launch was given, in order.
    configs: Mutex<Vec<Vec<u8>>>,
    /// What each launched worker's session observes of every call (WP-D2-04 task 7).
    usage: Mutex<InvocationUsage>,
}

impl Launcher {
    fn killed(&self, pid: i32) -> bool {
        self.kills
            .lock()
            .unwrap()
            .iter()
            .any(|(p, k)| *p == pid && k.load(Ordering::SeqCst))
    }
}

impl WorkerLauncher for Arc<Launcher> {
    fn launch(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
    ) -> Result<Box<dyn LiveWorker>, ExtError> {
        self.launches.fetch_add(1, Ordering::SeqCst);
        self.configs
            .lock()
            .unwrap()
            .push(config.settings_json.clone());
        let script = {
            let mut n = self.next.lock().unwrap();
            if n.is_empty() {
                Some((key.digest, Vec::new()))
            } else {
                n.remove(0)
            }
        };
        let (digest, answers) = script.ok_or(ExtError::ProviderUnavailable)?;
        let pid = self.next_pid.fetch_add(1, Ordering::SeqCst) + 100;
        let killed = Arc::new(AtomicBool::new(false));
        self.kills.lock().unwrap().push((pid, killed.clone()));
        Ok(Box::new(Fake {
            pid,
            digest,
            answers,
            killed,
            usage: *self.usage.lock().unwrap(),
        }))
    }
}

fn supervisor() -> (Arc<Launcher>, WorkerSupervisor<Arc<Launcher>>) {
    let l = Arc::new(Launcher::default());
    (l.clone(), WorkerSupervisor::new(l))
}

/// S4.23 slice 1b: each launch gets the binding's settings; a worker serves only the settings it was launched with, so
/// other settings under the same key start a fresh one (and the same settings keep it). A gate launches with `{}`.
#[test]
fn s423_a_worker_is_launched_with_its_bindings_settings_and_only_serves_them() {
    let (l, s) = supervisor();
    let object = ObservedObject {
        bucket: b"b",
        key: b"in/a",
        size: 1,
        content_type: b"",
        user_metadata: &[],
        version_seq: 1,
        version_kind: 1,
    };
    let a = BindingConfigOffer {
        settings_json: br#"{"key_prefix":"in/"}"#.to_vec(),
    };
    let b = BindingConfigOffer {
        settings_json: br#"{"key_prefix":"out/"}"#.to_vec(),
    };
    let hook = HookId::from_name("object.committed").unwrap();
    // the fake answers observe with its default (no event wire); the launches are what is checked
    let _ = s.observe_configured(&key(1), &a, hook, object, DEADLINE, None);
    let _ = s.observe_configured(&key(1), &a, hook, object, DEADLINE, None);
    assert_eq!(
        l.launches.load(Ordering::SeqCst),
        1,
        "same settings: same worker"
    );
    let _ = s.observe_configured(&key(1), &b, hook, object, DEADLINE, None);
    assert_eq!(
        l.launches.load(Ordering::SeqCst),
        2,
        "other settings: a fresh worker"
    );
    assert!(l.killed(100), "the first settings' worker was ended");
    let _ = s.gate(&key(1), self::hook(), view(&[]), DEADLINE);
    assert_eq!(
        *l.configs.lock().unwrap(),
        vec![a.settings_json, b.settings_json, b"{}".to_vec()]
    );
}

#[test]
fn allow_the_first_dispatch_launches_one_worker_and_reuses_it() {
    let (l, s) = supervisor();
    assert_eq!(
        s.worker_pid(),
        None,
        "nothing runs before the first dispatch"
    );
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Ok(GateOutcome::Continue)
    );
    let pid = s.worker_pid().unwrap();
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(s.worker_pid(), Some(pid));
    assert_eq!(l.launches.load(Ordering::SeqCst), 1);
}

#[test]
fn deny_a_failed_worker_is_never_asked_again_and_a_fresh_one_serves_next() {
    for failure in [
        ExtError::WorkerCrashed,
        ExtError::HookTimeout,
        ExtError::WorkerUnauthenticated,
    ] {
        let (l, s) = supervisor();
        l.next.lock().unwrap().push(Some((
            DIGEST,
            vec![Ok(GateOutcome::Continue), Err(failure)],
        )));
        assert_eq!(
            s.gate(&key(1), hook(), view(&[]), DEADLINE),
            Ok(GateOutcome::Continue)
        );
        assert_eq!(s.gate(&key(1), hook(), view(&[]), DEADLINE), Err(failure));
        assert!(
            l.killed(100),
            "{failure:?}: the failed worker was not killed"
        );
        assert_eq!(s.worker_pid(), None);
        // it had answered, so the next dispatch runs on a fresh process at once
        assert_eq!(
            s.gate(&key(1), hook(), view(&[]), DEADLINE),
            Ok(GateOutcome::Continue)
        );
        assert_eq!(s.worker_pid(), Some(101), "{failure:?}");
        assert_eq!(l.launches.load(Ordering::SeqCst), 2);
    }
}

/// Review M2 of #1778: a worker that dies on its first call every time is not relaunched for every request.
#[test]
fn deny_a_crash_loop_backs_off_and_allow_a_worker_that_answered_resets_it() {
    let (l, s) = supervisor();
    l.next.lock().unwrap().extend([
        Some((DIGEST, vec![Err(ExtError::WorkerCrashed)])),
        Some((DIGEST, vec![Err(ExtError::WorkerCrashed)])),
    ]);
    // DENY: the first worker dies before answering anything; the next call inside the backoff launches nothing
    let before = Instant::now();
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Err(ExtError::WorkerCrashed)
    );
    // the crash scheduled a wait (read, not timed); a call inside it launches nothing
    let retry_at = s.state.lock().unwrap().retry_at.unwrap();
    assert!(
        retry_at >= before + RESTART_BACKOFF_MIN,
        "no backoff after a crash loop"
    );
    if Instant::now() < retry_at {
        assert_eq!(
            s.gate(&key(1), hook(), view(&[]), DEADLINE),
            Err(ExtError::ProviderUnavailable)
        );
        assert_eq!(l.launches.load(Ordering::SeqCst), 1);
    }
    // the second one dies the same way: its wait doubles (read, not timed)
    std::thread::sleep(RESTART_BACKOFF_MIN + Duration::from_millis(20));
    let second = Instant::now();
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Err(ExtError::WorkerCrashed)
    );
    let retry_at = s.state.lock().unwrap().retry_at.unwrap();
    assert!(
        retry_at >= second + RESTART_BACKOFF_MIN * 2,
        "the wait did not double"
    );
    // ALLOW: the third (healthy) one answers, and the backoff is back at its floor
    std::thread::sleep(RESTART_BACKOFF_MIN * 2 + Duration::from_millis(20));
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(l.launches.load(Ordering::SeqCst), 3);
    assert_eq!(s.state.lock().unwrap().backoff, RESTART_BACKOFF_MIN);
}

#[test]
fn allow_a_typed_author_answer_leaves_the_worker_in_place() {
    let (l, s) = supervisor();
    let deny = GateOutcome::Deny {
        reason: BoundedReason::new("no"),
        code: None,
    };
    l.next.lock().unwrap().push(Some((
        DIGEST,
        vec![Err(ExtError::HookError), Ok(deny.clone())],
    )));
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Err(ExtError::HookError)
    );
    assert_eq!(s.gate(&key(1), hook(), view(&[]), DEADLINE), Ok(deny));
    assert_eq!(s.worker_pid(), Some(100));
    assert!(!l.killed(100));
    assert_eq!(l.launches.load(Ordering::SeqCst), 1);
}

#[test]
fn deny_other_bytes_than_the_pin_and_back_off_a_failed_launch() {
    let (l, s) = supervisor();
    let mut other = DIGEST;
    other[0] ^= 1;
    l.next.lock().unwrap().push(Some((other, Vec::new())));
    // DENY: a worker of other bytes is killed before it is asked anything (Fake asserts it is never asked)
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Err(ExtError::ProviderUnavailable)
    );
    assert!(l.killed(100));
    assert_eq!(s.worker_pid(), None);
    // within the backoff no launch is tried
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Err(ExtError::ProviderUnavailable)
    );
    assert_eq!(l.launches.load(Ordering::SeqCst), 1);
    // after it, the next launch (the pinned bytes) serves
    std::thread::sleep(RESTART_BACKOFF_MIN + Duration::from_millis(20));
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(l.launches.load(Ordering::SeqCst), 2);
    // a failing launcher: ProviderUnavailable, then the backoff doubles
    let (l, s) = supervisor();
    l.next.lock().unwrap().extend([None, None]);
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Err(ExtError::ProviderUnavailable)
    );
    std::thread::sleep(RESTART_BACKOFF_MIN + Duration::from_millis(20));
    let before = Instant::now();
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Err(ExtError::ProviderUnavailable)
    );
    // the second failure schedules its retry twice the first wait away (read, not timed: no upper bound to race)
    let retry_at = s.state.lock().unwrap().retry_at.unwrap();
    assert!(
        retry_at >= before + RESTART_BACKOFF_MIN * 2,
        "the backoff did not double"
    );
    // an immediate call is inside it: no third launch
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Err(ExtError::ProviderUnavailable)
    );
    assert_eq!(l.launches.load(Ordering::SeqCst), 2);
}

#[test]
fn deny_a_worker_serving_another_key_and_allow_a_fresh_one_for_the_new_key() {
    let (l, s) = supervisor();
    assert_eq!(
        s.gate(&key(1), hook(), view(&[]), DEADLINE),
        Ok(GateOutcome::Continue)
    );
    // a new binding generation: the old worker is ended, never asked, and a fresh process serves
    assert_eq!(
        s.gate(&key(2), hook(), view(&[]), DEADLINE),
        Ok(GateOutcome::Continue)
    );
    assert!(l.killed(100));
    assert_eq!(s.worker_pid(), Some(101));
    // a new release digest for the same generation is a new key too
    let mut k = key(2);
    k.digest = [0xD2; 32];
    assert_eq!(
        s.gate(&k, hook(), view(&[]), DEADLINE),
        Ok(GateOutcome::Continue)
    );
    assert!(l.killed(101));
    assert_eq!(l.launches.load(Ordering::SeqCst), 3);
    // the supervisor's drop kills the last one
    drop(s);
    assert!(l.killed(102));
}

/// WP-D2-04 task 7 (SEAM-16 §3.25): with meters, each call that reached the worker is counted once, whatever it
/// answered, in the series of the broker's worker key and the caller's charge, with what the broker's session observed.
/// DENY: a call with no charge, on a key with no namespace, or with an input the worker's wire cannot carry (it never
/// reached the worker) counts nothing.
#[test]
fn s34t7_each_call_that_reached_the_worker_is_counted_from_the_brokers_key_and_charge() {
    use nv_stx_billing::evidence::{Body, decode};
    use nv_stx_billing::producer::{ProducerEpoch, ProducerId};
    use nv_stx_types::id::BucketId;

    let l = Arc::new(Launcher::default());
    *l.usage.lock().unwrap() = InvocationUsage {
        cpu_ms: 0,
        output_bytes: 10,
        egress_bytes: 3,
    };
    let meters = Arc::new(
        PluginMeters::new(
            ProducerId::from_bytes([0x3C; 16]).unwrap(),
            0,
            ProducerEpoch {
                boot_seq: 1,
                boot_nonce: 1,
            },
            false,
        )
        .unwrap(),
    );
    let s = WorkerSupervisor::new(l.clone()).with_meters(meters.clone());
    let mut k = key(4);
    k.namespace = Some([0x4E; 16]);
    let charge = InvocationCharge {
        bucket: Some(BucketId::from_bytes([0xBB; 16]).unwrap()),
        principal: None,
    };
    let none = BindingConfigOffer::default();
    l.next.lock().unwrap().push(Some((
        DIGEST,
        vec![
            Ok(GateOutcome::Continue),
            Err(ExtError::HookError),
            Ok(GateOutcome::Continue),
        ],
    )));
    // ALLOW: three calls on the worker, one of them the author's own error: three invocations
    for _ in 0..3 {
        let _ = s.gate_on(
            &k,
            &none,
            None,
            Some(&charge),
            hook(),
            view(&[]),
            DEADLINE,
            None,
        );
    }
    // DENY: no charge; a key with no namespace; an input the worker cannot carry (the fake's observe default)
    let _ = s.gate(&k, hook(), view(&[]), DEADLINE);
    let _ = s.gate_on(
        &key(4),
        &none,
        None,
        Some(&charge),
        hook(),
        view(&[]),
        DEADLINE,
        None,
    );
    let object = ObservedObject {
        bucket: b"b",
        key: b"in/a",
        size: 1,
        content_type: b"",
        user_metadata: &[],
        version_seq: 1,
        version_kind: 1,
    };
    let observed = s.observe_on(
        &k,
        &none,
        Some(&charge),
        HookId::from_name("object.committed").unwrap(),
        object,
        DEADLINE,
        None,
    );
    assert_eq!(observed, Err(ExtError::ProviderUnavailable));
    let sealed = meters.cut(false, true);
    assert_eq!(sealed.len(), 1);
    let Some(Body::Counter(c)) = decode(&sealed[0].parts[0]).unwrap().body else {
        panic!("not a counter checkpoint");
    };
    let got: Vec<(u32, u64)> = c
        .series
        .iter()
        .map(|d| (d.meter_ordinal, d.delta))
        .collect();
    assert_eq!(got, [(0x0030, 3), (0x0032, 30), (0x0033, 9)]);
    for d in &c.series {
        assert_eq!(d.binding_id, vec![0xB1; 16]);
        assert_eq!(d.binding_generation, 4);
        assert_eq!(d.bucket_id, vec![0xBB; 16]);
        assert!(d.principal_id.is_empty(), "no principal: Anonymous");
    }
}

/// S3.4 follow-up to WP-D2-04 task 7 (XO MINOR on #3050): the binding route's calls, `put.admit` through
/// `gate_configured` and `object.pre-publish` through `pre_publish_configured` (storage's bound worker), are counted as
/// the supervised gate's are when the caller passes its charge. ALLOW: one of each with a charge is two invocations in
/// the charge's series. DENY: the same calls with no charge count nothing.
#[test]
fn s34_the_binding_routes_gate_and_pre_publish_are_counted_with_the_callers_charge() {
    use nv_stx_billing::evidence::{Body, decode};
    use nv_stx_billing::producer::{ProducerEpoch, ProducerId};
    use nv_stx_types::id::BucketId;

    let l = Arc::new(Launcher::default());
    let meters = Arc::new(
        PluginMeters::new(
            ProducerId::from_bytes([0x3D; 16]).unwrap(),
            0,
            ProducerEpoch {
                boot_seq: 1,
                boot_nonce: 1,
            },
            false,
        )
        .unwrap(),
    );
    let s = WorkerSupervisor::new(l.clone()).with_meters(meters.clone());
    let mut k = key(5);
    k.namespace = Some([0x4E; 16]);
    let charge = InvocationCharge {
        bucket: Some(BucketId::from_bytes([0xBC; 16]).unwrap()),
        principal: None,
    };
    let config = BindingConfigOffer::default();
    let candidate = CandidateView {
        bucket: b"b",
        key: b"in/a",
        size: 1,
        content_type: b"",
        user_metadata: &[],
    };
    let pre = HookId::from_name("object.pre-publish").unwrap();
    // DENY: no charge, nothing counted
    assert_eq!(
        s.gate_configured(&k, &config, None, hook(), view(&[]), DEADLINE),
        Ok(GateOutcome::Continue)
    );
    assert!(
        s.pre_publish_configured(&k, &config, None, pre, candidate, DEADLINE)
            .is_ok()
    );
    // ALLOW: the same two calls charged
    assert_eq!(
        s.gate_configured(&k, &config, Some(&charge), hook(), view(&[]), DEADLINE),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(
        s.pre_publish_configured(&k, &config, Some(&charge), pre, candidate, DEADLINE),
        Ok(PrePublishOutcome::Publish {
            metadata: Vec::new()
        })
    );
    let sealed = meters.cut(false, true);
    assert_eq!(sealed.len(), 1);
    let Some(Body::Counter(c)) = decode(&sealed[0].parts[0]).unwrap().body else {
        panic!("not a counter checkpoint");
    };
    let invocations: Vec<_> = c
        .series
        .iter()
        .filter(|d| d.meter_ordinal == 0x0030)
        .collect();
    assert_eq!(invocations.len(), 1, "one series");
    assert_eq!(
        invocations[0].delta, 2,
        "the two charged calls, not the two uncharged"
    );
    assert_eq!(invocations[0].bucket_id, vec![0xBC; 16]);
    assert_eq!(invocations[0].binding_generation, 5);
}

/// The real SDK worker through the supervised gate: launched on first dispatch, answers ALLOW and DENY, killed from
/// outside and replaced by a fresh process, replaced again on a new binding generation, and refused when the pin is
/// not its bytes.
#[cfg(feature = "local-launch")]
#[test]
fn the_real_sdk_worker_is_started_served_and_replaced() {
    // the shared staleness check, also included by the allowlist tests; each `#[path]` copy is test-only
    #[allow(clippy::duplicate_mod)]
    #[path = "../../tests/support/dep_info.rs"]
    mod dep_info;

    use rustix::process::{Pid, Signal, kill_process};

    let alive = |pid: i32| std::path::Path::new(&format!("/proc/{pid}")).exists();
    let exe = dep_info::example("seccomp_worker");
    let bytes = std::fs::read(&exe).unwrap();
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(d.as_ref());
    let scratch = std::env::temp_dir().join(format!("nvstx-supervisor-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    let k1 = WorkerKey {
        binding: [0xB1; 16],
        generation: 1,
        digest,
        namespace: None,
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let s2 = scratch.clone();
    std::thread::spawn(move || {
        let gate = SupervisedGate::new(LocalDevLauncher::new(exe, s2).unwrap(), k1);
        let ds: &[(&[u8], &[u8])] = &[(b"dataset-id", b"ds-1")];
        // the first dispatch comes from a thread that then ends (a storage session closing): the worker's
        // parent-death signal follows the launcher's own thread, so the worker outlives it
        let allow = std::thread::scope(|sc| {
            sc.spawn(|| gate.gate(hook(), view(ds), DEADLINE))
                .join()
                .unwrap()
        });
        let pid1 = gate.supervisor().worker_pid().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let deny = gate.gate(hook(), view(&[]), DEADLINE);
        let same = gate.supervisor().worker_pid() == Some(pid1);
        // the worker dies outside the host's control
        kill_process(Pid::from_raw(pid1).unwrap(), Signal::KILL).unwrap();
        let crashed = gate.gate(hook(), view(ds), DEADLINE);
        let gone_after_crash = gate.supervisor().worker_pid().is_none();
        let fresh = gate.gate(hook(), view(ds), DEADLINE);
        let pid2 = gate.supervisor().worker_pid().unwrap();
        // a new binding generation: a fresh process, the old one ended
        gate.rebind(WorkerKey {
            generation: 2,
            ..k1
        });
        let regen = gate.gate(hook(), view(ds), DEADLINE);
        let pid3 = gate.supervisor().worker_pid().unwrap();
        let pid2_gone = !alive(pid2);
        // DENY: a pin that is not these bytes runs nothing
        let mut other = k1;
        other.digest[0] ^= 1;
        gate.rebind(other);
        let pinned = gate.gate(hook(), view(ds), DEADLINE);
        let none_after_pin = gate.supervisor().worker_pid().is_none();
        let pid3_gone = !alive(pid3);
        let _ = tx.send((
            allow,
            deny,
            same,
            crashed,
            gone_after_crash,
            fresh,
            (pid1, pid2, pid3),
            regen,
            pid2_gone,
            pinned,
            none_after_pin,
            pid3_gone,
        ));
    });
    let (
        allow,
        deny,
        same,
        crashed,
        gone_after_crash,
        fresh,
        (pid1, pid2, pid3),
        regen,
        pid2_gone,
        pinned,
        none_after_pin,
        pid3_gone,
    ) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("the supervised run did not finish: a hang");
    let _ = std::fs::remove_dir_all(&scratch);
    assert_eq!(allow, Ok(GateOutcome::Continue));
    assert_eq!(
        deny,
        Ok(GateOutcome::Deny {
            reason: BoundedReason::new("dataset-id metadata is required"),
            code: None,
        })
    );
    assert!(
        same,
        "the healthy worker was replaced (or died with its first caller's thread)"
    );
    assert_eq!(crashed, Err(ExtError::WorkerCrashed));
    assert!(gone_after_crash, "the failed worker was kept");
    assert_eq!(fresh, Ok(GateOutcome::Continue));
    assert_eq!(regen, Ok(GateOutcome::Continue));
    assert!(
        pid1 != pid2 && pid2 != pid3 && pid1 != pid3,
        "{pid1} {pid2} {pid3}"
    );
    assert!(!alive(pid1), "the killed worker was not reaped");
    assert!(
        pid2_gone,
        "the previous generation's worker outlived the rebind"
    );
    assert_eq!(pinned, Err(ExtError::ProviderUnavailable));
    assert!(none_after_pin);
    assert!(
        pid3_gone,
        "the last worker outlived the move to another pin"
    );
}

/// s39cp8 (SEAM-16 INV-EXT-29, INV-EXT-59): the real SDK worker launched by `LocalDevLauncher::for_release`, pinned to
/// a release digest that is not its bytes' SHA-256 (a manifest digest, as a release tree pins it).
/// - ALLOW: the worker completes a real `HELLO` (its echo of `LAUNCH.release_digest` checked against the pinned and
///   launched digests, `rpc::hello::negotiate`), serves through the supervised gate, and reports the release digest.
/// - DENY: a key pinning another release is refused before the launching thread is asked: the launcher answers `Err`
///   where the same launcher with the right key starts this very worker, and no worker runs.
#[cfg(feature = "local-launch")]
#[test]
fn s39cp8_a_release_launch_runs_its_release_and_refuses_another_key() {
    #[allow(clippy::duplicate_mod)]
    #[path = "../../tests/support/dep_info.rs"]
    mod dep_info;
    use crate::sandbox::unit_launch::PinnedExecutable;

    let exe = dep_info::example("seccomp_worker");
    let file_digest = sha256_of(&std::fs::read(&exe).unwrap());
    let release = [0x5A; 32];
    assert_ne!(
        release, file_digest,
        "harness: the release is not the bytes' digest"
    );
    let scratch = std::env::temp_dir().join(format!("nvstx-s39cp8-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    let key = WorkerKey {
        binding: [0xB2; 16],
        generation: 1,
        digest: release,
        namespace: None,
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let s2 = scratch.clone();
    std::thread::spawn(move || {
        let pinned = PinnedExecutable::of_release(exe, file_digest, release);
        // DENY: another release's key, on a launcher of this one
        let other = WorkerKey {
            digest: file_digest,
            ..key
        };
        let l = LocalDevLauncher::for_release(pinned.clone(), s2.clone()).unwrap();
        let refused = l
            .launch(&other, &BindingConfigOffer::default())
            .map(|w| w.pid());
        // ALLOW twin on the same launcher: the release's own key starts the worker
        let started = l
            .launch(&key, &BindingConfigOffer::default())
            .map(|w| w.digest());
        drop(l);
        // ALLOW through the supervised gate: HELLO, then a served call
        let gate = SupervisedGate::new(LocalDevLauncher::for_release(pinned, s2).unwrap(), key);
        let ds: &[(&[u8], &[u8])] = &[(b"dataset-id", b"ds-1")];
        let served = gate.gate(hook(), view(ds), DEADLINE);
        let running = gate.supervisor().worker_pid().is_some();
        let _ = tx.send((refused, started, served, running));
    });
    let (refused, started, served, running) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("the release launch did not finish: a hang");
    let _ = std::fs::remove_dir_all(&scratch);
    assert_eq!(refused.err(), Some(ExtError::ProviderUnavailable));
    assert_eq!(
        started.ok(),
        Some(release),
        "the worker is pinned to the release"
    );
    assert_eq!(served, Ok(GateOutcome::Continue));
    assert!(running, "the release's worker serves");
}

#[cfg(feature = "local-launch")]
fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// An arm of `fault` for any hook on `prefix`.
#[cfg(feature = "dev-failpoints")]
fn arm(fault: CallFault, prefix: &[u8]) -> FaultArm {
    FaultArm {
        fault,
        hook: None,
        prefix: prefix.to_vec(),
        count: None,
    }
}

/// An arm of `fault` for `hook` on `prefix` that acts on the next `n` matching calls only (S3.9 P3).
#[cfg(feature = "dev-failpoints")]
fn arm_n(fault: CallFault, hook: Option<HookId>, prefix: &[u8], n: u64) -> FaultArm {
    FaultArm {
        hook,
        count: Some(HitCount::new(n).unwrap()),
        ..arm(fault, prefix)
    }
}

/// S3.9 P3 (CT-ERR-29's kill once): a count-1 `ext.worker.kill` acts on exactly one of three matching calls.
/// ALLOW: the first matching call is killed. DENY: the second and third are not (the arm is spent). PRESERVE: a call of
/// another hook or on another key never fires and never takes the count (the arm still fires on its first match after
/// them); the always-on form fires on every matching call. No worker is involved: nothing is signalled.
#[cfg(feature = "dev-failpoints")]
#[test]
fn s39_a_count_one_arm_fires_on_the_first_matching_call_only() {
    let committed = HookId::from_name("object.committed").unwrap();
    let (_, s) = supervisor();
    let s = s.with_failpoints(vec![arm_n(
        CallFault::WorkerKill,
        Some(committed),
        b"cp8k/",
        1,
    )]);
    // never matching: another hook on the key, the hook on another key, the hook on no key
    assert_eq!(s.fault_at(hook(), Some(b"cp8k/a")), None);
    assert_eq!(s.fault_at(committed, Some(b"other/a")), None);
    assert_eq!(s.fault_at(committed, None), None);
    assert_eq!(s.faults[0].count.as_ref().map(HitCount::left), Some(1));
    // ALLOW, then DENY twice
    assert_eq!(
        s.fault_at(committed, Some(b"cp8k/a")),
        Some(CallFault::WorkerKill)
    );
    assert_eq!(s.fault_at(committed, Some(b"cp8k/a")), None, "the 2nd call");
    assert_eq!(s.fault_at(committed, Some(b"cp8k/b")), None, "the 3rd call");
    assert_eq!(s.faults[0].count.as_ref().map(HitCount::left), Some(0));

    // the always-on form, unchanged: every matching call, never another
    let (_, s) = supervisor();
    let s = s.with_failpoints(vec![arm(CallFault::WorkerKill, b"cp8k/")]);
    for _ in 0..3 {
        assert_eq!(
            s.fault_at(committed, Some(b"cp8k/a")),
            Some(CallFault::WorkerKill)
        );
    }
    assert_eq!(s.fault_at(committed, Some(b"x/cp8k/a")), None);

    // a count of 2 spends on two calls; a spent arm lets a later arm on the same key act
    let (_, s) = supervisor();
    let s = s.with_failpoints(vec![
        arm_n(CallFault::WorkerKill, None, b"k/", 2),
        arm(CallFault::HookTimeout, b"k/"),
    ]);
    assert_eq!(
        s.fault_at(hook(), Some(b"k/1")),
        Some(CallFault::WorkerKill)
    );
    assert_eq!(
        s.fault_at(hook(), Some(b"k/2")),
        Some(CallFault::WorkerKill)
    );
    assert_eq!(
        s.fault_at(hook(), Some(b"k/3")),
        Some(CallFault::HookTimeout)
    );
}

/// S3.9 P3: clones of one counted arm share its count, so arming two supervisors (the resolver's per-binding ones)
/// with the same count-1 arm kills one call in all, not one per supervisor.
#[cfg(feature = "dev-failpoints")]
#[test]
fn s39_clones_of_a_counted_arm_share_its_count() {
    let a = arm_n(CallFault::WorkerKill, None, b"k/", 1);
    let (_, s1) = supervisor();
    let (_, s2) = supervisor();
    let (s1, s2) = (
        s1.with_failpoints(vec![a.clone()]),
        s2.with_failpoints(vec![a]),
    );
    assert_eq!(
        s1.fault_at(hook(), Some(b"k/a")),
        Some(CallFault::WorkerKill)
    );
    assert_eq!(s2.fault_at(hook(), Some(b"k/a")), None);
    assert_eq!(s1.fault_at(hook(), Some(b"k/a")), None);
}

/// A run-time source that answers `fault` for keys under `prefix`, counting each answer.
#[cfg(feature = "dev-failpoints")]
struct Source {
    prefix: &'static [u8],
    fault: CallFault,
    asked: AtomicUsize,
}

#[cfg(feature = "dev-failpoints")]
impl CallFaults for Source {
    fn fire(&self, _hook: HookId, object: &[u8]) -> Option<CallFault> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        object.starts_with(self.prefix).then_some(self.fault)
    }
}

/// S3.9 P3: the run-time source is asked only when no start-time arm matched, and its answer acts like an arm's.
/// PRESERVE: a call on no key never reaches it; without a source nothing changes.
#[cfg(feature = "dev-failpoints")]
#[test]
fn s39_the_run_time_source_is_asked_when_no_start_arm_matches() {
    let src = Arc::new(Source {
        prefix: b"rt/",
        fault: CallFault::WorkerKill,
        asked: AtomicUsize::new(0),
    });
    let (_, s) = supervisor();
    let s = s
        .with_failpoints(vec![arm(CallFault::HookTimeout, b"bed/")])
        .with_fault_source(src.clone());
    assert_eq!(
        s.fault_at(hook(), Some(b"bed/a")),
        Some(CallFault::HookTimeout)
    );
    assert_eq!(src.asked.load(Ordering::SeqCst), 0, "a start arm matched");
    assert_eq!(
        s.fault_at(hook(), Some(b"rt/a")),
        Some(CallFault::WorkerKill)
    );
    assert_eq!(s.fault_at(hook(), Some(b"x/a")), None);
    assert_eq!(s.fault_at(hook(), None), None);
    assert_eq!(src.asked.load(Ordering::SeqCst), 2);
}

/// S3.9 P3: the bed form's `:<count>` suffix, after the optional hook. ALLOW: `:1` and `:1000000`, with and without a
/// hook, and a prefix holding ':' (the count is read before '=' only). DENY: an empty, zero, signed, spaced,
/// non-decimal or too large count, and a count before the hook, arm nothing.
#[cfg(feature = "dev-failpoints")]
#[test]
fn s39_the_bed_form_takes_a_count_suffix() {
    let committed = HookId::from_name("object.committed");
    assert_eq!(
        FaultArm::parse("ext.worker.kill@object.committed:1=cp8k/"),
        Ok(arm_n(CallFault::WorkerKill, committed, b"cp8k/", 1))
    );
    assert_eq!(
        FaultArm::parse("ext.worker.kill:1000000=a:b/").map(|a| (a.count, a.prefix)),
        Ok((HitCount::new(1_000_000), b"a:b/".to_vec()))
    );
    // PRESERVE: no suffix is the always-on form
    assert_eq!(
        FaultArm::parse("ext.worker.kill=a:1").map(|a| a.count),
        Ok(None)
    );
    for bad in [
        "ext.worker.kill:=k/",
        "ext.worker.kill:0=k/",
        "ext.worker.kill:+1=k/",
        "ext.worker.kill: 1=k/",
        "ext.worker.kill:x=k/",
        "ext.worker.kill:1000001=k/",
        "ext.worker.kill:1@object.committed=k/",
        "ext.worker.kill@object.committed:1=",
    ] {
        assert!(FaultArm::parse(bad).is_err(), "{bad}");
    }
    assert!(HitCount::new(0).is_none());
}

/// S3.7: the failpoints' names are SEAM-20 §3.28's, an empty prefix arms nothing, and a call is matched by its object
/// key's prefix and, for a qualified arm, its hook (no key, no match). No worker is involved: nothing is signalled.
#[cfg(feature = "dev-failpoints")]
#[test]
fn s37_failpoints_are_named_and_armed_by_hook_and_object_key_prefix() {
    assert_eq!(CallFault::HookTimeout.name(), "ext.hook.timeout");
    assert_eq!(CallFault::WorkerKill.name(), "ext.worker.kill");
    for f in CallFault::ALL {
        assert_eq!(CallFault::parse(f.name()), Some(f));
    }
    assert_eq!(CallFault::parse("ext.outbox.duplicate"), None);
    let pre = HookId::from_name("object.pre-publish").unwrap();
    let (_, s) = supervisor();
    let s = s.with_failpoints(vec![
        arm(CallFault::HookTimeout, b""),
        FaultArm {
            hook: Some(pre),
            ..arm(CallFault::WorkerKill, b"pp/")
        },
        arm(CallFault::WorkerKill, b"k/"),
        arm(CallFault::HookTimeout, b"t/"),
    ]);
    assert_eq!(s.faults.len(), 3, "an empty prefix armed");
    assert_eq!(
        s.fault_at(hook(), Some(b"k/a")),
        Some(CallFault::WorkerKill)
    );
    assert_eq!(s.fault_at(pre, Some(b"t/a")), Some(CallFault::HookTimeout));
    // a qualified arm acts on its hook only
    assert_eq!(s.fault_at(pre, Some(b"pp/a")), Some(CallFault::WorkerKill));
    assert_eq!(s.fault_at(hook(), Some(b"pp/a")), None);
    // PRESERVE: another key, or a call on no object, is never matched
    assert_eq!(s.fault_at(hook(), Some(b"x/k/a")), None);
    assert_eq!(s.fault_at(hook(), None), None);
}

/// S3.7: the bed form `<name>[@<hook>]=<prefix>`. The unqualified form arms every hook; a qualified one names a
/// catalogue hook. DENY: an unknown hook, an unknown point, an empty prefix and an item without `=` arm nothing.
#[cfg(feature = "dev-failpoints")]
#[test]
fn s37_a_fault_arm_parses_the_qualified_and_unqualified_forms() {
    let pre = HookId::from_name("object.pre-publish").unwrap();
    assert_eq!(
        FaultArm::parse("ext.worker.kill=c4/"),
        Ok(arm(CallFault::WorkerKill, b"c4/"))
    );
    assert_eq!(
        FaultArm::parse("ext.worker.kill@object.pre-publish=c4fault-pp/"),
        Ok(FaultArm {
            hook: Some(pre),
            ..arm(CallFault::WorkerKill, b"c4fault-pp/")
        })
    );
    assert_eq!(
        FaultArm::parse("ext.hook.timeout@get.admit=c4fault-get/").map(|a| a.hook),
        Ok(HookId::from_name("get.admit"))
    );
    for bad in [
        "ext.worker.kill@object.pre-publsh=c4/",
        "ext.worker.kill@=c4/",
        "ext.outbox.duplicate=c4/",
        "ext.worker.kill@put.admit=",
        "ext.worker.kill",
    ] {
        assert!(FaultArm::parse(bad).is_err(), "{bad}");
    }
}

/// S3.7 on the real SDK worker (the `seccomp_worker` example), through the supervisor's one call site:
/// - `ext.hook.timeout` (armed key): `EXT_HOOK_TIMEOUT`, the worker ended, and the next call served at once by a fresh
///   process;
/// - `ext.worker.kill` (armed key): `EXT_WORKER_CRASHED` after the worker was held stopped and killed mid-call (the
///   call took at least the hold and far less than its deadline, so it was not a timeout), the process gone and
///   reaped, and the next call served at once by a fresh process;
/// - PRESERVE: an unarmed key is served normally, on the same worker.
#[cfg(all(feature = "local-launch", feature = "dev-failpoints"))]
#[test]
fn s37_the_failpoints_take_the_real_timeout_and_crash_paths_on_the_real_worker() {
    #[allow(clippy::duplicate_mod)]
    #[path = "../../tests/support/dep_info.rs"]
    mod dep_info;

    let alive = |pid: i32| std::path::Path::new(&format!("/proc/{pid}")).exists();
    let exe = dep_info::example("seccomp_worker");
    let bytes = std::fs::read(&exe).unwrap();
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(d.as_ref());
    let scratch = std::env::temp_dir().join(format!("nvstx-supervisor-fp-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    let k1 = WorkerKey {
        binding: [0xB1; 16],
        generation: 1,
        digest,
        namespace: None,
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let s2 = scratch.clone();
    std::thread::spawn(move || {
        let gate = SupervisedGate::new(LocalDevLauncher::new(exe, s2).unwrap(), k1)
            .with_failpoints(vec![
                arm(CallFault::HookTimeout, b"fp-t/"),
                arm(CallFault::WorkerKill, b"fp-k/"),
            ]);
        let ds: &[(&[u8], &[u8])] = &[(b"dataset-id", b"ds-1")];
        let call = |object: &[u8]| {
            gate.supervisor().gate_on(
                &k1,
                &BindingConfigOffer::default(),
                Some(object),
                None,
                hook(),
                view(ds),
                DEADLINE,
                None,
            )
        };
        let pid = || gate.supervisor().worker_pid();
        let warm = call(b"plain/a");
        let pid1 = pid().unwrap();
        let unarmed = call(b"plain/b");
        let same = pid() == Some(pid1);
        let timeout = call(b"fp-t/a");
        let ended_after_timeout = pid().is_none();
        let after_timeout = call(b"plain/c");
        let pid2 = pid().unwrap();
        let t = std::time::Instant::now();
        let kill = call(b"fp-k/a");
        let took = t.elapsed();
        let ended_after_kill = pid().is_none();
        let after_kill = call(b"plain/d");
        let pid3 = pid().unwrap();
        let _ = tx.send((
            (warm, unarmed, same),
            (timeout, ended_after_timeout, after_timeout),
            (kill, took, ended_after_kill, after_kill),
            (pid1, pid2, pid3),
        ));
    });
    let (
        (warm, unarmed, same),
        (timeout, ended_after_timeout, after_timeout),
        (kill, took, ended_after_kill, after_kill),
        (pid1, pid2, pid3),
    ) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("the supervised run did not finish: a hang");
    let _ = std::fs::remove_dir_all(&scratch);
    // PRESERVE: an unarmed key is served, on the same worker
    assert_eq!(warm, Ok(GateOutcome::Continue));
    assert_eq!(unarmed, Ok(GateOutcome::Continue));
    assert!(same, "an unarmed call replaced the worker");
    // ext.hook.timeout: the real timeout path, then a fresh worker at once
    assert_eq!(timeout, Err(ExtError::HookTimeout));
    assert!(ended_after_timeout, "the timed-out worker was kept");
    assert_eq!(after_timeout, Ok(GateOutcome::Continue));
    assert!(!alive(pid1), "the timed-out worker was not reaped");
    // ext.worker.kill: killed mid-call (held at least KILL_AFTER, well inside the deadline), then a fresh worker
    assert_eq!(kill, Err(ExtError::WorkerCrashed));
    assert!(
        took >= KILL_AFTER && took < DEADLINE / 2,
        "the kill call took {took:?}"
    );
    assert!(ended_after_kill, "the killed worker was kept");
    assert_eq!(after_kill, Ok(GateOutcome::Continue));
    assert!(!alive(pid2), "the killed worker was not reaped");
    assert!(
        pid1 != pid2 && pid2 != pid3 && pid1 != pid3,
        "{pid1} {pid2} {pid3}"
    );
}

/// A worker whose gate waits for `go` once it has told `entered`, recording its kill (the withdrawal tests).
struct Held {
    entered: std::sync::mpsc::Sender<()>,
    go: Arc<Mutex<std::sync::mpsc::Receiver<()>>>,
    killed: Arc<AtomicBool>,
}

impl LiveWorker for Held {
    fn digest(&self) -> [u8; 32] {
        DIGEST
    }
    fn pid(&self) -> i32 {
        9
    }
    fn gate(
        &mut self,
        _hook: HookId,
        _input: MetadataView<'_>,
        _deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        assert!(
            !self.killed.load(Ordering::SeqCst),
            "a killed worker was asked"
        );
        let _ = self.entered.send(());
        self.go.lock().unwrap().recv().unwrap();
        Ok(GateOutcome::Continue)
    }
    fn kill(&mut self) {
        self.killed.store(true, Ordering::SeqCst);
    }
}

/// Launches [`Held`] workers, counting launches and keeping each one's kill flag.
struct HeldLauncher {
    entered: std::sync::mpsc::Sender<()>,
    go: Arc<Mutex<std::sync::mpsc::Receiver<()>>>,
    launches: Arc<AtomicUsize>,
    kills: Arc<Mutex<Vec<Arc<AtomicBool>>>>,
}

impl WorkerLauncher for HeldLauncher {
    fn launch(
        &self,
        _key: &WorkerKey,
        _config: &BindingConfigOffer,
    ) -> Result<Box<dyn LiveWorker>, ExtError> {
        self.launches.fetch_add(1, Ordering::SeqCst);
        let killed = Arc::new(AtomicBool::new(false));
        self.kills.lock().unwrap().push(Arc::clone(&killed));
        Ok(Box::new(Held {
            entered: self.entered.clone(),
            go: Arc::clone(&self.go),
            killed,
        }))
    }
}

/// Retiring a release mid-call: the call in flight finishes with its answer, then the worker ends and is never reused.
#[test]
fn s16_withdraw_retire_lets_the_call_in_flight_finish_then_ends_the_worker() {
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let (go, go_rx) = std::sync::mpsc::channel();
    let launches = Arc::new(AtomicUsize::new(0));
    let kills = Arc::new(Mutex::new(Vec::new()));
    let sup = Arc::new(WorkerSupervisor::new(HeldLauncher {
        entered: entered_tx,
        go: Arc::new(Mutex::new(go_rx)),
        launches: Arc::clone(&launches),
        kills: Arc::clone(&kills),
    }));
    let busy = Arc::clone(&sup);
    let call = std::thread::spawn(move || busy.gate(&key(1), hook(), view(&[]), DEADLINE));
    entered.recv().unwrap();
    // the worker is busy: retiring returns at once, ending nothing yet
    assert!(
        !sup.retire_release(&DIGEST),
        "a busy worker was ended mid-call"
    );
    assert!(!kills.lock().unwrap()[0].load(Ordering::SeqCst));
    go.send(()).unwrap();
    // ALLOW: the call in flight keeps its own answer
    assert_eq!(call.join().unwrap(), Ok(GateOutcome::Continue));
    // then the worker is ended, and no later call reaches it or launches another (DENY)
    assert!(
        kills.lock().unwrap()[0].load(Ordering::SeqCst),
        "not ended after its call"
    );
    assert_eq!(sup.worker_pid(), None);
    assert_eq!(
        sup.gate(&key(1), hook(), view(&[]), DEADLINE),
        Err(ExtError::ProviderUnavailable)
    );
    assert_eq!(
        launches.load(Ordering::SeqCst),
        1,
        "a retired release was launched again"
    );
}

/// Retiring an idle worker ends it at once; another release on the same supervisor still serves (ALLOW).
#[test]
fn s16_withdraw_retire_ends_an_idle_worker_at_once_and_spares_other_releases() {
    let l = Arc::new(Launcher::default());
    let sup = WorkerSupervisor::new(Arc::clone(&l));
    assert_eq!(
        sup.gate(&key(1), hook(), view(&[]), DEADLINE),
        Ok(GateOutcome::Continue)
    );
    let pid = sup.worker_pid().unwrap();
    assert!(sup.retire_release(&DIGEST), "the idle worker was not ended");
    assert!(l.killed(pid));
    assert_eq!(
        sup.gate(&key(1), hook(), view(&[]), DEADLINE),
        Err(ExtError::ProviderUnavailable)
    );
    assert_eq!(l.launches.load(Ordering::SeqCst), 1);
    // ALLOW: a key of another release is not retired
    let other = WorkerKey {
        digest: [0xE2; 32],
        ..key(1)
    };
    assert_eq!(
        sup.gate(&other, hook(), view(&[]), DEADLINE),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(l.launches.load(Ordering::SeqCst), 2);
}
