//! S4.18 T2-0 and T2-1a: storage's `nv-stx.recovery.v1` session against CP-005's own provider code over a real unix socket (a
//! temp-dir listener; storage dials it with `SO_PASSCRED`, CP-005 checks storage's account with `SO_PEERCRED`).
//! - ALLOW: the HELLO with CP-005's real serve function (`provider::serve_one`) opens the session, and the kernel's
//!   `BuildCheckpoint` runs CP-005's checkpoint builder (S4.18 T2-1d-2), whose nested `OpenCheckpoint` storage's own
//!   host methods refuse when the kernel opened no ticket: the `DISPATCH` answers `ERR_CONCEALED_NOT_FOUND`; an empty
//!   `BuildCheckpoint` body is the builder's `ERR_MALFORMED_MESSAGE`. A provider `REQUEST` of a declared host method,
//!   outside and inside an open `DISPATCH`, gets `ERR_FEATURE_PLANNED` from storage's planned methods.
//! - DENY: a provider whose `HELLO` credentials name another account than `provider_uid`, or that offers only another
//!   family, gets no session and no `DISPATCH`; a `REQUEST` for an undeclared method gets `ERR_UNSUPPORTED`; without
//!   the config nothing is dialled. T2-1a: an idle session costs no wakeup (the poll counter), a dispatch from another
//!   thread is sent at once with no timer, a lost provider is redialled with a bounded backoff, and the last handle's
//!   drop joins the thread promptly, idle or in backoff. CP-005's own refusal of a host with the wrong account is covered by
//!   `providers/cp-005-backup/tests/main_activation.rs` (`the_activated_binary_serves_the_agent_on_mgmt_and_refuses_it_on_nvpv`).
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::result_large_err
)]

use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nv_stx_backup::recovery_family::{BUILD_CHECKPOINT, OPEN_CHECKPOINT, PROPOSE_CHECKPOINT};
use nv_stx_cp_005_backup::provider::{MGMT_FAMILY, NO_METHOD_STATUS, ProviderConfig, serve_one};
use nv_stx_extension_api::provider_channel::host::{ReconcileRef, STATUS_UNSUPPORTED};
use nv_stx_provider_sdk::nvpv::{self, ProviderHello, Reply, RequestError, Requester, Session};

use super::*;

const DIGEST: [u8; 32] = [0x5A; 32];
const WITHIN: Duration = Duration::from_secs(5);

/// A fresh short directory (the socket path must fit `sun_path`).
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rh-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// This process's account, as the owner of a directory it just created.
fn own_uid(d: &Path) -> u32 {
    std::fs::metadata(d).unwrap().uid()
}

fn config(socket: &Path, provider_uid: u32) -> RecoveryProviderConfig {
    RecoveryProviderConfig {
        socket: socket.to_owned(),
        release_digest: DIGEST,
        provider_uid,
    }
}

/// CP-005's configuration: storage (this process) is the nvpv host; the agent is another account.
fn cp005(uid: u32) -> ProviderConfig {
    ProviderConfig {
        release_digest: DIGEST,
        host_uid: uid,
        agent_uid: uid.wrapping_add(1),
    }
}

/// Waits until the session has left `Dialling`.
fn settled(host: &RecoveryHost) -> SessionState {
    let until = Instant::now() + Duration::from_secs(10);
    while host.state() == SessionState::Dialling {
        assert!(Instant::now() < until, "the session never settled");
        std::thread::sleep(Duration::from_millis(10));
    }
    host.state()
}

fn ids(operation_id: u128) -> DispatchIds {
    DispatchIds::new(ReconcileRef::Operation { operation_id }, [0; 32]).unwrap()
}

/// A provider's `REQUEST`, retried while the provider's side of the session is not attached yet (storage marks the
/// session open when its `HELLO_ACK` is written, a moment before the provider reads it).
fn request(r: &Requester, method: u16) -> Reply {
    let until = Instant::now() + WITHIN;
    loop {
        match r.request(0, method, b"", WITHIN) {
            Err(RequestError::NoSession) if Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => return other.expect("a RESPONSE"),
        }
    }
}

/// CP-005's `nvpv` answers with the SDK loop that carries provider `REQUEST`s: every `DISPATCH` is
/// [`NO_METHOD_STATUS`], as CP-005's `serve_one`; a `BuildCheckpoint` first calls `OpenCheckpoint` on the host inside it
/// (SEAM-24 §3.6: CP-005 opens the ticket itself), and keeps the answer.
struct Cp005Like {
    requester: Requester,
    nested: Arc<Mutex<Option<Reply>>>,
}

impl Session for Cp005Like {
    fn dispatch(&mut self, family: u16, method: u16, _body: &[u8]) -> nvpv::HandlerResult {
        if method == BUILD_CHECKPOINT {
            let r = self.requester.request(family, OPEN_CHECKPOINT, b"", WITHIN);
            *self.nested.lock().unwrap() = r.ok();
        }
        Err(NO_METHOD_STATUS)
    }

    fn config_apply(&mut self, _family: u16, _generation: u64, _body: &[u8]) {}
}

/// Accepts one connection on `l` and serves it with `nvpv::serve` and `hello`, counting the `DISPATCH`es.
fn counting_provider(
    l: UnixListener,
    hello: ProviderHello,
    host_uid: u32,
    dispatched: Arc<AtomicUsize>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let _ = nvpv::serve(&mut s, &hello, Some(host_uid), |_, _, _| {
            dispatched.fetch_add(1, Ordering::SeqCst);
            Err(NO_METHOD_STATUS)
        });
    })
}

/// CP-005's builder's answer to a `BuildCheckpoint` whose body names no policy (here: the empty body).
const BUILDER_MALFORMED: &str = "ERR_MALFORMED_MESSAGE";

// storage's recovery methods (`crate::recovery_methods`, `exec::repository_write`) are data-path only; the
// zero-provider build (no data-path) has none to serve
#[cfg(feature = "data-path")]
#[test]
fn allow_the_session_opens_on_cp005s_own_serve_and_build_checkpoint_runs_the_builder() {
    let d = tmp("allow");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let provider = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        serve_one(&mut s, &cp005(uid));
    });
    // storage's own host methods over its scripted port, where the kernel opened no ticket
    let methods = crate::recovery_methods::StorageRecoveryMethods::new(
        Arc::new(crate::exec::repository_write::OpenAttempts::default()),
        crate::recovery_methods::tests::Fake::default(),
        nv_stx_types::artifact::ArtifactDigest(DIGEST),
        None,
    );
    let host = RecoveryHost::start_serving(Some(&config(&sock, uid)), Some(Arc::new(methods)))
        .expect("a session thread");
    assert_eq!(
        settled(&host),
        SessionState::Open,
        "nv-stx.recovery.v1 negotiated"
    );
    let body = nv_stx_backup::wire::BuildCheckpointRequest {
        policy: crate::recovery_methods::tests::POLICY.to_vec(),
        policy_generation: 1,
        force_full: false,
        operation_id: vec![7; 16],
    };
    let r = host
        .build_checkpoint(&prost::Message::encode_to_vec(&body), ids(7), WITHIN)
        .expect("BuildCheckpoint dispatched");
    // the builder's nested OpenCheckpoint is refused (the kernel opened nothing for the policy): it answers that code
    assert_eq!(r.status, "ERR_CONCEALED_NOT_FOUND");
    assert_eq!(host.state(), SessionState::Open, "the session survives");
    // the last handle gone: the session thread sends SHUTDOWN and CP-005's serve returns
    drop(host);
    provider.join().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn provider_requests_declared_are_planned_and_undeclared_are_unsupported() {
    let d = tmp("req");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let requester = Requester::new();
    let nested = Arc::new(Mutex::new(None));
    let (pr, pn) = (requester.clone(), Arc::clone(&nested));
    let provider = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut session = Cp005Like {
            requester: pr.clone(),
            nested: pn,
        };
        nvpv::serve_session(&mut s, &cp005(uid).hello(), Some(uid), &mut session, &pr)
    });
    let host = RecoveryHost::start(Some(&config(&sock, uid))).expect("a session thread");
    assert_eq!(settled(&host), SessionState::Open);
    // ALLOW: declared host methods, outside any DISPATCH
    for m in [OPEN_CHECKPOINT, PROPOSE_CHECKPOINT] {
        assert_eq!(request(&requester, m).status, PLANNED, "{m:#06x}");
    }
    // DENY: a method outside host_methods[], and the kernel's own DISPATCH method, are refused and never served
    for m in [0x0299, BUILD_CHECKPOINT, 0x0101] {
        assert_eq!(
            request(&requester, m).status,
            STATUS_UNSUPPORTED,
            "{m:#06x}"
        );
    }
    // (S4.18 T2-1d-3a) SignManifest is a declared host method too
    assert_eq!(
        request(&requester, nv_stx_backup::recovery_family::SIGN_MANIFEST).status,
        PLANNED
    );
    // ALLOW: a declared host method inside the open BuildCheckpoint (CP-005 opens its ticket itself)
    let r = host
        .build_checkpoint(b"", ids(8), WITHIN)
        .expect("BuildCheckpoint dispatched");
    assert_eq!(r.status, NO_METHOD_STATUS);
    let n = nested
        .lock()
        .unwrap()
        .clone()
        .expect("the nested OpenCheckpoint answered");
    assert_eq!(n.status, PLANNED);
    // the session survived every refusal
    assert_eq!(host.state(), SessionState::Open);
    drop(host);
    assert!(
        provider.join().unwrap().is_ok(),
        "the provider's session ended cleanly"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// Host methods that count what reaches them and answer every method with its own number.
#[derive(Default)]
struct Counting(Mutex<Vec<u16>>);

impl RecoveryMethods for Counting {
    fn handle(&self, method: u16, _body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        self.0.lock().unwrap().push(method);
        Ok(method.to_be_bytes().to_vec())
    }
}

/// S4.18 T2-1d-3a, nv-stx6's SEAM-16 condition 7e (the gate 0x0219 uses): ALLOW the holding CP-005 session's
/// `SignManifest` (`0x021A`, now in the family's `host_methods[]`) reaches storage's host methods; DENY another
/// provider binding (a provider under another account than `provider_uid`) gets no session, so its `SignManifest`
/// never reaches them.
#[test]
fn sign_manifest_reaches_storage_only_from_the_holding_cp005_session() {
    use nv_stx_backup::recovery_family::SIGN_MANIFEST;
    // DENY: another provider binding
    let d = tmp("sm-deny");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let requester = Requester::new();
    let pr = requester.clone();
    let provider = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut session = Cp005Like {
            requester: pr.clone(),
            nested: Arc::default(),
        };
        nvpv::serve_session(&mut s, &cp005(uid).hello(), Some(uid), &mut session, &pr)
    });
    let counted = Arc::new(Counting::default());
    let host = RecoveryHost::start_with(
        Some(&config(&sock, uid.wrapping_add(1))),
        HostSession::dial,
        Arc::clone(&counted) as Arc<dyn RecoveryMethods>,
    )
    .expect("a thread");
    assert_eq!(settled(&host), SessionState::Absent, "refused at HELLO");
    let _ = provider.join().unwrap();
    assert!(
        requester
            .request(0, SIGN_MANIFEST, b"", Duration::from_millis(100))
            .is_err()
    );
    assert!(
        counted.0.lock().unwrap().is_empty(),
        "nothing reached storage"
    );
    drop(host);
    let _ = std::fs::remove_dir_all(&d);
    // ALLOW: the holding CP-005 session
    let d = tmp("sm-allow");
    let sock = d.join("nvpv.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let requester = Requester::new();
    let pr = requester.clone();
    let provider = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut session = Cp005Like {
            requester: pr.clone(),
            nested: Arc::default(),
        };
        nvpv::serve_session(&mut s, &cp005(uid).hello(), Some(uid), &mut session, &pr)
    });
    let counted = Arc::new(Counting::default());
    let host = RecoveryHost::start_with(
        Some(&config(&sock, uid)),
        HostSession::dial,
        Arc::clone(&counted) as Arc<dyn RecoveryMethods>,
    )
    .expect("a thread");
    assert_eq!(settled(&host), SessionState::Open);
    let r = request(&requester, SIGN_MANIFEST);
    assert_eq!(
        (r.status.as_str(), r.body),
        ("", SIGN_MANIFEST.to_be_bytes().to_vec())
    );
    assert_eq!(*counted.0.lock().unwrap(), vec![SIGN_MANIFEST]);
    drop(host);
    assert!(provider.join().unwrap().is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

/// Host methods that record the admission each provider request arrives with (and refuse a request without one).
#[derive(Default)]
struct Admissions(Mutex<Vec<(u16, SessionAdmission)>>);

impl RecoveryMethods for Admissions {
    fn handle(&self, _method: u16, _body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        Err(err::ERR_UNSUPPORTED)
    }

    fn handle_admitted(
        &self,
        admission: &SessionAdmission,
        method: u16,
        _body: &[u8],
    ) -> Result<Vec<u8>, ErrorCode> {
        self.0.lock().unwrap().push((method, *admission));
        Ok(Vec::new())
    }
}

/// S4.18 T4-3d (the SEAM-13 owner's ruling 2, SEAM-16 INV-EXT-80): every provider request of the open session reaches
/// storage's host methods with the session's admission: the release digest its `HELLO` proved, the account its
/// credentials proved (this process's, CP-005 runs in a thread here), the peer's pid, and one epoch for the session.
#[test]
fn t43d_provider_requests_carry_the_sessions_admission() {
    use nv_stx_backup::recovery_family::{BEGIN_STAGE, STAGE_METADATA};
    let d = tmp("adm");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let requester = Requester::new();
    let pr = requester.clone();
    let provider = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut session = Cp005Like {
            requester: pr.clone(),
            nested: Arc::default(),
        };
        nvpv::serve_session(&mut s, &cp005(uid).hello(), Some(uid), &mut session, &pr)
    });
    let seen = Arc::new(Admissions::default());
    let host = RecoveryHost::start_with(
        Some(&config(&sock, uid)),
        HostSession::dial,
        Arc::clone(&seen) as Arc<dyn RecoveryMethods>,
    )
    .expect("a thread");
    assert_eq!(settled(&host), SessionState::Open);
    for m in [BEGIN_STAGE, STAGE_METADATA] {
        assert_eq!(request(&requester, m).status, "", "{m:#06x}");
    }
    let seen = seen.0.lock().unwrap().clone();
    assert_eq!(
        seen.iter().map(|(m, _)| *m).collect::<Vec<_>>(),
        vec![BEGIN_STAGE, STAGE_METADATA]
    );
    for (_, a) in &seen {
        assert_eq!(a.release_digest(), DIGEST);
        assert_eq!(a.uid(), uid);
        assert_eq!(a.pid(), std::process::id());
        assert_eq!(a.epoch(), seen[0].1.epoch());
    }
    drop(host);
    assert!(provider.join().unwrap().is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn deny_a_provider_of_another_account_gets_no_session_and_no_dispatch() {
    let d = tmp("peer");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let dispatched = Arc::new(AtomicUsize::new(0));
    let provider = counting_provider(
        UnixListener::bind(&sock).unwrap(),
        cp005(uid).hello(),
        uid,
        Arc::clone(&dispatched),
    );
    // storage expects CP-005 under another account than the one serving
    let host = RecoveryHost::start(Some(&config(&sock, uid.wrapping_add(1)))).expect("a thread");
    assert_eq!(settled(&host), SessionState::Absent, "refused at HELLO");
    let e = host
        .build_checkpoint(b"", ids(9), WITHIN)
        .expect_err("no session");
    assert!(matches!(e, ChannelError::Unavailable(_)), "{e:?}");
    assert!(!e.effect_unknown(), "nothing was sent");
    provider.join().unwrap();
    assert_eq!(dispatched.load(Ordering::SeqCst), 0, "nothing dispatched");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn deny_a_provider_offering_only_another_family_gets_no_session_and_no_dispatch() {
    let d = tmp("family");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let dispatched = Arc::new(AtomicUsize::new(0));
    let hello = ProviderHello {
        families: vec![(MGMT_FAMILY.0.to_owned(), MGMT_FAMILY.1, MGMT_FAMILY.2)],
        ..cp005(uid).hello()
    };
    let provider = counting_provider(
        UnixListener::bind(&sock).unwrap(),
        hello,
        uid,
        Arc::clone(&dispatched),
    );
    let host = RecoveryHost::start(Some(&config(&sock, uid))).expect("a thread");
    assert_eq!(settled(&host), SessionState::Absent, "no family in common");
    assert!(host.build_checkpoint(b"", ids(10), WITHIN).is_err());
    provider.join().unwrap();
    assert_eq!(dispatched.load(Ordering::SeqCst), 0, "nothing dispatched");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn without_the_config_nothing_is_dialled_and_with_it_the_dial_runs_once() {
    // DENY (of a dial): absent config, no handle and the dial is never called, so no socket is created or connected
    let dialled = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&dialled);
    let host = RecoveryHost::start_with(
        None,
        move |p| {
            flag.store(true, Ordering::SeqCst);
            HostSession::dial(p)
        },
        Arc::new(PlannedMethods),
    );
    assert!(host.is_none());
    std::thread::sleep(Duration::from_millis(50));
    assert!(!dialled.load(Ordering::SeqCst), "nothing dialled");
    // PRESERVE (the oracle can flip): with the config the same dial runs; a missing socket leaves the session absent
    let d = tmp("absent");
    let flag = Arc::clone(&dialled);
    let host = RecoveryHost::start_with(
        Some(&config(&d.join("none.sock"), 1)),
        move |p| {
            flag.store(true, Ordering::SeqCst);
            HostSession::dial(p)
        },
        Arc::new(PlannedMethods),
    )
    .expect("a thread");
    assert_eq!(settled(&host), SessionState::Absent, "no provider socket");
    assert!(dialled.load(Ordering::SeqCst), "dialled once");
    let _ = std::fs::remove_dir_all(&d);
}

/// Host methods that echo `OPEN_CHECKPOINT`'s body and refuse every other method `ERR_FEATURE_PLANNED`.
struct Echo;

impl RecoveryMethods for Echo {
    fn handle(&self, method: u16, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        if method == OPEN_CHECKPOINT {
            Ok(body.to_vec())
        } else {
            Err(nv_stx_errors::err::ERR_FEATURE_PLANNED)
        }
    }
}

/// Waits until `host` is in `want`, within `within`.
fn reach(host: &RecoveryHost, want: SessionState, within: Duration) {
    let until = Instant::now() + within;
    while host.state() != want {
        assert!(Instant::now() < until, "never {want:?}: {:?}", host.state());
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// CP-005's real `serve_one` on one accepted connection of `l`, which is then dropped (a later dial is refused).
fn cp005_once(l: UnixListener, uid: u32) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        serve_one(&mut s, &cp005(uid));
    })
}

/// [`cp005_once`], also handing back a second handle on the connection, to kill it.
fn cp005_killable(
    l: UnixListener,
    uid: u32,
) -> (
    std::thread::JoinHandle<()>,
    std::sync::mpsc::Receiver<UnixStream>,
) {
    let (tx, rx) = std::sync::mpsc::channel();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        tx.send(s.try_clone().unwrap()).unwrap();
        drop(tx);
        serve_one(&mut s, &cp005(uid));
    });
    (t, rx)
}

#[test]
fn an_idle_session_costs_no_wakeup_and_a_provider_request_costs_one() {
    let d = tmp("idle");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let requester = Requester::new();
    let pr = requester.clone();
    let provider = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut session = Cp005Like {
            requester: pr.clone(),
            nested: Arc::new(Mutex::new(None)),
        };
        nvpv::serve_session(&mut s, &cp005(uid).hello(), Some(uid), &mut session, &pr)
    });
    let host =
        RecoveryHost::start_with(Some(&config(&sock, uid)), HostSession::dial, Arc::new(Echo))
            .expect("a session thread");
    reach(&host, SessionState::Open, WITHIN);
    // over a second of idle after the HELLO, the session thread's poll never returned: no timer, no wakeup
    std::thread::sleep(Duration::from_millis(1_200));
    assert_eq!(host.wakes(), 0, "idle wakeups");
    // ALLOW: one provider REQUEST of a declared method wakes it once, and the injected method answers it
    let r = requester
        .request(0, OPEN_CHECKPOINT, b"ticket?", WITHIN)
        .expect("a RESPONSE");
    assert_eq!(
        (r.status.as_str(), r.body.as_slice()),
        ("", &b"ticket?"[..])
    );
    assert_eq!(host.wakes(), 1, "one REQUEST, one wakeup");
    // PRESERVE: another declared method still gets the injected refusal
    assert_eq!(request(&requester, PROPOSE_CHECKPOINT).status, PLANNED);
    drop(host);
    assert!(provider.join().unwrap().is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_dispatch_from_another_thread_is_sent_at_once_on_an_idle_session() {
    let d = tmp("prompt");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let provider = cp005_once(UnixListener::bind(&sock).unwrap(), uid);
    let host = RecoveryHost::start(Some(&config(&sock, uid))).expect("a session thread");
    reach(&host, SessionState::Open, WITHIN);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(host.wakes(), 0);
    let caller = host.clone();
    let started = Instant::now();
    let r = std::thread::spawn(move || caller.build_checkpoint(b"", ids(11), WITHIN))
        .join()
        .unwrap()
        .expect("BuildCheckpoint dispatched");
    let took = started.elapsed();
    assert_eq!(r.status, BUILDER_MALFORMED);
    // the proof is the count, not the clock: exactly one poll return, the wake byte's (no timer fired); the elapsed
    // bound is only a hang guard, 10x the expected, so a loaded builder never fails it
    assert_eq!(host.wakes(), 1, "the wake byte alone woke the thread");
    assert!(
        took < Duration::from_secs(1),
        "hang guard: round trip {took:?}"
    );
    drop(host);
    provider.join().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_lost_provider_is_redialled_with_a_bounded_backoff_and_the_session_reopens() {
    let d = tmp("redial");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let (first, conn) = cp005_killable(UnixListener::bind(&sock).unwrap(), uid);
    let dials = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&dials);
    let dial_times = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let timed = Arc::clone(&dial_times);
    let host = RecoveryHost::start_with(
        Some(&config(&sock, uid)),
        move |p| {
            counted.fetch_add(1, Ordering::SeqCst);
            timed.lock().unwrap().push(Instant::now());
            HostSession::dial(p)
        },
        Arc::new(PlannedMethods),
    )
    .expect("a session thread");
    reach(&host, SessionState::Open, WITHIN);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    // kill the provider side: its connection is shut and its listener gone (a dial is refused)
    conn.recv()
        .unwrap()
        .shutdown(std::net::Shutdown::Both)
        .unwrap();
    first.join().unwrap();
    reach(&host, SessionState::Absent, WITHIN);
    // DENY (of a storm): two redials happen, and each waited at least the backoff floor (0.8 s = 1 s - 20 %) after the
    // one before. A lower bound only: load makes the gaps longer, never shorter
    let floor = Duration::from_millis(800);
    let until = Instant::now() + Duration::from_secs(30);
    while dial_times.lock().unwrap().len() < 3 {
        assert!(
            Instant::now() < until,
            "hang guard: fewer than 2 redials in 30 s"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let times = dial_times.lock().unwrap().clone();
    for w in times.windows(2).skip(1) {
        assert!(w[1] - w[0] >= floor, "redial after {:?}", w[1] - w[0]);
    }
    assert!(
        host.build_checkpoint(b"", ids(12), WITHIN).is_err(),
        "no session, nothing sent"
    );
    // ALLOW: a new provider on the same path, and the session is back
    let _ = std::fs::remove_file(&sock);
    let second = cp005_once(UnixListener::bind(&sock).unwrap(), uid);
    reach(&host, SessionState::Open, Duration::from_secs(10));
    let r = host
        .build_checkpoint(b"", ids(13), WITHIN)
        .expect("dispatched on the new session");
    assert_eq!(r.status, BUILDER_MALFORMED);
    drop(host);
    second.join().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_last_handles_drop_joins_the_thread_promptly_idle_and_in_backoff() {
    // idle on an open session: SHUTDOWN, CP-005 closes, the thread is joined
    let d = tmp("drop");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let provider = cp005_once(UnixListener::bind(&sock).unwrap(), uid);
    let host = RecoveryHost::start(Some(&config(&sock, uid))).expect("a session thread");
    reach(&host, SessionState::Open, WITHIN);
    std::thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    drop(host);
    let took = started.elapsed();
    // idle has no timer at all: without the wake byte this drop would never return. A hang guard, not a speed bound
    assert!(
        took < Duration::from_secs(5),
        "hang guard: idle drop took {took:?}"
    );
    provider.join().unwrap();
    // in a backoff of at least 6.4 s (the 4th wait: 8 s - 20 %, after three refused dials): only the wake byte can
    // end it before the 5 s guard, so the guard proves the wake without bounding a loaded builder's speed
    let dials = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&dials);
    let host = RecoveryHost::start_with(
        Some(&config(&d.join("none.sock"), uid)),
        move |p| {
            counted.fetch_add(1, Ordering::SeqCst);
            HostSession::dial(p)
        },
        Arc::new(PlannedMethods),
    )
    .expect("a thread");
    let until = Instant::now() + Duration::from_secs(60);
    while dials.load(Ordering::SeqCst) < 4 {
        assert!(
            Instant::now() < until,
            "hang guard: fewer than 4 dials in 60 s"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(50));
    let started = Instant::now();
    drop(host);
    let took = started.elapsed();
    assert!(
        took < Duration::from_secs(5),
        "backoff drop took {took:?}: the wake byte did not end the wait"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// The redial backoff: 1 s doubling to the 30 s cap, ±20 %.
#[test]
fn the_redial_backoff_doubles_from_one_second_to_thirty() {
    assert_eq!(RECONNECT.delay(1, 0), Duration::from_millis(800));
    assert_eq!(RECONNECT.delay(1, 400), Duration::from_millis(1_200));
    assert_eq!(RECONNECT.ceiling(2), Duration::from_secs(2));
    assert_eq!(RECONNECT.ceiling(5), Duration::from_secs(16));
    assert_eq!(RECONNECT.ceiling(6), Duration::from_secs(30));
    assert!(RECONNECT.delay(u32::MAX, u64::MAX) <= Duration::from_secs(30));
}
