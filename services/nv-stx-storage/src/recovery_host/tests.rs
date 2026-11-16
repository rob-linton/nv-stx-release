//! S4.18 T2-0: storage's `nv-stx.recovery.v1` session against CP-005's own provider code over a real unix socket (a
//! temp-dir listener; storage dials it with `SO_PASSCRED`, CP-005 checks storage's account with `SO_PEERCRED`).
//! - ALLOW: the HELLO with CP-005's real serve function (`provider::serve_one`) opens the session, and the kernel's
//!   `BuildCheckpoint` gets CP-005's `ERR_FEATURE_PLANNED`; a provider `REQUEST` of a declared host method, outside and
//!   inside an open `DISPATCH`, gets `ERR_FEATURE_PLANNED` from storage.
//! - DENY: a provider whose `HELLO` credentials name another account than `provider_uid`, or that offers only another
//!   family, gets no session and no `DISPATCH`; a `REQUEST` for an undeclared method gets `ERR_UNSUPPORTED`; without
//!   the config nothing is dialled. CP-005's own refusal of a host with the wrong account is covered by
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

#[test]
fn allow_the_session_opens_on_cp005s_own_serve_and_build_checkpoint_is_planned() {
    let d = tmp("allow");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let provider = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        serve_one(&mut s, &cp005(uid));
    });
    let host = RecoveryHost::start(Some(&config(&sock, uid))).expect("a session thread");
    assert_eq!(
        settled(&host),
        SessionState::Open,
        "nv-stx.recovery.v1 negotiated"
    );
    let r = host
        .build_checkpoint(b"", ids(7), WITHIN)
        .expect("BuildCheckpoint dispatched");
    // CP-005 answers every nvpv DISPATCH ERR_FEATURE_PLANNED until T2-1
    assert_eq!(r.status, NO_METHOD_STATUS);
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
    let host = RecoveryHost::start_with(None, move |p| {
        flag.store(true, Ordering::SeqCst);
        HostSession::dial(p)
    });
    assert!(host.is_none());
    std::thread::sleep(Duration::from_millis(50));
    assert!(!dialled.load(Ordering::SeqCst), "nothing dialled");
    // PRESERVE (the oracle can flip): with the config the same dial runs; a missing socket leaves the session absent
    let d = tmp("absent");
    let flag = Arc::clone(&dialled);
    let host = RecoveryHost::start_with(Some(&config(&d.join("none.sock"), 1)), move |p| {
        flag.store(true, Ordering::SeqCst);
        HostSession::dial(p)
    })
    .expect("a thread");
    assert_eq!(settled(&host), SessionState::Absent, "no provider socket");
    assert!(dialled.load(Ordering::SeqCst), "dialled once");
    let _ = std::fs::remove_dir_all(&d);
}
