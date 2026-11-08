//! `nvpv/1` sessions end to end (SEAM-16 0.17 §3.19.5): the host side (`nv-stx-extension-api::provider_channel::host`)
//! against the provider side (`nv-stx-provider-sdk::nvpv`) over real Unix stream sockets.
//! - CT-EXT-87: HELLO, HELLO_ACK, a dispatch round trip and a clean shutdown, in a thread and across a real process
//!   boundary (this test binary re-executed as the provider). The DENY cases: a wrong release digest, no common
//!   family, an unknown required feature, a staged frame type, a wrong peer account and a missed deadline.
//! - CT-EXT-88: fail-closed connect. No socket is `EXT_PROVIDER_MISSING`; a socket with no listener is
//!   `EXT_PROVIDER_UNAVAILABLE`. Neither attempts a dispatch.
//!
//! Every socket path is unique to the process and the test, so concurrent test runs on one host never share one.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use nv_stx_extension_api::provider_channel::frame::{self, FrameType};
use nv_stx_extension_api::provider_channel::host::{
    ChannelError, DispatchIds, FamilyRef, HostSession, ProviderExpectation, ReconcileRef, Timeouts,
};
use nv_stx_extension_api::provider_channel::proto::{Dispatch, DispatchResult, FamilyOffer, Hello};
use nv_stx_extension_api::provider_channel::{read_frame, write_frame};
use nv_stx_provider_sdk::nvpv::{ProviderHello, ServeEnd, serve};
use prost::Message;

const DIGEST: [u8; 32] = [7; 32];
const ECHO: &str = "nv-stx.test.echo.v1";
const METHOD_ECHO: u16 = 1;
const METHOD_SLEEP: u16 = 2;
const METHOD_REFUSE: u16 = 3;
const PROVIDER_ENV: &str = "NVPV_TEST_PROVIDER_SOCKET";
/// The reconcile identity every ordinary dispatch here carries.
const OP: ReconcileRef = ReconcileRef::Operation {
    operation_id: 0x1111_1111_1111_1111_1111_1111_1111_1111,
};

/// The identity every ordinary dispatch here carries (correlation derived from [`OP`], no trace context).
fn ids() -> DispatchIds {
    DispatchIds::new(OP, [0; 32]).expect("an operation id is a valid dispatch identity")
}

fn socket_path() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    std::env::temp_dir().join(format!(
        "nvpv-test-{}-{}.sock",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}

fn provider_hello(families: &[&str]) -> ProviderHello {
    ProviderHello {
        release_digest: DIGEST,
        families: families.iter().map(|f| ((*f).to_owned(), 1, 0)).collect(),
        service_identity_ref: "svc:test-echo".into(),
    }
}

fn expectation(families: &[&str]) -> ProviderExpectation {
    ProviderExpectation {
        admitted_digest: DIGEST,
        families: families
            .iter()
            .map(|f| FamilyRef {
                id: (*f).to_owned(),
                major: 1,
            })
            .collect(),
        peer_uid: None,
    }
}

/// The echo family's handler: echo, sleep 2 s then echo, or refuse with a registered code.
fn echo_handler(_family: u16, method: u16, body: &[u8]) -> Result<Vec<u8>, &'static str> {
    match method {
        METHOD_ECHO => Ok(body.to_vec()),
        METHOD_SLEEP => {
            thread::sleep(Duration::from_secs(2));
            Ok(body.to_vec())
        }
        METHOD_REFUSE => Err("ERR_UNSUPPORTED"),
        _ => Err("ERR_UNSUPPORTED"),
    }
}

/// Binds `path`, accepts one host and serves it with the echo handler; returns how the session ended.
fn spawn_provider(path: PathBuf, hello: ProviderHello) -> thread::JoinHandle<Option<ServeEnd>> {
    let listener = UnixListener::bind(&path).expect("bind the provider socket");
    thread::spawn(move || {
        let (mut s, _) = listener.accept().ok()?;
        let end = serve(&mut s, &hello, None, echo_handler).ok();
        let _ = std::fs::remove_file(&path);
        end
    })
}

#[test]
fn ct_ext_87_hello_dispatch_and_shutdown() {
    let path = socket_path();
    let provider = spawn_provider(path.clone(), provider_hello(&["nv-stx.other.v1", ECHO]));
    let mut s =
        HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).expect("handshake");
    // the host accepted only the family it asked for: index 1, not index 0
    assert!(s.accepts(1) && !s.accepts(0));
    let r = s
        .dispatch(1, METHOD_ECHO, b"challenge", Duration::from_secs(5), &ids())
        .expect("dispatch");
    assert_eq!(
        (r.status.as_str(), r.body.as_slice()),
        ("", &b"challenge"[..])
    );
    // a provider refusal is a reported status, not a broken session
    let r = s
        .dispatch(1, METHOD_REFUSE, b"", Duration::from_secs(5), &ids())
        .expect("dispatch");
    assert_eq!(r.status, "ERR_UNSUPPORTED");
    // a family the session did not accept is refused before anything is sent
    let e = s
        .dispatch(0, METHOD_ECHO, b"x", Duration::from_secs(5), &ids())
        .unwrap_err();
    assert!(matches!(e, ChannelError::UnknownFamily(_)), "{e:?}");
    assert_eq!(e.code_name(), "ERR_UNSUPPORTED");
    // a dispatch over max_body is refused before anything is sent, and the session stays usable
    let e = s
        .dispatch(
            1,
            METHOD_ECHO,
            &vec![0u8; 300 * 1024],
            Duration::from_secs(5),
            &ids(),
        )
        .unwrap_err();
    assert!(matches!(e, ChannelError::TooLarge(_)), "{e:?}");
    assert_eq!(e.code_name(), "ERR_LIMIT_EXCEEDED");
    let r = s
        .dispatch(
            1,
            METHOD_ECHO,
            b"still open",
            Duration::from_secs(5),
            &ids(),
        )
        .expect("dispatch after a refused one");
    assert_eq!(r.body, b"still open");
    s.shutdown(Duration::from_secs(5)).expect("clean shutdown");
    assert_eq!(provider.join().unwrap(), Some(ServeEnd::Shutdown));
}

/// The provider half of the process-boundary test: runs only when re-executed with `NVPV_TEST_PROVIDER_SOCKET`.
#[test]
fn provider_process_entry() {
    let Ok(path) = std::env::var(PROVIDER_ENV) else {
        return;
    };
    let listener = UnixListener::bind(&path).expect("bind");
    let (mut s, _) = listener.accept().expect("accept");
    let end = serve(&mut s, &provider_hello(&[ECHO]), None, echo_handler).expect("serve");
    let _ = std::fs::remove_file(&path);
    assert_eq!(end, ServeEnd::Shutdown);
}

#[test]
fn ct_ext_87_across_a_real_process_boundary() {
    let path = socket_path();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "provider_process_entry", "--test-threads=1"])
        .env(PROVIDER_ENV, &path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn the provider process");
    // harness health: the provider's socket must appear; if it never does, the run is NO DATA, not a result
    let t0 = Instant::now();
    while !path.exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "NO DATA: the provider process never bound its socket"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let mut s =
        HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).expect("handshake");
    let r = s
        .dispatch(0, METHOD_ECHO, b"evidence?", Duration::from_secs(5), &ids())
        .expect("dispatch");
    assert_eq!(r.body, b"evidence?");
    s.shutdown(Duration::from_secs(5)).expect("shutdown");
    let status = child.wait().expect("wait");
    assert!(status.success(), "the provider process exited {status:?}");
}

#[test]
fn ct_ext_88_fail_closed_when_the_provider_is_absent() {
    // no socket at all: missing
    let path = socket_path();
    let e = HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).unwrap_err();
    assert!(matches!(e, ChannelError::Missing(_)), "{e:?}");
    assert_eq!(e.code_name(), "EXT_PROVIDER_MISSING");
    // a socket file with no listener behind it (a stopped unit): unavailable
    let stale = socket_path();
    drop(UnixListener::bind(&stale).unwrap());
    assert!(stale.exists(), "harness: the stale socket file stays");
    let e = HostSession::connect(&stale, &expectation(&[ECHO]), Timeouts::default()).unwrap_err();
    assert!(matches!(e, ChannelError::Unavailable(_)), "{e:?}");
    assert_eq!(e.code_name(), "EXT_PROVIDER_UNAVAILABLE");
    let _ = std::fs::remove_file(&stale);
}

#[test]
fn ct_ext_87_a_wrong_release_or_no_common_family_is_refused() {
    // the provider announces another release
    let path = socket_path();
    let mut wrong = provider_hello(&[ECHO]);
    wrong.release_digest = [8; 32];
    let provider = spawn_provider(path.clone(), wrong);
    let e = HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).unwrap_err();
    assert!(
        matches!(&e, ChannelError::Unavailable(d) if d.contains("release digest")),
        "{e:?}"
    );
    assert!(matches!(
        provider.join().unwrap(),
        Some(ServeEnd::HostError(_))
    ));
    // the provider offers nothing the host asked for
    let path = socket_path();
    let provider = spawn_provider(path.clone(), provider_hello(&["nv-stx.other.v1"]));
    let e = HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).unwrap_err();
    assert!(
        matches!(&e, ChannelError::Unavailable(d) if d.contains("no family")),
        "{e:?}"
    );
    let _ = provider.join();
}

/// An all-zero admitted digest names no release (INV-EXT-42; the SEAM-16 owner's ruling of 8 November 2026): the host
/// refuses it as `EXT_PROVIDER_MISSING` before connecting or reading a `HELLO`, even when the provider echoes zeros.
#[test]
fn ct_ext_87_an_all_zero_admitted_digest_is_refused_before_any_connection() {
    let mut zero = expectation(&[ECHO]);
    zero.admitted_digest = [0; 32];
    // DENY: a listening socket the host never connects to
    let path = socket_path();
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let e = HostSession::connect(&path, &zero, Timeouts::default()).unwrap_err();
    assert!(
        matches!(&e, ChannelError::Missing(d) if d.contains("all zero")),
        "{e:?}"
    );
    assert_eq!(e.code_name(), "EXT_PROVIDER_MISSING");
    assert!(listener.accept().is_err(), "no connection was made");
    let _ = std::fs::remove_file(&path);
    // DENY: a connected provider that would echo zeros; refused before its HELLO is read
    let (host, mut provider) = UnixStream::pair().unwrap();
    let mut echoing_zeros = provider_hello(&[ECHO]);
    echoing_zeros.release_digest = [0; 32];
    let p = thread::spawn(move || serve(&mut provider, &echoing_zeros, None, echo_handler));
    let e = HostSession::handshake(host, &zero, Timeouts::default()).unwrap_err();
    assert!(matches!(e, ChannelError::Missing(_)), "{e:?}");
    // the host dropped the stream unread; the provider's session ends however its read of the close goes
    let _ = p.join();
    // ALLOW: the same provider and host with a real digest on both sides
    let path = socket_path();
    let provider = spawn_provider(path.clone(), provider_hello(&[ECHO]));
    let mut s =
        HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).expect("handshake");
    let r = s
        .dispatch(0, METHOD_ECHO, b"ok", Duration::from_secs(5), &ids())
        .expect("dispatch");
    assert_eq!(r.body, b"ok");
    drop(s);
    let _ = provider.join();
}

/// A provider written frame by frame, for the protocol violations `serve` never produces.
fn raw_provider(
    path: PathBuf,
    first: impl FnOnce(&mut UnixStream) + Send + 'static,
) -> thread::JoinHandle<()> {
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            first(&mut s);
            thread::sleep(Duration::from_millis(200));
        }
        let _ = std::fs::remove_file(&path);
    })
}

fn hello_bytes(features_required: u64) -> Vec<u8> {
    Hello {
        release_digest: DIGEST.to_vec(),
        families: vec![FamilyOffer {
            id: ECHO.into(),
            major: 1,
            minor: 0,
        }],
        service_identity_ref: "svc:raw".into(),
        abi_min: 1,
        abi_max: 1,
        features_required,
        features_optional: 0,
        extensions: Default::default(),
    }
    .encode_to_vec()
}

#[test]
fn ct_ext_87_protocol_violations_are_refused() {
    // an unknown required feature bit is refused, never stripped
    let path = socket_path();
    let p = raw_provider(path.clone(), |s| {
        write_frame(s, FrameType::Hello, 0, 0, &hello_bytes(1 << 5)).unwrap();
    });
    let e = HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).unwrap_err();
    assert!(
        matches!(&e, ChannelError::Unavailable(d) if d.contains("feature")),
        "{e:?}"
    );
    p.join().unwrap();
    // a staged frame type (HEALTH_RESULT) before HELLO
    let path = socket_path();
    let p = raw_provider(path.clone(), |s| {
        write_frame(s, FrameType::HealthResult, 0, 0, b"").unwrap();
    });
    let e = HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).unwrap_err();
    assert!(
        matches!(&e, ChannelError::Unavailable(d) if d.contains("not HELLO")),
        "{e:?}"
    );
    p.join().unwrap();
    // a HELLO header declaring more than HELLO_MAX: refused from the header
    let path = socket_path();
    let p = raw_provider(path.clone(), |s| {
        use std::io::Write;
        let h = frame::encode_header(&frame::FrameHeader {
            frame_type: FrameType::Hello,
            flags: 0,
            stream_id: 0,
            body_len: frame::HELLO_MAX + 1,
        });
        let _ = s.write_all(&h);
    });
    let e = HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).unwrap_err();
    assert!(
        matches!(&e, ChannelError::Unavailable(d) if d.contains("BodyTooLarge")),
        "{e:?}"
    );
    p.join().unwrap();
    // paired positive: the same raw provider with no required feature completes the handshake
    let path = socket_path();
    let p = raw_provider(path.clone(), |s| {
        write_frame(s, FrameType::Hello, 0, 0, &hello_bytes(0)).unwrap();
    });
    assert!(HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).is_ok());
    p.join().unwrap();
}

/// A session that breaks after the `DISPATCH` was written is `Interrupted`: the provider may have acted, so the
/// effect is unknown. A refusal before anything is sent stays effect `none`.
#[test]
fn ct_ext_87_a_session_broken_after_dispatch_is_effect_unknown() {
    let path = socket_path();
    let p = raw_provider(path.clone(), |s| {
        write_frame(s, FrameType::Hello, 0, 0, &hello_bytes(0)).unwrap();
        let (ack, _) = read_frame(s, frame::HELLO_MAX).unwrap();
        assert_eq!(ack.frame_type, FrameType::HelloAck);
        let (d, _) = read_frame(s, frame::DEFAULT_MAX_BODY).unwrap();
        assert_eq!(
            d.frame_type,
            FrameType::Dispatch,
            "harness: the request arrived"
        );
        let _ = s.shutdown(std::net::Shutdown::Both);
    });
    let mut sess =
        HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).expect("handshake");
    let sent = DispatchIds::new(ReconcileRef::Operation { operation_id: 7 }, [0; 32]).unwrap();
    let e = sess
        .dispatch(0, METHOD_ECHO, b"x", Duration::from_secs(2), &sent)
        .unwrap_err();
    assert!(
        matches!(&e, ChannelError::Interrupted { ids, .. } if *ids == sent),
        "{e:?}"
    );
    assert!(e.effect_unknown());
    assert_eq!(e.code_name(), "EXT_PROVIDER_UNAVAILABLE");
    // since SEAM-16 0.23 the error carries the ids it was sent with: effect unknown, reconciled by operation 7
    let err = e.to_error();
    assert_eq!(err.effect().name(), "unknown");
    assert_eq!(
        err.reconcile(),
        Some(&ReconcileRef::Operation { operation_id: 7 })
    );
    assert_eq!(sent.correlation(), 7u128.to_be_bytes());
    // paired: the next call is refused before anything is sent, so its effect is none and it carries no ids
    let e = sess
        .dispatch(0, METHOD_ECHO, b"y", Duration::from_secs(1), &ids())
        .unwrap_err();
    assert!(matches!(e, ChannelError::Unavailable(_)), "{e:?}");
    assert!(!e.effect_unknown());
    assert_eq!(e.sent_ids(), None);
    assert_eq!(e.to_error().reconcile(), None);
    p.join().unwrap();
}

/// (h) SEAM-16 0.23 §3.19.5 "Identity": the `DISPATCH` carries the correlation derived from the caller's
/// `ReconcileRef` (the operation ID's 16 big-endian bytes) and the trace unchanged; the provider reads them off the
/// wire, an oracle independent of the host's encoder. A `ReconcileRef` with an all-zero ID cannot become a
/// `DispatchIds` at all: `DispatchIds::new` refuses it as a caller bug, so nothing can be sent for it, and the
/// session's first dispatch is still stream 1, request 1.
#[test]
fn ct_ext_87_dispatch_carries_the_callers_ids_and_refuses_a_zero_correlation() {
    let path = socket_path();
    let (tx, rx) = std::sync::mpsc::channel();
    let p = raw_provider(path.clone(), move |s| {
        write_frame(s, FrameType::Hello, 0, 0, &hello_bytes(0)).unwrap();
        let (ack, _) = read_frame(s, frame::HELLO_MAX).unwrap();
        assert_eq!(ack.frame_type, FrameType::HelloAck);
        let (h, body) = read_frame(s, frame::DEFAULT_MAX_BODY).unwrap();
        assert_eq!(
            h.frame_type,
            FrameType::Dispatch,
            "harness: the request arrived"
        );
        let d = Dispatch::decode(body.as_slice()).unwrap();
        let reply = DispatchResult {
            status: String::new(),
            body_total: d.body.len() as u64,
            body: d.body.clone(),
            extensions: Default::default(),
        }
        .encode_to_vec();
        write_frame(s, FrameType::DispatchResult, 0, h.stream_id, &reply).unwrap();
        tx.send((h.stream_id, d.request_id, d.correlation, d.trace))
            .unwrap();
    });
    let mut sess =
        HostSession::connect(&path, &expectation(&[ECHO]), Timeouts::default()).expect("handshake");
    // DENY: an all-zero ID names no reconcile identity; refused with effect none before any dispatch exists
    let e = DispatchIds::new(ReconcileRef::Operation { operation_id: 0 }, [0; 32]).unwrap_err();
    assert!(matches!(e, ChannelError::InvalidRequest(_)), "{e:?}");
    assert!(!e.effect_unknown());
    assert_eq!(e.code_name(), "ERR_INTERNAL");
    // PRESERVE: the same session then carries the derived ids, byte for byte
    let mut trace = [0u8; 32];
    for (i, b) in trace.iter_mut().enumerate() {
        *b = u8::try_from(i + 1).unwrap();
    }
    let operation_id: u128 = 0x5A01_0203_0405_0607_0809_0A0B_0C0D_0E0F;
    let ids = DispatchIds::new(ReconcileRef::Operation { operation_id }, trace).unwrap();
    let r = sess
        .dispatch(0, METHOD_ECHO, b"ids", Duration::from_secs(5), &ids)
        .expect("the session survived the refused call");
    assert_eq!(r.status, "");
    assert_eq!(r.body, b"ids");
    let (stream_id, request_id, correlation, seen_trace) =
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
    // the refused call used no id: this is the session's first stream and first request
    assert_eq!((stream_id, request_id), (1, 1));
    assert_eq!(correlation, operation_id.to_be_bytes().to_vec());
    assert_eq!(seen_trace, trace.to_vec());
    p.join().unwrap();
}

/// The HELLO timeout bounds the whole frame, not each read: a provider that sends a valid HELLO one byte every
/// 50 ms (about 4 s in all) never lets one read wait 400 ms, and must still fail at about 400 ms.
#[test]
fn ct_ext_87_a_trickling_provider_is_held_to_one_deadline() {
    let mut frame_bytes = frame::encode_header(&frame::FrameHeader {
        frame_type: FrameType::Hello,
        flags: 0,
        stream_id: 0,
        body_len: u32::try_from(hello_bytes(0).len()).unwrap(),
    })
    .to_vec();
    frame_bytes.extend_from_slice(&hello_bytes(0));
    assert!(
        frame_bytes.len() > 40,
        "harness: the trickle outlasts the deadline"
    );
    let path = socket_path();
    let p = raw_provider(path.clone(), move |s| {
        use std::io::Write;
        for b in &frame_bytes {
            if s.write_all(&[*b]).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    let timeouts = Timeouts {
        hello: Duration::from_millis(400),
        shutdown: Duration::from_secs(1),
    };
    let start = Instant::now();
    let e = HostSession::connect(&path, &expectation(&[ECHO]), timeouts).unwrap_err();
    let took = start.elapsed();
    assert!(matches!(e, ChannelError::Unavailable(_)), "{e:?}");
    assert!(
        took < Duration::from_millis(1500),
        "the HELLO deadline held for {took:?}"
    );
    p.join().unwrap();
}

#[test]
fn ct_ext_87_a_wrong_peer_account_and_a_missed_deadline() {
    // the host expects the provider to run as another account
    let path = socket_path();
    let provider = spawn_provider(path.clone(), provider_hello(&[ECHO]));
    let mut expect = expectation(&[ECHO]);
    expect.peer_uid = Some(rustix::process::getuid().as_raw().wrapping_add(1));
    let e = HostSession::connect(&path, &expect, Timeouts::default()).unwrap_err();
    assert!(
        matches!(&e, ChannelError::Unavailable(d) if d.contains("uid")),
        "{e:?}"
    );
    let _ = provider.join();
    // paired positive: the right account passes
    let path = socket_path();
    let provider = spawn_provider(path.clone(), provider_hello(&[ECHO]));
    expect.peer_uid = Some(rustix::process::getuid().as_raw());
    let mut s =
        HostSession::connect(&path, &expect, Timeouts::default()).expect("the right account");
    // a dispatch that outlives its deadline is DeadlineExceeded, and the session is closed after it
    let e = s
        .dispatch(0, METHOD_SLEEP, b"slow", Duration::from_millis(200), &ids())
        .unwrap_err();
    assert_eq!(e, ChannelError::DeadlineExceeded { ids: ids() });
    assert!(e.effect_unknown(), "the provider may have acted");
    // the error carries the ids it was sent with: effect unknown, reconciled by the dispatched operation
    let err = e.to_error();
    assert_eq!(err.effect().name(), "unknown");
    assert_eq!(err.reconcile(), Some(&OP));
    assert!(matches!(
        s.dispatch(0, METHOD_ECHO, b"after", Duration::from_secs(1), &ids()),
        Err(ChannelError::Unavailable(_))
    ));
    drop(s);
    let _ = provider.join();
}
