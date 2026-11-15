//! The storage launch token (SEAM-19 §3.6, §3.7, CT-DEP-54; SEAM-17 §3.21.1; nv-stx3's option (B); S4.14 task 0's
//! stand-in): the agent's production-wired `SupervisorStorageScc` (`SupervisorStorageScc::new`, which dials the real
//! supervisor socket; never the test-only `launched` constructor) holds the token the storage launch drew, and only a
//! storage role whose `HelloAck` returns it is used.
//!
//! Hermetic: an in-memory host journal, a stub helper queue that records every request, a stub admitted release, and a
//! storage stand-in on a real `SOCK_SEQPACKET` supervisor socket (SEAM-12 0x0005, `supervisor/storage/supervisor.sock`)
//! that answers `HelloAck` with a token the test chose and each `ProductDispatch` with a 200. Oracles independent of
//! the code under test: the requests the stub received, the packets the stand-in decoded with the SEAM-17 codec, and
//! whether a connection is pending on the stand-in's listener (nothing dialled).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::collections::VecDeque;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nv_stx_journal::frame::Frame as JFrame;
use nv_stx_mgmt_api::dispatch::{DEADLINE_NO_WALL_CLOCK, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::{
    self, DispatchAssembler, HandlerRole, HelloAck, Role, ScBody, decode_packet, encode_packet,
};
use nv_stx_net::bind::{BindPlan, UnixSeqpacketConn, UnixSeqpacketListener, bind_unix_seqpacket};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::topology::ServiceRole;
use prost::Message as _;

use super::*;
use crate::journal::store::PersistError;
use crate::mgmt::cluster_session::{OP_SESSION_RESOLVE, SccFailure, StorageScc};

static N: AtomicU32 = AtomicU32::new(0);

const A: ArtifactDigest = ArtifactDigest([0xa1; 32]);
/// A record type nothing here reads, so the journal's head is seq 1.
const FILLER: u16 = 0x0040;
/// The bound on every wait of the stand-in (never a hang).
const BOUND: Duration = Duration::from_secs(10);

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp() -> TmpDir {
    let d = std::env::temp_dir().join(format!(
        "nvstx-storage-launch-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    TmpDir(d)
}

/// An in-memory host journal: each batch's frames take the next seqs.
struct MemJournal(Vec<JFrame>);

impl Journal for MemJournal {
    fn append_batch(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        let mut seq = self.0.last().map_or(0, |f| f.seq);
        for (record_type, payload_version, payload) in records {
            seq += 1;
            self.0.push(JFrame {
                flags: 0,
                seq,
                record_type: *record_type,
                payload_version: *payload_version,
                payload: payload.clone(),
            });
        }
        Ok(seq)
    }
    fn frames(&self) -> &[JFrame] {
        &self.0
    }
    fn read_only(&self) -> bool {
        false
    }
}

struct StubRelease(Result<ArtifactDigest, String>);
impl StorageRelease for StubRelease {
    fn admitted(&self) -> Result<ArtifactDigest, String> {
        self.0.clone()
    }
}

/// The stub helper queue: answers from `answers` in order (`Executed` once they run out) and records each request.
#[derive(Default)]
struct StubHelper {
    answers: Mutex<VecDeque<Answered>>,
    seen: Mutex<Vec<HelperRequest>>,
}

impl HelperPort for StubHelper {
    fn submit(&self, req: &HelperRequest) -> Answered {
        self.seen.lock().unwrap().push(req.clone());
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Answered::Executed)
    }
}

/// One storage card: its runtime directory, the stub helper, the production-wired storage SCC and the launcher.
struct Card {
    rt: TmpDir,
    helper: Arc<StubHelper>,
    scc: Arc<SupervisorStorageScc>,
    launcher: StorageLauncher,
}

fn card(admitted: Result<ArtifactDigest, String>) -> Card {
    let rt = tmp();
    let mut j = MemJournal(Vec::new());
    j.append_batch(&[(FILLER, 1, vec![0xf0])]).unwrap();
    let journal: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(j));
    let helper = Arc::new(StubHelper::default());
    // the production constructor: the socket path lifecycle::serve passes, under this card's runtime directory
    let scc = Arc::new(SupervisorStorageScc::new(
        rt.0.join("supervisor/storage/supervisor.sock"),
    ));
    let launcher = StorageLauncher {
        scc: Arc::clone(&scc),
        journal,
        helper: helper.clone(),
        release: Arc::new(StubRelease(admitted)),
        node: NodeId::from_bytes([0x4e; 16]).unwrap(),
        epoch: Arc::new(|| DevelopmentEpoch::new(1)),
        config: None,
    };
    Card {
        rt,
        helper,
        scc,
        launcher,
    }
}

impl Card {
    fn requests(&self) -> Vec<HelperRequest> {
        self.helper.seen.lock().unwrap().clone()
    }

    fn answer(&self, answers: Vec<Answered>) {
        *self.helper.answers.lock().unwrap() = answers.into();
    }

    /// The agent's own session check, as `ClusterVerifier` sends it (a 32-byte hash, never a token's text).
    fn resolve(&self) -> Result<DispatchResponse, SccFailure> {
        let id = N.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let mut request_id = vec![0x5e; 12];
        request_id.extend_from_slice(&id);
        self.scc.dispatch(
            HandlerRole::Authorization,
            &DispatchRequest {
                request_id,
                operation: OP_SESSION_RESOLVE.to_owned(),
                body: vec![0x33; 32],
                deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
                ..DispatchRequest::default()
            },
        )
    }
}

/// The launch request `req` carried: a `restart` of `nv-stx-storage.service` expecting `A`, and its token as 64
/// lowercase hex (checked independently of the token type's own parser).
fn launch_token(req: &HelperRequest) -> String {
    let HelperAction::UnitControl {
        unit,
        op,
        expected_release,
        instance_token: Some(t),
    } = &req.action
    else {
        panic!("not a storage launch: {req:?}");
    };
    assert_eq!(unit.as_str(), "nv-stx-storage.service");
    assert_eq!(*op, UnitOp::Restart);
    assert_eq!(*expected_release, A);
    let hex = t.env_value().to_owned();
    assert_eq!(hex.len(), 64);
    assert!(
        hex.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "not lowercase hex"
    );
    hex
}

fn wire(hex: &str) -> Vec<u8> {
    InstanceToken::from_env_value(hex)
        .unwrap()
        .wire_bytes()
        .to_vec()
}

/// The storage stand-in's listener on the real supervisor socket under `rt` (nonblocking: every wait below is bounded).
fn listen(rt: &Path) -> UnixSeqpacketListener {
    for (d, mode) in [("supervisor", 0o755), ("supervisor/storage", 0o750)] {
        let _ = std::fs::create_dir(rt.join(d));
        std::fs::set_permissions(rt.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let _ = std::fs::remove_file(rt.join("supervisor/storage/supervisor.sock"));
    let spec = nv_stx_net::registry::listener_by_name("svc.supervisor").unwrap();
    let gid = std::fs::metadata(rt).unwrap().gid();
    let l = bind_unix_seqpacket(
        spec,
        &BindPlan::Unix {
            path: "supervisor/<role>/supervisor.sock",
        },
        rt,
        Some(gid),
        ServiceRole::Storage,
    )
    .unwrap();
    rustix::io::ioctl_fionbio(l.listener(), true).unwrap();
    l
}

/// Whether a connection is pending on `l` (nonblocking accept): the agent dialled.
fn dialled(l: &UnixSeqpacketListener) -> bool {
    l.accept().is_ok()
}

/// What the stand-in saw on one connection: every packet, decoded, and each reassembled dispatch's (role, operation).
#[derive(Debug, Default)]
struct Conn {
    packets: Vec<ScBody>,
    dispatched: Vec<(String, String)>,
}

/// The stand-in serves `conns` connections in turn, answering `HelloAck` with `token`; each connection ends when the
/// agent closes it (or at [`BOUND`]). Returns the listener and what each connection saw.
fn serve(
    l: UnixSeqpacketListener,
    token: Vec<u8>,
    conns: usize,
) -> JoinHandle<(UnixSeqpacketListener, Vec<Conn>)> {
    std::thread::spawn(move || {
        let deadline = Instant::now() + BOUND;
        let mut all = Vec::new();
        for _ in 0..conns {
            let c = loop {
                match l.accept() {
                    Ok((c, _)) => break Some(c),
                    Err(_) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break None,
                }
            };
            let Some(c) = c else { break };
            rustix::io::ioctl_fionbio(&c, true).unwrap();
            all.push(session(&c, &token, deadline));
        }
        (l, all)
    })
}

fn session(c: &UnixSeqpacketConn, token: &[u8], deadline: Instant) -> Conn {
    let mut seen = Conn::default();
    let mut parts = DispatchAssembler::new(nv_stx_mgmt_api::dispatch::MAX_REQUEST_ENCODED_BYTES);
    let mut buf = vec![0u8; scc::MAX_PACKET_BYTES];
    while Instant::now() < deadline {
        let n = match c.recv(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            Err(_) => break,
        };
        let body = decode_packet(&buf[..n]).unwrap();
        let mut replies = Vec::new();
        match &body {
            ScBody::Hello(_) => replies.push(ScBody::HelloAck(HelloAck {
                protocol_major: 1,
                protocol_minor: 0,
                role: i32::from(Role::Storage),
                pid: 4243,
                instance_token: token.to_vec(),
                loaded_artifact_digest: vec![0xa1; 32],
                release_version: "0.1.0".into(),
                capabilities: vec![
                    HandlerRole::Authorization.capability(),
                    HandlerRole::Metadata.capability(),
                ],
            })),
            ScBody::ProductDispatch(d) => {
                if let Some(a) = parts
                    .push(&d.request_id, &[], d.part, d.last, &d.fragment)
                    .unwrap()
                {
                    let req = nv_stx_mgmt_api::dispatch::decode_request(&a.encoded).unwrap();
                    seen.dispatched.push((d.role.clone(), req.operation));
                    let resp = DispatchResponse {
                        status: 200,
                        body: b"resolved".to_vec(),
                        ..DispatchResponse::default()
                    };
                    replies.extend(scc::split_dispatch_result(
                        &a.request_id,
                        &resp.encode_to_vec(),
                    ));
                }
            }
            _ => {}
        }
        seen.packets.push(body);
        for r in replies {
            c.send(&encode_packet(r).unwrap()).unwrap();
        }
    }
    seen
}

/// Only `Hello` reached the stand-in on `conn`: nothing was forwarded.
fn hello_only(conn: &Conn) {
    assert_eq!(conn.packets.len(), 1, "{conn:?}");
    assert!(matches!(conn.packets[0], ScBody::Hello(_)), "{conn:?}");
    assert!(conn.dispatched.is_empty());
}

/// Every event and span field logged while `f` runs on this thread, as `name=value` text.
fn captured<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone)]
    struct Capture(Arc<Mutex<String>>);
    struct V<'a>(&'a mut String);
    impl tracing::field::Visit for V<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={value}", field.name());
        }
    }
    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            span.record(&mut V(&mut self.0.lock().unwrap()));
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
            values.record(&mut V(&mut self.0.lock().unwrap()));
        }
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut s = self.0.lock().unwrap();
            event.record(&mut V(&mut s));
            s.push('\n');
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    let c = Capture(Arc::default());
    let out = tracing::subscriber::with_default(c.clone(), f);
    let text = c.0.lock().unwrap().clone();
    (out, text)
}

/// ALLOW: at the agent's start the storage launch queues one `restart` of nv-stx-storage.service expecting the admitted
/// release, bound to the journal's head (seq 1), with a fresh 64-hex token T, and holds T once the helper ran it. The
/// production-wired SCC then reaches a stand-in storage returning T in `HelloAck`: the session check's
/// `internal.auz.session_resolve` dispatch goes to storage's Authorization role and its 200 comes back. The token is
/// in no log.
#[test]
fn storage_token_allow_launch_holds_t_and_session_resolve_passes() {
    let c = card(Ok(A));
    assert!(!c.scc.holds_launch());
    let (out, logs) = captured(|| c.launcher.start());
    assert_eq!(out, AtStart::Launch(Launched::Held));
    let reqs = c.requests();
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    assert_eq!(reqs[0].journal_seq, 1);
    let t = launch_token(&reqs[0]);
    assert!(c.scc.holds_launch());
    assert!(logs.contains("storage launch"), "{logs}");
    assert!(!logs.contains(&t), "the token reached a log");
    let s = serve(listen(&c.rt.0), wire(&t), 1);
    let answer = c.resolve().unwrap();
    assert_eq!(
        (answer.status, answer.body.as_slice()),
        (200, &b"resolved"[..])
    );
    // the session stays open for the next request until the SCC goes away
    drop(c);
    let (_, conns) = s.join().unwrap();
    assert_eq!(conns.len(), 1);
    assert!(matches!(conns[0].packets[0], ScBody::Hello(_)));
    assert_eq!(
        conns[0].dispatched,
        [(
            HandlerRole::Authorization.wire().to_owned(),
            OP_SESSION_RESOLVE.to_owned()
        )]
    );
}

/// DENY (a): before any launch ran, the SCC answers not sent and dials nothing: at the agent's start with no admitted
/// storage release (nothing queued), after a launch the helper refused or answered nothing for, and with no committed
/// journal record (nothing queued).
#[test]
fn storage_token_deny_no_launch_yet_is_unavailable_and_nothing_dialled() {
    // no launch at all
    let c = card(Ok(A));
    let l = listen(&c.rt.0);
    assert!(matches!(c.resolve(), Err(SccFailure::NotSent)));
    assert!(!dialled(&l), "the SCC dialled without a launch");
    // no admitted release: nothing launched, nothing queued
    let c = card(Err("roles/storage/active: No such file or directory".into()));
    let l = listen(&c.rt.0);
    assert!(matches!(c.launcher.start(), AtStart::NotAdmitted(_)));
    assert!(c.requests().is_empty());
    assert!(!c.scc.holds_launch());
    assert!(matches!(c.resolve(), Err(SccFailure::NotSent)));
    assert!(!dialled(&l));
    // the helper refused, or answered nothing: no token held, and one held before is released
    let c = card(Ok(A));
    let l = listen(&c.rt.0);
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    for answer in [
        Answered::Refused(
            Some("DEP_HELPER_REFUSED".into()),
            "role storage has no admitted release".into(),
        ),
        Answered::NoResult("no result within the wait".into()),
    ] {
        c.answer(vec![answer]);
        assert!(matches!(c.launcher.launch(A), Launched::NotHeld(_)));
        assert!(!c.scc.holds_launch());
        assert!(matches!(c.resolve(), Err(SccFailure::NotSent)));
        assert!(!dialled(&l));
    }
    // a journal with no committed record: nothing queued
    let c = card(Ok(A));
    let empty: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(MemJournal(Vec::new())));
    let launcher = StorageLauncher {
        journal: empty,
        scc: Arc::clone(&c.scc),
        helper: c.helper.clone(),
        release: Arc::new(StubRelease(Ok(A))),
        node: NodeId::from_bytes([0x4e; 16]).unwrap(),
        epoch: Arc::new(|| DevelopmentEpoch::new(1)),
        config: None,
    };
    assert!(matches!(launcher.launch(A), Launched::NotHeld(_)));
    assert!(c.requests().is_empty());
    assert!(!c.scc.holds_launch());
}

/// DENY (b): the agent holds T, and storage was relaunched with T2 behind its back: the stand-in's `HelloAck` carries
/// T2, the session is refused and nothing is forwarded (the stand-in gets `Hello` only).
#[test]
fn storage_token_deny_storage_relaunched_with_t2_while_t_held_is_refused() {
    let c = card(Ok(A));
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    let t = launch_token(&c.requests()[0]);
    let t2 = InstanceToken::generate().unwrap();
    assert_ne!(t2.env_value(), t);
    let s = serve(listen(&c.rt.0), t2.wire_bytes().to_vec(), 1);
    assert!(matches!(c.resolve(), Err(SccFailure::NotSent)));
    let (_, conns) = s.join().unwrap();
    assert_eq!(conns.len(), 1);
    hello_only(&conns[0]);
}

/// DENY (c): the agent launched with T and used storage; it relaunches and holds T2 (a fresh token: a restart never
/// reuses one). A stand-in still answering with the stale T is refused: the session opened under T is dropped
/// without another packet, and the new session gets `Hello` only. ALLOW pair: a stand-in answering T2 is used.
#[test]
fn storage_token_deny_stale_t_after_the_agent_holds_t2() {
    let c = card(Ok(A));
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    let t = launch_token(&c.requests()[0]);
    // the stale storage serves two connections with T: the first while T is held, the second after T2 is
    let s = serve(listen(&c.rt.0), wire(&t), 2);
    assert_eq!(c.resolve().unwrap().status, 200);
    assert_eq!(c.launcher.launch(A), Launched::Held);
    let t2 = launch_token(&c.requests()[1]);
    assert_ne!(t, t2, "a relaunch reused the token");
    assert!(matches!(c.resolve(), Err(SccFailure::NotSent)));
    let (l, conns) = s.join().unwrap();
    assert_eq!(conns.len(), 2, "{conns:?}");
    // the session checked against T carried its one dispatch and nothing after T2 was held
    assert_eq!(conns[0].packets.len(), 2, "{:?}", conns[0]);
    assert_eq!(conns[0].dispatched.len(), 1);
    hello_only(&conns[1]);
    // ALLOW: storage relaunched with T2 is used
    let s = serve(l, wire(&t2), 1);
    assert_eq!(c.resolve().unwrap().status, 200);
    drop(c);
    let (_, conns) = s.join().unwrap();
    assert_eq!(conns[0].dispatched.len(), 1);
}
