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

/// A host journal that refuses appends and is read-only, as one damaged at open is.
struct ReadOnlyJournal(Vec<JFrame>);

impl Journal for ReadOnlyJournal {
    fn append_batch(&mut self, _: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        Err(PersistError::ReadOnly)
    }
    fn frames(&self) -> &[JFrame] {
        &self.0
    }
    fn read_only(&self) -> bool {
        true
    }
}

struct StubRelease(Result<ArtifactDigest, String>);
impl StorageRelease for StubRelease {
    fn admitted(&self) -> Result<ArtifactDigest, String> {
        self.0.clone()
    }
}

type Observed = Result<(Option<ArtifactDigest>, u64), String>;

/// The stub `roles/storage/{active,generation}` reader.
struct StubDisk(Mutex<Observed>);
impl RoleDisk for StubDisk {
    fn observe(&self) -> Observed {
        self.0.lock().unwrap().clone()
    }
}

/// A storage `RoleActivation` record.
fn srec(state: ActivationState, artifact: ArtifactDigest, generation: u64) -> RoleActivation {
    RoleActivation {
        role: ServiceRole::Storage,
        artifact,
        generation: NonZeroU64::new(generation).unwrap(),
        state,
    }
}

/// The `0x0084` records of `j`, decoded with the one codec (independently of the launcher), with their seqs.
fn records(j: &Mutex<MemJournal>) -> Vec<(u64, RoleActivation)> {
    j.lock()
        .unwrap()
        .0
        .iter()
        .filter(|f| f.record_type == nv_stx_config::role_activation::RECORD_TYPE)
        .map(|f| {
            (
                f.seq,
                nv_stx_config::role_activation::decode(&f.payload, f.payload_version).unwrap(),
            )
        })
        .collect()
}

/// Appends `records` to `j` as the launcher's journal would hold them, one batch each.
fn journal_records(j: &Mutex<MemJournal>, rs: &[RoleActivation]) {
    let mut j = j.lock().unwrap();
    for r in rs {
        j.append_batch(&[(
            nv_stx_config::role_activation::RECORD_TYPE,
            nv_stx_config::role_activation::PAYLOAD_VERSION,
            nv_stx_config::role_activation::encode(r).unwrap(),
        )])
        .unwrap();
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

thread_local! {
    /// Whether the stub passwd file holds the role's unit account (q192 G3): true unless a test clears it.
    static ACCOUNT: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

/// The stub systemd: what it answers for the storage unit's `ActiveState` (`None`: it cannot say).
struct StubUnits(Mutex<Option<bool>>);
impl crate::mgmt::kms_launch::UnitState for StubUnits {
    fn active(&self, _: &str) -> Option<bool> {
        *self.0.lock().unwrap()
    }
    fn account_installed(&self, _: ServiceRole) -> bool {
        ACCOUNT.with(std::cell::Cell::get)
    }
}

/// One storage card: its runtime directory, the stub helper, the stub systemd, the production-wired storage SCC and
/// the launcher.
struct Card {
    rt: TmpDir,
    journal: Arc<Mutex<MemJournal>>,
    helper: Arc<StubHelper>,
    disk: Arc<StubDisk>,
    units: Arc<StubUnits>,
    scc: Arc<SupervisorStorageScc>,
    launcher: StorageLauncher,
}

/// The agent's launch-token copies under a card's directory: `<rt>/state/launch` (the agent's state directory's
/// `launch/` on a card).
fn copies_dir(rt: &Path) -> PathBuf {
    rt.join("state/launch")
}

/// The card's copies, as `lifecycle::serve` builds them: below the state directory (0700), owned by this process.
fn copies(rt: &Path) -> Arc<LaunchCopies> {
    std::fs::create_dir_all(rt.join("state")).unwrap();
    std::fs::set_permissions(rt.join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
    Arc::new(LaunchCopies::below(
        &rt.join("state"),
        Some(nv_stx_net::proc_ids::current().unwrap()),
    ))
}

/// The copy a launch left for `role`, read here independently of the code under test: its bytes, after checking it
/// is a 0600 file in a 0700 directory.
fn read_copy(rt: &Path, role: &str) -> Vec<u8> {
    let dir = copies_dir(rt);
    let file = dir.join(format!("{role}.token"));
    assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o7777, 0o600);
    std::fs::read(file).unwrap()
}

/// A previous agent run's copy of the `role` launch's token `token` for release `release`, written here independently
/// of the code under test: the directory 0700, the file 0600, 32 token bytes then the 32 release digest bytes.
fn write_copy(rt: &Path, role: &str, token: &[u8], release: ArtifactDigest, mode: u32) {
    let dir = copies_dir(rt);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(rt.join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join(format!("{role}.token"));
    let mut bytes = token.to_vec();
    bytes.extend_from_slice(&release.0);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The `UnitControl` ops the helper was asked for on nv-stx-storage.service.
fn unit_ops(reqs: &[HelperRequest]) -> Vec<UnitOp> {
    reqs.iter()
        .filter_map(|r| match &r.action {
            HelperAction::UnitControl { unit, op, .. } if unit.as_str() == STORAGE_UNIT => {
                Some(*op)
            }
            _ => None,
        })
        .collect()
}

/// A storage card with no storage `RoleActivation` record (the journal holds the filler at seq 1), whose
/// `roles/storage/active` the helper's reader admits as `admitted` and whose `roles/storage/` the disk reader sees as
/// that link with no `generation` file (the hand-laid card).
fn card(admitted: Result<ArtifactDigest, String>) -> Card {
    let observed = Ok((admitted.as_ref().ok().copied(), 0));
    card_with(Arc::new(StubRelease(admitted)), observed)
}

fn card_with(release: Arc<dyn StorageRelease>, observed: Observed) -> Card {
    let rt = tmp();
    let mut j = MemJournal(Vec::new());
    j.append_batch(&[(FILLER, 1, vec![0xf0])]).unwrap();
    let journal = Arc::new(Mutex::new(j));
    let dyn_journal: Arc<Mutex<dyn Journal>> = journal.clone();
    let helper = Arc::new(StubHelper::default());
    let disk = Arc::new(StubDisk(Mutex::new(observed)));
    let units = Arc::new(StubUnits(Mutex::new(Some(false))));
    // the production constructor: the socket path lifecycle::serve passes, under this card's runtime directory
    let scc = Arc::new(SupervisorStorageScc::new(
        rt.0.join("supervisor/storage/supervisor.sock"),
    ));
    let launcher = StorageLauncher {
        scc: Arc::clone(&scc),
        journal: dyn_journal,
        helper: helper.clone(),
        release,
        disk: disk.clone(),
        units: units.clone(),
        copies: copies(&rt.0),
        node: NodeId::from_bytes([0x4e; 16]).unwrap(),
        epoch: Arc::new(|| DevelopmentEpoch::new(1)),
        config: None,
        // S4.13 slice 2: no packages store, so a selected shim never resolves; no selector writes nothing
        native: Some(crate::mgmt::admitted_native::NativeAdmission {
            packages: None,
            services_root: rt.0.join("services"),
            native_deps_root: rt.0.join("native-deps"),
            rdma: None,
        }),
        dropins: None,
        worker_units: &[],
        relaunch: Relaunch::with_pause(Duration::from_millis(1)),
    };
    Card {
        rt,
        journal,
        helper,
        disk,
        units,
        scc,
        launcher,
    }
}

/// The seq of the adopt-on-start record a first start of `card(Ok(A))` journals: the one after the filler.
const ADOPTED_SEQ: u64 = 2;

impl Card {
    fn requests(&self) -> Vec<HelperRequest> {
        self.helper.seen.lock().unwrap().clone()
    }

    fn answer(&self, answers: Vec<Answered>) {
        *self.helper.answers.lock().unwrap() = answers.into();
    }

    /// The agent's own session check, as `ClusterVerifier` sends it (a 32-byte hash, never a token's text).
    fn resolve(&self) -> Result<DispatchResponse, SccFailure> {
        scc_resolve(&self.scc)
    }
}

/// [`Card::resolve`] through `scc`.
fn scc_resolve(scc: &SupervisorStorageScc) -> Result<DispatchResponse, SccFailure> {
    let id = N.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    let mut request_id = vec![0x5e; 12];
    request_id.extend_from_slice(&id);
    scc.dispatch(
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
/// release, bound to the storage `active` record the start journalled for the link (seq 2, after the filler; decoded
/// here with the one codec), with a fresh 64-hex token T, and holds T once the helper ran it. The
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
    assert_eq!(
        records(&c.journal),
        [(ADOPTED_SEQ, srec(ActivationState::Active, A, 1))]
    );
    assert_eq!(reqs[0].journal_seq, ADOPTED_SEQ);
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
/// storage release (nothing journalled or queued), after a launch the helper refused or answered nothing for, and with
/// a read-only journal (nothing journalled or queued: the activation state cannot be read).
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
    assert!(records(&c.journal).is_empty(), "a record was journalled");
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
        assert!(matches!(
            c.launcher.launch(ADOPTED_SEQ, A),
            Launched::NotHeld(_)
        ));
        assert!(!c.scc.holds_launch());
        assert!(matches!(c.resolve(), Err(SccFailure::NotSent)));
        assert!(!dialled(&l));
        // a launch that did not run, or whose outcome is unknown, leaves no copy to adopt
        assert!(!copies_dir(&c.rt.0).join("storage.token").exists());
    }
    // a read-only journal: nothing journalled, nothing queued
    let c = card(Ok(A));
    let read_only: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(ReadOnlyJournal(Vec::new())));
    let launcher = StorageLauncher {
        journal: read_only,
        scc: Arc::clone(&c.scc),
        helper: c.helper.clone(),
        release: Arc::new(StubRelease(Ok(A))),
        disk: c.disk.clone(),
        units: c.units.clone(),
        copies: copies(&c.rt.0),
        node: NodeId::from_bytes([0x4e; 16]).unwrap(),
        epoch: Arc::new(|| DevelopmentEpoch::new(1)),
        config: None,
        native: None,
        dropins: None,
        worker_units: &[],
        relaunch: Relaunch::default(),
    };
    assert!(matches!(launcher.start(), AtStart::Unavailable(_)));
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
    assert_eq!(c.launcher.launch(ADOPTED_SEQ, A), Launched::Held);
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

// ---------------------------------------------------------------------------------------------------------------
// An agent restart adopts the running storage it launched (SEAM-19 §3.11 step 8)

/// ALLOW (SEAM-19 §3.11 step 8: "adopt running role units ... Must not: restart running roles"): the agent restarts
/// while nv-stx-storage runs the admitted release A under the previous agent run's launch token T, whose copy that
/// run left. systemd reports the unit active and the running storage's `HelloAck` returns T, so storage is adopted:
/// no `UnitControl` start or restart is queued, T is held, and the session check reaches the storage answering T. T
/// is in no log.
#[test]
fn adopt_storage_agent_restart_adopts_the_running_storage_without_a_restart() {
    let c = card(Ok(A));
    *c.units.0.lock().unwrap() = Some(true);
    let t = InstanceToken::generate().unwrap();
    write_copy(&c.rt.0, "storage", t.wire_bytes(), A, 0o600);
    let s = serve(listen(&c.rt.0), t.wire_bytes().to_vec(), 2);
    let (out, logs) = captured(|| c.launcher.start());
    assert_eq!(out, AtStart::Launch(Launched::Adopted));
    let ops = unit_ops(&c.requests());
    assert!(
        ops.is_empty(),
        "an agent restart queued {ops:?} for the running nv-stx-storage (SEAM-19 §3.11 step 8: must not restart \
         running roles)"
    );
    // adopt-on-start (the XO's q134, change 1): the journal had no storage record, so the link's active record was
    // journalled (generation 1: no generation file), and nothing at all was queued (no route, no activation, no stop)
    assert!(c.requests().is_empty(), "{:?}", c.requests());
    assert_eq!(
        records(&c.journal),
        [(ADOPTED_SEQ, srec(ActivationState::Active, A, 1))]
    );
    assert!(
        c.scc.holds_launch(),
        "the adopted launch's token is not held"
    );
    assert!(!logs.contains(&t.env_value()), "the token reached a log");
    assert!(logs.contains("adopted"), "{logs}");
    // the copy stands for the next agent start
    let mut want = t.wire_bytes().to_vec();
    want.extend_from_slice(&A.0);
    assert_eq!(read_copy(&c.rt.0, "storage"), want);
    // the held token is the copy's: the storage answering T is used
    assert_eq!(c.resolve().unwrap().status, 200);
    drop(c);
    let (_, conns) = s.join().unwrap();
    assert_eq!(conns.len(), 2, "{conns:?}");
    // the adoption's proof was one Hello; the session check came after it
    hello_only(&conns[0]);
    assert_eq!(conns[1].dispatched.len(), 1);
}

/// First launch: with no copy, the agent's start restarts nv-stx-storage with a fresh token whether systemd reports
/// the unit inactive or active (no copy proves the running process is this agent's launch), and holds it.
#[test]
fn adopt_storage_first_launch_without_a_copy_launches_with_a_fresh_token() {
    for active in [Some(false), Some(true), None] {
        let c = card(Ok(A));
        *c.units.0.lock().unwrap() = active;
        assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
        let reqs = c.requests();
        assert_eq!(unit_ops(&reqs), [UnitOp::Restart], "{active:?}");
        let t = launch_token(&reqs[0]);
        assert!(c.scc.holds_launch());
        // the launch left the agent's copy of its token and release
        let mut want = wire(&t);
        want.extend_from_slice(&A.0);
        assert_eq!(read_copy(&c.rt.0, "storage"), want, "{active:?}");
        let s = serve(listen(&c.rt.0), wire(&t), 1);
        assert_eq!(c.resolve().unwrap().status, 200);
        drop(c);
        s.join().unwrap();
    }
}

/// DENY: a copy that does not prove the running storage is the agent's launch is never adopted; storage is restarted
/// with a fresh token (neither the copy's nor the running storage's): the running storage's `HelloAck` returns another
/// token T2; no storage answers `Hello` (nothing listens); the copy names another release than the admitted one;
/// systemd reports the unit inactive.
#[test]
fn adopt_storage_deny_mismatched_copy_restarts_with_a_fresh_token() {
    const B: ArtifactDigest = ArtifactDigest([0xb2; 32]);
    let t = InstanceToken::generate().unwrap();
    let t2 = InstanceToken::generate().unwrap();
    for (case, release, answer, active) in [
        ("HelloAck T2", A, Some(t2.wire_bytes().to_vec()), Some(true)),
        ("no Hello answer", A, None, Some(true)),
        ("copy of release B", B, None, Some(true)),
        ("unit inactive", A, None, Some(false)),
    ] {
        let c = card(Ok(A));
        *c.units.0.lock().unwrap() = active;
        write_copy(&c.rt.0, "storage", t.wire_bytes(), release, 0o600);
        let s = answer.map(|tok| serve(listen(&c.rt.0), tok, 1));
        assert_eq!(
            c.launcher.start(),
            AtStart::Launch(Launched::Held),
            "{case}"
        );
        let reqs = c.requests();
        assert_eq!(unit_ops(&reqs), [UnitOp::Restart], "{case}");
        let fresh = launch_token(&reqs[0]);
        assert_ne!(fresh, t.env_value(), "{case}: the copy's token was reused");
        assert_ne!(
            fresh,
            t2.env_value(),
            "{case}: the running storage's token was reused"
        );
        // the copy now names the fresh launch
        let mut want = wire(&fresh);
        want.extend_from_slice(&A.0);
        assert_eq!(read_copy(&c.rt.0, "storage"), want, "{case}");
        let l = match s {
            Some(s) => {
                // the refused storage got Hello only
                let (l, conns) = s.join().unwrap();
                assert_eq!(conns.len(), 1, "{case}: {conns:?}");
                hello_only(&conns[0]);
                l
            }
            None => listen(&c.rt.0),
        };
        // the storage answering the fresh token is used
        let s = serve(l, wire(&fresh), 1);
        assert_eq!(c.resolve().unwrap().status, 200, "{case}");
        drop(c);
        s.join().unwrap();
    }
}

/// DENY (the SEAM-19 co-owner's addendum (1)): a copy that is missing, unreadable, not mode 0600 or not the agent's
/// counts as a mismatch even though the running storage answers its token T and the unit is active: storage is
/// restarted with a fresh token and never adopted, and the storage still answering T is refused (Hello only).
#[test]
fn adopt_storage_deny_untrusted_copy_restarts_with_a_fresh_token() {
    let t = InstanceToken::generate().unwrap();
    let me = nv_stx_net::proc_ids::current().unwrap();
    let other = nv_stx_net::proc_ids::ProcessIds {
        euid: me.euid.wrapping_add(1),
        overflow: me.overflow,
    };
    // (case, the copy's file mode, None: no copy at all, the uid the agent trusts)
    for (case, mode, uid) in [
        ("missing", None, me),
        ("mode 0640", Some(0o640), me),
        ("mode 0644", Some(0o644), me),
        ("mode 0400", Some(0o400), me),
        ("unreadable (mode 0000)", Some(0o000), me),
        ("owned by another uid than the agent's", Some(0o600), other),
    ] {
        let mut c = card(Ok(A));
        *c.units.0.lock().unwrap() = Some(true);
        if let Some(mode) = mode {
            write_copy(&c.rt.0, "storage", t.wire_bytes(), A, mode);
        }
        c.launcher.copies = Arc::new(LaunchCopies::below(&c.rt.0.join("state"), Some(uid)));
        let s = serve(listen(&c.rt.0), t.wire_bytes().to_vec(), 1);
        assert_eq!(
            c.launcher.start(),
            AtStart::Launch(Launched::Held),
            "{case}"
        );
        let reqs = c.requests();
        assert_eq!(unit_ops(&reqs), [UnitOp::Restart], "{case}");
        let fresh = launch_token(&reqs[0]);
        assert_ne!(fresh, t.env_value(), "{case}: the copy's token was reused");
        // the storage answering the copy's token is not used
        assert!(matches!(c.resolve(), Err(SccFailure::NotSent)), "{case}");
        drop(c);
        let (_, conns) = s.join().unwrap();
        assert_eq!(conns.len(), 1, "{case}: {conns:?}");
        hello_only(&conns[0]);
    }
}

/// S4.13 slice 2 (R34 (2)), DENY: a launch whose storage configuration selects a shim the agent cannot resolve (here no
/// packages store) removes the document an earlier launch left, names what is missing in one warn, and still launches
/// storage (whose accelerator report is then unavailable, never absent); PRESERVE: with no selector the launch writes
/// nothing and removes a stale document.
#[test]
fn s413_a_launch_removes_an_unresolved_admitted_native_document() {
    let c = card(Ok(A));
    let dir = c.rt.0.join("services/storage");
    std::fs::create_dir_all(&dir).unwrap();
    let doc = dir.join(nv_stx_config::admitted_native::FILE_NAME);
    let config = |generation: u64, values: serde_json::Value| {
        let provenance = values
            .as_object()
            .unwrap()
            .keys()
            .map(|k| (k.clone(), "desired".to_owned()))
            .collect();
        let bytes = nv_stx_config::effective::render(
            "storage",
            generation,
            &"ab".repeat(32),
            "empty-core@2",
            values,
            &provenance,
        )
        .unwrap();
        nv_stx_runtime::effective_file::install(&dir, generation, &bytes, 0o440, None).unwrap();
    };
    config(
        1,
        serde_json::json!({ "accelerators": { "shim_release": format!("sha256:{}", "5e".repeat(32)) } }),
    );
    std::fs::write(&doc, b"an earlier launch's document").unwrap();
    let (out, logs) = captured(|| c.launcher.start());
    assert_eq!(out, AtStart::Launch(Launched::Held));
    assert!(!doc.exists(), "the unresolved document is removed");
    assert!(logs.contains("did not resolve"), "{logs}");
    assert!(logs.contains("packages store"), "{logs}");
    assert_eq!(unit_ops(&c.requests()), [UnitOp::Restart]);
    config(2, serde_json::json!({ "pools": [] }));
    std::fs::write(&doc, b"stale").unwrap();
    assert_eq!(c.launcher.launch(ADOPTED_SEQ, A), Launched::Held);
    assert!(!doc.exists(), "no selector: no document");
}

// ---------------------------------------------------------------------------------------------------------------
// Storage is an activated role (PR1 of storage admission without an agent restart; the XO's q134): adopt-on-start,
// the readers' refusals, the start reconciliation and the journal-first activation.

/// The UnitControl launch requests (start or restart) of nv-stx-storage.service: (op, journal_seq, expected_release).
fn launches(reqs: &[HelperRequest]) -> Vec<(UnitOp, u64, ArtifactDigest)> {
    reqs.iter()
        .filter_map(|r| match &r.action {
            HelperAction::UnitControl {
                unit,
                op,
                expected_release,
                instance_token: Some(_),
            } if unit.as_str() == STORAGE_UNIT => Some((*op, r.journal_seq, *expected_release)),
            _ => None,
        })
        .collect()
}

/// ALLOW (adopt-on-start, the XO's q134 change 1): a card whose `roles/storage/active` names a verified installed
/// release and whose journal has no storage record journals that link's `active` record and launches it, bound to that
/// record, with no route call and no `ActivateGeneration` (one `UnitControl` restart only). The record's generation is
/// the card's `generation` file when it has one (3 here), else 1; a second agent start journals nothing more and
/// launches bound to the same record.
#[test]
fn adopt_on_start_journals_the_link_record_and_launches_with_no_route_call() {
    for (on_disk, want) in [(0, 1), (3, 3)] {
        let c = card_with(Arc::new(StubRelease(Ok(A))), Ok((Some(A), on_disk)));
        let (out, logs) = captured(|| c.launcher.start());
        assert_eq!(out, AtStart::Launch(Launched::Held), "{on_disk}");
        assert_eq!(
            records(&c.journal),
            [(ADOPTED_SEQ, srec(ActivationState::Active, A, want))]
        );
        assert_eq!(c.requests().len(), 1, "{:?}", c.requests());
        assert_eq!(launches(&c.requests()), [(UnitOp::Restart, ADOPTED_SEQ, A)]);
        assert!(logs.contains("adopted, no operator step"), "{logs}");
        // the next agent start: the record stands, nothing is journalled again
        assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
        assert_eq!(records(&c.journal).len(), 1);
        assert_eq!(
            launches(&c.requests())[1..],
            [(UnitOp::Restart, ADOPTED_SEQ, A)]
        );
    }
}

/// DENY (fail closed): with no storage record, a link the admitted reader accepts but `roles/storage` the disk reader
/// sees differently (another release, no link, or unreadable) journals nothing and launches nothing.
#[test]
fn adopt_on_start_deny_disagreeing_readers_journal_nothing() {
    const B: ArtifactDigest = ArtifactDigest([0xb2; 32]);
    for observed in [
        Ok((Some(B), 0)),
        Ok((None, 0)),
        Err("roles/storage/generation is not trusted".to_owned()),
    ] {
        let c = card_with(Arc::new(StubRelease(Ok(A))), observed.clone());
        assert!(
            matches!(c.launcher.start(), AtStart::Unavailable(_)),
            "{observed:?}"
        );
        assert!(records(&c.journal).is_empty(), "{observed:?}");
        assert!(c.requests().is_empty(), "{observed:?}");
        assert!(!c.scc.holds_launch());
    }
}

/// A card directory laid out by hand as `tools/bench/s118-b2/b2-root.sh` lays fsp01 out: the state directory is the
/// root (owner this process's euid, 0700), `releases/<A>/bin/nv-stx-storage` a 0555 regular file, `roles/storage/`, and
/// `roles/storage/active -> ../../releases/<A>`; no `generation` file.
fn hand_laid(rt: &Path) -> PathBuf {
    let root = rt.join("card");
    let hex = "a1".repeat(32);
    let bin = root.join(format!("releases/{hex}/bin"));
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(root.join("roles/storage")).unwrap();
    std::fs::write(bin.join("nv-stx-storage"), b"exe").unwrap();
    std::fs::set_permissions(
        bin.join("nv-stx-storage"),
        std::fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    for d in [
        "",
        "releases",
        &format!("releases/{hex}"),
        &format!("releases/{hex}/bin"),
        "roles",
        "roles/storage",
    ] {
        let mode = if d.is_empty() { 0o700 } else { 0o755 };
        std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    std::os::unix::fs::symlink(
        format!("../../releases/{hex}"),
        root.join("roles/storage/active"),
    )
    .unwrap();
    root
}

/// A card whose readers are the production ones (`CardStorage`, `CardRoles`) over `root`, expecting `owner`.
fn real_card(root: &Path, owner: u32) -> Card {
    let disk = crate::mgmt::kms_launch::CardRoles {
        root: root.to_path_buf(),
        state: &[],
        owner,
        role: "storage",
    };
    let mut c = card_with(
        Arc::new(CardStorage {
            root: root.to_path_buf(),
            state: &[],
            owner,
        }),
        Ok((None, 0)),
    );
    c.launcher.disk = Arc::new(disk);
    c
}

/// ALLOW and DENY through the production readers over a hand-laid card (the helper's reader decides what is verified).
/// ALLOW: the hand-laid link is journalled at generation 1 and launched; with a root 0444 `generation` file of 2 the
/// record takes 2. DENY: an entrypoint that is not a regular file (a directory, a symlink), a component of another
/// owner, a dangling link (the release directory absent), and no link at all (a fresh install, as before this slice:
/// one warn) journal nothing, queue nothing and hold no token.
#[test]
fn adopt_on_start_through_the_production_readers() {
    let me = nv_stx_net::proc_ids::current().unwrap().euid;
    // ALLOW
    for generation in [None, Some(2)] {
        let rt = tmp();
        let root = hand_laid(&rt.0);
        if let Some(g) = generation {
            let f = root.join("roles/storage/generation");
            std::fs::write(&f, format!("{g}\n")).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        let c = real_card(&root, me);
        assert_eq!(
            c.launcher.start(),
            AtStart::Launch(Launched::Held),
            "{generation:?}"
        );
        assert_eq!(
            records(&c.journal),
            [(
                ADOPTED_SEQ,
                srec(ActivationState::Active, A, generation.unwrap_or(1))
            )]
        );
        assert_eq!(launches(&c.requests()), [(UnitOp::Restart, ADOPTED_SEQ, A)]);
    }
    // DENY
    type Spoil = fn(&Path);
    let cases: [(&str, Spoil, bool); 5] = [
        (
            "entrypoint a directory",
            |r| {
                let b = r.join(format!("releases/{}/bin/nv-stx-storage", "a1".repeat(32)));
                std::fs::remove_file(&b).unwrap();
                std::fs::create_dir(&b).unwrap();
            },
            false,
        ),
        (
            "entrypoint a symlink",
            |r| {
                let b = r.join(format!("releases/{}/bin/nv-stx-storage", "a1".repeat(32)));
                std::fs::rename(&b, r.join("elsewhere")).unwrap();
                std::os::unix::fs::symlink(r.join("elsewhere"), &b).unwrap();
            },
            false,
        ),
        ("another owner", |_| {}, true),
        (
            "dangling link",
            |r| {
                let rel = r.join(format!("releases/{}", "a1".repeat(32)));
                std::fs::set_permissions(&rel, std::fs::Permissions::from_mode(0o755)).unwrap();
                std::fs::remove_dir_all(&rel).unwrap();
            },
            false,
        ),
        (
            "no link (fresh install)",
            |r| std::fs::remove_file(r.join("roles/storage/active")).unwrap(),
            false,
        ),
    ];
    for (case, spoil, other_owner) in cases {
        let rt = tmp();
        let root = hand_laid(&rt.0);
        spoil(&root);
        let owner = if other_owner { me.wrapping_add(1) } else { me };
        let c = real_card(&root, owner);
        let (out, logs) = captured(|| c.launcher.start());
        assert!(matches!(out, AtStart::NotAdmitted(_)), "{case}: {out:?}");
        assert!(records(&c.journal).is_empty(), "{case}: journalled");
        assert!(c.requests().is_empty(), "{case}: queued");
        assert!(!c.scc.holds_launch(), "{case}: a token is held");
        assert_eq!(
            logs.matches("no admitted storage release").count(),
            1,
            "{case}: {logs}"
        );
    }
}

/// The start reconciles an interrupted storage activation as kms's start does (ruling 2, C2), the adopted link
/// included: `activating` completed on disk journals `active` and launches it bound to that record; `activating` with
/// nothing changed journals `failed` and launches nothing (no earlier record) or relaunches the adopted release bound
/// to its record (the adopted link reads its absent `generation` file as generation 1); a link switched to a release
/// that is neither (a third release C) with no `generation` written fails closed: nothing journalled, nothing queued.
/// The link switched to the activation's own release B is finished instead
/// (`interrupted_adoption_after_the_link_moved_is_finished_at_the_next_start`).
#[test]
fn reconcile_interrupted_storage_activation_at_start() {
    use ActivationState::{Activating, Active, Failed};
    const B: ArtifactDigest = ArtifactDigest([0xb2; 32]);
    const C: ArtifactDigest = ArtifactDigest([0xc3; 32]);
    // activating{A,1} completed: active journalled at 3, launched bound to it
    let c = card_with(Arc::new(StubRelease(Ok(A))), Ok((Some(A), 1)));
    journal_records(&c.journal, &[srec(Activating, A, 1)]);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::JournalActive, Some(Launched::Held))
    );
    assert_eq!(records(&c.journal)[1], (3, srec(Active, A, 1)));
    assert_eq!(launches(&c.requests()), [(UnitOp::Restart, 3, A)]);
    // activating{A,1} changed nothing (no link): failed journalled, nothing launched
    let c = card_with(Arc::new(StubRelease(Err("no link".into()))), Ok((None, 0)));
    journal_records(&c.journal, &[srec(Activating, A, 1)]);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::JournalFailed, None)
    );
    assert_eq!(records(&c.journal)[1], (3, srec(Failed, A, 1)));
    assert!(c.requests().is_empty());
    // the adopted A (no generation file) and an interrupted activation of B that changed nothing: failed, A relaunched
    let c = card_with(Arc::new(StubRelease(Ok(A))), Ok((Some(A), 0)));
    journal_records(&c.journal, &[srec(Active, A, 1), srec(Activating, B, 2)]);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::JournalFailed, Some(Launched::Held))
    );
    assert_eq!(records(&c.journal)[2], (4, srec(Failed, B, 2)));
    assert_eq!(launches(&c.requests()), [(UnitOp::Restart, 2, A)]);
    // the adopted A, an activation of B, and the link switched to a third release C with no generation: fail closed
    let c = card_with(Arc::new(StubRelease(Ok(C))), Ok((Some(C), 0)));
    journal_records(&c.journal, &[srec(Active, A, 1), srec(Activating, B, 2)]);
    let (out, logs) = captured(|| c.launcher.start());
    assert_eq!(out, AtStart::Reconciled(Reconcile::FailClosed, None));
    assert!(
        logs.contains("roles/storage is neither the activation's result nor the state before it"),
        "{logs}"
    );
    assert_eq!(records(&c.journal).len(), 2);
    assert!(c.requests().is_empty());
}

/// Storage admission PR2, review MAJOR: the adopted card's first activation of B was interrupted after the link moved
/// to B and before the helper wrote the `generation` file (journal `active{A, 1}`, `activating{B, 2}`; disk: link B,
/// no file). ALLOW: the next start, with no hand step, asks the helper's `ActivateGeneration { role: storage }` of B
/// again (expected generation 1, bound to the `activating` record at seq 3), journals `active{B, 2}` and launches B
/// bound to it; the SCC holds its token. Kms's launcher is not touched (its spec never adopts a link).
/// DENY: when the helper refuses that re-run, nothing is journalled and nothing is launched; when it gives no result,
/// nothing is journalled or launched and a launch is owed, so the relaunch ticker's next look asks again and, once
/// the helper answers, finishes it.
#[test]
fn interrupted_adoption_after_the_link_moved_is_finished_at_the_next_start() {
    use ActivationState::{Activating, Active};
    use nv_stx_config::helper::ActivationTarget;
    const B: ArtifactDigest = ArtifactDigest([0xb2; 32]);
    let finish = |r: &HelperRequest| {
        matches!(
            &r.action,
            HelperAction::ActivateGeneration {
                target: ActivationTarget::Role(ServiceRole::Storage),
                artifact,
                generation: 1,
            } if *artifact == B
        ) && r.journal_seq == 3
    };
    // ALLOW
    let c = card_with(Arc::new(StubRelease(Ok(B))), Ok((Some(B), 0)));
    journal_records(&c.journal, &[srec(Active, A, 1), srec(Activating, B, 2)]);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::JournalActive, Some(Launched::Held))
    );
    let reqs = c.requests();
    assert_eq!(reqs.len(), 2, "{reqs:?}");
    assert!(finish(&reqs[0]), "{:?}", reqs[0]);
    assert_eq!(
        records(&c.journal),
        [
            (2, srec(Active, A, 1)),
            (3, srec(Activating, B, 2)),
            (4, srec(Active, B, 2)),
        ]
    );
    assert_eq!(launches(&reqs[1..]), [(UnitOp::Restart, 4, B)]);
    assert!(c.scc.holds_launch());
    // DENY: the helper refuses the re-run
    let c = card_with(Arc::new(StubRelease(Ok(B))), Ok((Some(B), 0)));
    journal_records(&c.journal, &[srec(Active, A, 1), srec(Activating, B, 2)]);
    c.answer(vec![Answered::Refused(
        Some("DEP_HELPER_REFUSED".into()),
        "roles/storage/active exists without its generation file".into(),
    )]);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::FailClosed, None)
    );
    assert_eq!(c.requests().len(), 1);
    assert_eq!(records(&c.journal).len(), 2);
    assert!(!c.scc.holds_launch());
    assert!(!c.launcher.launch_is_owed());
    // no result: owed, and the ticker's next look finishes it
    let c = card_with(Arc::new(StubRelease(Ok(B))), Ok((Some(B), 0)));
    journal_records(&c.journal, &[srec(Active, A, 1), srec(Activating, B, 2)]);
    c.answer(vec![Answered::NoResult("no result within the wait".into())]);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::FailClosed, None)
    );
    assert_eq!(records(&c.journal).len(), 2);
    assert!(c.launcher.launch_is_owed());
    assert_eq!(
        c.launcher.relaunch_owed(),
        Some(AtStart::Reconciled(
            Reconcile::JournalActive,
            Some(Launched::Held)
        ))
    );
    let reqs = c.requests();
    assert!(finish(&reqs[0]) && finish(&reqs[1]), "{reqs:?}");
    assert_eq!(records(&c.journal)[2], (4, srec(Active, B, 2)));
    assert_eq!(launches(&reqs[2..]), [(UnitOp::Restart, 4, B)]);
    assert!(c.scc.holds_launch());
}

/// The entry point PR2's route calls: on the adopted card, `activate(B)` stops storage first (a role `Stop`, no token),
/// journals `activating{storage, B, 2}` before the `ActivateGeneration { role: storage }` bound to it (expected
/// generation 1, the adopted record's), then `active{B, 2}`, and launches B bound to that record.
#[test]
fn storage_activation_is_journal_first_through_the_shared_flow() {
    use ActivationState::{Activating, Active};
    use nv_stx_config::helper::ActivationTarget;
    const B: ArtifactDigest = ArtifactDigest([0xb2; 32]);
    let c = card(Ok(A));
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    let before = c.requests().len();
    assert_eq!(c.launcher.activate(B), Activated::Active(Launched::Held));
    let reqs = c.requests()[before..].to_vec();
    assert_eq!(reqs.len(), 3, "{reqs:?}");
    assert!(matches!(
        &reqs[0].action,
        HelperAction::UnitControl { unit, op: UnitOp::Stop, instance_token: None, .. }
            if unit.as_str() == STORAGE_UNIT
    ));
    assert!(matches!(
        &reqs[1].action,
        HelperAction::ActivateGeneration {
            target: ActivationTarget::Role(ServiceRole::Storage),
            artifact,
            generation: 1,
        } if *artifact == B
    ));
    assert_eq!(reqs[1].journal_seq, 3);
    assert_eq!(launches(&reqs[2..]), [(UnitOp::Restart, 4, B)]);
    assert_eq!(
        records(&c.journal),
        [
            (ADOPTED_SEQ, srec(Active, A, 1)),
            (3, srec(Activating, B, 2)),
            (4, srec(Active, B, 2)),
        ]
    );
}

/// Storage admission PR2, the first-admission check under the operation lock (`StorageLauncher::admit`). DENY: with
/// systemd reporting nv-stx-storage.service active, or unable to say, `admit` is refused with nothing journalled and
/// nothing queued (no `Stop`, no `ActivateGeneration`, no launch). ALLOW: with the unit not active, the same call
/// activates (journal first) and launches, and the SCC holds the launch's token.
#[test]
fn storage_admit_refuses_a_running_or_unknown_unit_and_admits_an_inactive_one() {
    use ActivationState::{Activating, Active};
    let c = card(Err("no link".into()));
    assert!(matches!(c.launcher.start(), AtStart::NotAdmitted(_)));
    for state in [Some(true), None] {
        *c.units.0.lock().unwrap() = state;
        assert!(
            matches!(c.launcher.admit(A), Activated::Refused(_)),
            "{state:?}"
        );
        assert!(c.requests().is_empty(), "{state:?}: {:?}", c.requests());
        assert!(records(&c.journal).is_empty(), "{state:?}");
        assert!(!c.scc.holds_launch());
    }
    *c.units.0.lock().unwrap() = Some(false);
    assert_eq!(c.launcher.admit(A), Activated::Active(Launched::Held));
    assert_eq!(
        records(&c.journal),
        [(2, srec(Activating, A, 1)), (3, srec(Active, A, 1))]
    );
    assert_eq!(launches(&c.requests()), [(UnitOp::Restart, 3, A)]);
    assert!(c.scc.holds_launch());
}

/// Storage admission PR2, "Retry". A launch the helper refused is sent once more (a second `restart` under a new
/// `request_id`) and holds the token; one with no helper result holds none and owes a launch; the ticker's look
/// (`relaunch_owed`) then reconciles and launches again once the helper answers, holds the token and owes nothing
/// more. DENY: an owed launch while a token is held queues nothing (a held storage is never restarted), and a look with
/// nothing owed queues nothing.
#[test]
fn storage_launch_retries_a_refusal_and_owes_a_launch_with_no_result() {
    let c = card(Ok(A));
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    let n = c.requests().len();
    // refused, then retried under a new request
    c.answer(vec![Answered::Refused(
        Some("DEP_HELPER_REFUSED".into()),
        "torn read".into(),
    )]);
    assert_eq!(c.launcher.launch_retrying(ADOPTED_SEQ, A), Launched::Held);
    let reqs = c.requests()[n..].to_vec();
    assert_eq!(
        launches(&reqs),
        [
            (UnitOp::Restart, ADOPTED_SEQ, A),
            (UnitOp::Restart, ADOPTED_SEQ, A)
        ]
    );
    assert_ne!(reqs[0].request_id, reqs[1].request_id);
    assert!(!c.launcher.launch_is_owed());
    // no result: nothing held, a launch owed
    c.answer(vec![Answered::NoResult("no result within the wait".into())]);
    assert!(matches!(
        c.launcher.launch_retrying(ADOPTED_SEQ, A),
        Launched::NotHeld(_)
    ));
    assert!(!c.scc.holds_launch());
    assert!(c.launcher.launch_is_owed());
    // the ticker's look: the helper answers now, storage is launched bound to the standing record, the token held
    let n = c.requests().len();
    assert_eq!(
        c.launcher.relaunch_owed(),
        Some(AtStart::Launch(Launched::Held))
    );
    assert_eq!(
        launches(&c.requests()[n..]),
        [(UnitOp::Restart, ADOPTED_SEQ, A)]
    );
    assert!(c.scc.holds_launch());
    assert!(!c.launcher.launch_is_owed());
    // nothing owed: nothing queued
    let n = c.requests().len();
    assert_eq!(c.launcher.relaunch_owed(), None);
    assert_eq!(c.requests().len(), n);
    // owed, but a later launch holds a token: the owed relaunch is dropped and nothing is queued
    c.answer(vec![Answered::NoResult("no result within the wait".into())]);
    assert!(matches!(
        c.launcher.launch_retrying(ADOPTED_SEQ, A),
        Launched::NotHeld(_)
    ));
    assert_eq!(c.launcher.launch(ADOPTED_SEQ, A), Launched::Held);
    let n = c.requests().len();
    assert_eq!(c.launcher.relaunch_owed(), None);
    assert_eq!(c.requests().len(), n, "a held storage was restarted");
    assert!(!c.launcher.launch_is_owed());
}

/// Storage admission PR2: the relaunch ticker's own thread (`start_relaunches`) runs the owed relaunch without a call
/// from the test, and stops queueing once the token is held.
#[test]
fn storage_relaunch_ticker_relaunches_on_its_own_thread() {
    let Card {
        rt: _rt,
        helper,
        scc,
        launcher,
        ..
    } = card(Ok(A));
    let l = Arc::new(launcher);
    assert_eq!(l.start(), AtStart::Launch(Launched::Held));
    *helper.answers.lock().unwrap() = vec![Answered::NoResult("no result".into())].into();
    assert!(matches!(
        l.launch_retrying(ADOPTED_SEQ, A),
        Launched::NotHeld(_)
    ));
    assert!(!scc.holds_launch());
    l.start_relaunches(Duration::from_millis(5));
    let deadline = Instant::now() + BOUND;
    while !scc.holds_launch() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(scc.holds_launch(), "the ticker did not relaunch");
    let n = helper.seen.lock().unwrap().len();
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        helper.seen.lock().unwrap().len(),
        n,
        "the ticker queued again while the token is held"
    );
    assert!(!l.launch_is_owed());
}

// CP-001 / S4.23 T2 (b) P2: the steps before every launch, and relaunch on apply (module doc). Oracles independent of
// the code under test: the requests the stub helper received, the files below `services/storage/` read back with the
// role's own parser, and the journal's audit frames decoded with the SEAM-18 codec.

/// An admitted preset with the storage row (or with `services` only), as S4.27 PR-2's kms tests build theirs.
fn p2_dropins(services: &[&str]) -> crate::mgmt::unit_requests::PresetDropins {
    let d = nv_stx_config::preset::PresetDropIn {
        preset: "p2-test-storage@1".into(),
        allowed_cpus: None,
        cpu_weight: 100,
        cpu_quota_milli: Some(1500),
        memory_high_bytes: 1_879_048_192,
        memory_max_bytes: 2_147_483_648,
        memlock_bytes: 67_108_864,
        tasks_max: 512,
        nofile_max: 262_144,
        io_weight: 100,
    };
    Arc::new(
        services
            .iter()
            .map(|s| ((*s).to_owned(), d.clone()))
            .collect(),
    )
}

/// Each request, by verb, unit and op (`+token` when it carries one).
fn p2_kinds(reqs: &[HelperRequest]) -> Vec<String> {
    reqs.iter()
        .map(|r| match &r.action {
            HelperAction::InstallUnit { unit, .. } => format!("install_unit {}", unit.as_str()),
            HelperAction::UnitControl {
                unit,
                op,
                instance_token,
                ..
            } => format!(
                "{} {}{}",
                op.as_str(),
                unit.as_str(),
                if instance_token.is_some() {
                    " +token"
                } else {
                    ""
                }
            ),
            other => format!("{other:?}"),
        })
        .collect()
}

/// The requests of one storage launch, in order (module doc, "Before every launch").
const P2_LAUNCH: [&str; 4] = [
    "install_unit nv-stx-storage.service",
    "start nv-stx-worker-slots.service",
    "start nv-stx-worker-ctl-storage.socket",
    "restart nv-stx-storage.service +token",
];

/// A storage card whose launcher writes storage's configuration from a real desired-configuration store (over a
/// settled host journal of its own), with the preset drop-ins and worker units wired as in production.
struct P2 {
    _rt: TmpDir,
    _d: TmpDir,
    journal: Arc<Mutex<MemJournal>>,
    helper: Arc<StubHelper>,
    scc: Arc<SupervisorStorageScc>,
    host: Arc<crate::mgmt::desired_config::DesiredConfigHost>,
    launcher: Arc<StorageLauncher>,
    dir: PathBuf,
    applied: u64,
}

fn p2_card() -> P2 {
    use crate::mgmt::desired_config::{DesiredConfigHost, RoleConfig};
    let d = tmp();
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        crate::journal::store::Store::open_settled(&d.0.join("journal"), [0x4e; 16]).unwrap(),
    ));
    let host = Arc::new(DesiredConfigHost::open(j, 1_762_400_000_000).unwrap());
    let services = d.0.join("services");
    std::fs::create_dir_all(services.join("storage")).unwrap();
    std::fs::set_permissions(
        services.join("storage"),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    let mut c = card(Ok(A));
    c.launcher.config = Some(RoleConfig {
        desired: Some(Arc::clone(&host)),
        services_root: services.clone(),
        preset: "empty-core@2".to_owned(),
    });
    c.launcher.dropins = Some(p2_dropins(&[STORAGE_UNIT]));
    c.launcher.worker_units = &nv_stx_config::helper::STORAGE_WORKER_UNITS;
    // the backoff doubles from the 1 ms pause to a 4 ms cap (production: 1 s to RELAUNCH_BACKOFF_CAP)
    c.launcher.relaunch.cap = Duration::from_millis(4);
    let Card {
        rt,
        journal,
        helper,
        scc,
        launcher,
        ..
    } = c;
    P2 {
        _rt: rt,
        _d: d,
        journal,
        helper,
        scc,
        host,
        launcher: Arc::new(launcher),
        dir: services.join("storage"),
        applied: 0,
    }
}

impl P2 {
    /// A node administrator's apply of `body` on the current generation; it must be accepted.
    fn apply(&mut self, body: &[u8]) {
        let from = self.applied;
        let answer = self.host.apply(
            nv_stx_types::id::PrincipalId::from_bytes([0x70; 16]).unwrap(),
            &format!("k-p2-{from}"),
            Some(&format!("\"{from}\"")),
            body,
            &nv_stx_types::id::RequestId::from_bytes([0x44; 16]).unwrap(),
        );
        let crate::mgmt::session::Answer::Tagged(200, _, tag) = answer else {
            panic!("the apply was not accepted");
        };
        self.applied += 1;
        assert_eq!(tag, format!("\"{}\"", self.applied));
    }

    /// The agent's start of the storage role, as the role-launch thread runs it (the ticker never fires here).
    fn start(&self) -> AtStart {
        self.launcher.run_at_start(None, Duration::from_secs(3600))
    }

    fn requests(&self) -> Vec<HelperRequest> {
        self.helper.seen.lock().unwrap().clone()
    }

    /// Waits (bounded) until no relaunch on apply runs or waits.
    fn settle(&self) {
        let deadline = Instant::now() + BOUND;
        while self.launcher.config_relaunch_busy() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !self.launcher.config_relaunch_busy(),
            "the relaunch did not settle"
        );
    }

    /// The installed `current.json`, through the role's own parser: its generation and values.
    fn current(&self) -> (u64, serde_json::Value) {
        let b = std::fs::read(self.dir.join(nv_stx_runtime::effective_file::CURRENT)).unwrap();
        let e =
            nv_stx_config::effective::EffectiveConfig::<serde_json::Value>::parse(&b, "storage")
                .unwrap();
        (e.generation, e.values)
    }

    /// The `dep.storage.relaunched` events journalled, decoded with the SEAM-18 codec, with their exact bytes.
    fn relaunched(&self) -> Vec<(Vec<u8>, nv_stx_telemetry::audit::proto::AuditEvent)> {
        self.journal
            .lock()
            .unwrap()
            .0
            .iter()
            .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            .map(|f| {
                let d = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
                (f.payload.clone(), d.event().clone())
            })
            .filter(|(_, e)| e.kind_code == nv_stx_telemetry::audit::kinds::DEP_STORAGE_RELAUNCHED)
            .collect()
    }

    /// The `dep.storage.relaunched` records whose outcome is failed: each one's error code and details.
    fn failures(&self) -> Vec<(String, nv_stx_telemetry::audit::proto::DepStorageRelaunched)> {
        use nv_stx_telemetry::audit::proto::{audit_details::Details, audit_outcome::Outcome};
        self.relaunched()
            .into_iter()
            .filter_map(|(_, e)| {
                let Some(Outcome::Failed(f)) = e.outcome.as_ref().and_then(|o| o.outcome.clone())
                else {
                    return None;
                };
                let Some(Details::DepStorageRelaunched(m)) =
                    e.details.as_ref().and_then(|d| d.details.clone())
                else {
                    panic!("a relaunch record without its details: {e:?}");
                };
                assert_eq!(e.action, ACTION_STORAGE_RELAUNCH);
                Some((f.error_code, m))
            })
            .collect()
    }

    /// The token of the launch request at `i` (a storage restart).
    fn token_at(&self, i: usize) -> String {
        launch_token(&self.requests()[i])
    }
}

/// The helper's answers for one launch whose restart is refused twice (the first send and its retry), each after the
/// drop-in and both worker units executed; the refusal names `code`.
fn p2_refused_launch(code: &str) -> Vec<Answered> {
    let refused = Answered::Refused(Some(code.to_owned()), "refused by the test".into());
    let mut v = Vec::new();
    for _ in 0..2 {
        v.extend([Answered::Executed, Answered::Executed, Answered::Executed]);
        v.push(refused.clone());
    }
    v
}

/// A storage document with `values` (canonical JSON text) and, when `kms`, a kms entry first.
fn p2_doc(values: Option<&str>, kms: bool) -> Vec<u8> {
    let mut entries = Vec::new();
    if kms {
        entries
            .push(r#"{"service":"kms","values":{"state_dir":"/var/lib/nv-stx/kms"}}"#.to_owned());
    }
    if let Some(v) = values {
        entries.push(format!(r#"{{"service":"storage","values":{v}}}"#));
    }
    format!(r#"{{"services":[{}]}}"#, entries.join(",")).into_bytes()
}

const P2_ONE: &str = r#"{"marker":"/srv/p2/marker-one"}"#;
const P2_TWO: &str = r#"{"marker":"/srv/p2/marker-two"}"#;

/// CP-001 P2 ALLOW (module doc, "Before every launch"): the agent's start asks the helper for exactly the storage
/// row's drop-in, then `start` of nv-stx-worker-slots.service and nv-stx-worker-ctl-storage.socket (no token, the
/// standing release, bound to the standing record), and only then the storage restart with its token; it holds the
/// token. A relaunch asks for the same four, in the same order.
#[test]
fn p2_allow_launch_requests_the_drop_in_then_the_worker_units_then_the_restart() {
    let mut p = p2_card();
    p.apply(&p2_doc(Some(P2_ONE), false));
    assert_eq!(p.start(), AtStart::Launch(Launched::Held));
    let reqs = p.requests();
    assert_eq!(p2_kinds(&reqs), P2_LAUNCH);
    let HelperAction::InstallUnit { dropin, .. } = &reqs[0].action else {
        panic!("the first request is not the drop-in");
    };
    assert_eq!(dropin.memory_max_bytes, 2_147_483_648);
    for r in &reqs {
        assert_eq!(r.journal_seq, ADOPTED_SEQ, "{r:?}");
    }
    for r in &reqs[1..] {
        let HelperAction::UnitControl {
            expected_release, ..
        } = &r.action
        else {
            panic!("not a unit control: {r:?}");
        };
        assert_eq!(*expected_release, A);
    }
    assert!(p.scc.holds_launch());
    // the relaunch: the same steps, in the same order
    p.apply(&p2_doc(Some(P2_TWO), false));
    p.settle();
    assert_eq!(p2_kinds(&p.requests()[4..]), P2_LAUNCH);
}

/// CP-001 P2 DENY (module doc, "Before every launch"): a drop-in the helper refuses sends no start (one request, no
/// token, nothing owed); one it answers nothing for sends no start and owes the launch; an admitted preset with no
/// storage row (`DEP_PRESET_UNFIT`) queues nothing at all; a refused worker unit start sends no storage restart.
#[test]
fn p2_deny_a_refused_drop_in_or_worker_unit_sends_no_start() {
    let refused = || {
        Answered::Refused(
            Some("DEP_HELPER_REFUSED".into()),
            "refused by the test".into(),
        )
    };
    for (answers, sent, owed) in [
        (vec![refused()], 1, false),
        (vec![Answered::NoResult("no result".into())], 1, true),
        (vec![Answered::Executed, refused()], 2, false),
        (
            vec![Answered::Executed, Answered::Executed, refused()],
            3,
            false,
        ),
    ] {
        let mut c = card(Ok(A));
        c.launcher.dropins = Some(p2_dropins(&[STORAGE_UNIT]));
        c.launcher.worker_units = &nv_stx_config::helper::STORAGE_WORKER_UNITS;
        c.answer(answers);
        assert!(matches!(
            c.launcher.launch_retrying(ADOPTED_SEQ, A),
            Launched::NotHeld(_)
        ));
        let reqs = c.requests();
        assert_eq!(p2_kinds(&reqs), P2_LAUNCH[..sent], "{reqs:?}");
        assert!(unit_ops(&reqs).is_empty(), "storage was asked for");
        assert!(!c.scc.holds_launch());
        assert_eq!(c.launcher.launch_is_owed(), owed);
        assert!(!copies_dir(&c.rt.0).join("storage.token").exists());
    }
    for services in [&[][..], &["nv-stx-kms.service", "nv-stx-lb.service"][..]] {
        let mut c = card(Ok(A));
        c.launcher.dropins = Some(p2_dropins(services));
        c.launcher.worker_units = &nv_stx_config::helper::STORAGE_WORKER_UNITS;
        let Launched::NotHeld(why) = c.launcher.launch(ADOPTED_SEQ, A) else {
            panic!("launched without a storage row");
        };
        assert!(why.contains("DEP_PRESET_UNFIT"), "{why}");
        assert!(c.requests().is_empty());
        assert!(!c.scc.holds_launch());
    }
}

/// CP-001 P2 ALLOW (module doc, "Relaunch on apply"): with storage running under this agent, an apply that changes
/// storage's values yields exactly one more storage restart, on the next effective generation (2), whose
/// `current.json` holds the new values; the apply's answer did not wait for it (the relaunch runs on its own thread).
/// DENY: an apply whose storage values are unchanged (only kms's entry added) asks for nothing.
#[test]
fn p2_an_apply_changing_storage_values_relaunches_once_on_the_next_generation() {
    let mut p = p2_card();
    p.apply(&p2_doc(Some(P2_ONE), false));
    assert_eq!(p.start(), AtStart::Launch(Launched::Held));
    assert_eq!(p.current().0, 1);
    let before = p.requests().len();
    // unchanged storage values: nothing
    p.apply(&p2_doc(Some(P2_ONE), true));
    p.settle();
    assert_eq!(p.requests().len(), before, "an unchanged apply relaunched");
    assert!(p.relaunched().is_empty());
    // changed: one relaunch
    p.apply(&p2_doc(Some(P2_TWO), true));
    p.settle();
    let reqs = p.requests();
    assert_eq!(unit_ops(&reqs[before..]), [UnitOp::Restart]);
    let (generation, values) = p.current();
    assert_eq!(generation, 2);
    assert_eq!(values["marker"], "/srv/p2/marker-two");
    assert!(p.scc.holds_launch());
    assert_eq!(p.relaunched().len(), 1);
    // and nothing more afterwards
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(p.requests().len(), reqs.len());
}

/// CP-001 P2 DENY (module doc, "Relaunch on apply"): storage not running under this agent (never launched here, so
/// no token is held) is never started by an apply that changes its values: no request, no record; the next launch
/// installs the new values.
#[test]
fn p2_storage_not_running_is_never_started_by_an_apply() {
    let mut p = p2_card();
    p.apply(&p2_doc(Some(P2_ONE), false));
    // the relauncher is attached (as run_at_start does) but storage was never launched
    let me: Arc<dyn crate::mgmt::desired_config::StorageValuesChanged> = p.launcher.clone();
    p.host.set_storage_relauncher(Arc::downgrade(&me));
    assert!(!p.scc.holds_launch());
    p.apply(&p2_doc(Some(P2_TWO), false));
    p.settle();
    assert!(p.requests().is_empty(), "{:?}", p.requests());
    assert!(p.relaunched().is_empty());
    assert_eq!(
        p.launcher.relaunch_for_config(),
        ConfigRelaunched::NotRunning
    );
    assert!(p.requests().is_empty());
    // the next launch reads it
    assert_eq!(p.start(), AtStart::Launch(Launched::Held));
    assert_eq!(p.current().1["marker"], "/srv/p2/marker-two");
}

/// CP-001 P2 (module doc, "Relaunch on apply", coalesced): three applies while a relaunch is held at the operation
/// lock give two relaunches, never three, and the last one installs the last document's values.
#[test]
fn p2_quick_applies_coalesce_into_one_more_relaunch() {
    let mut p = p2_card();
    p.apply(&p2_doc(Some(P2_ONE), false));
    assert_eq!(p.start(), AtStart::Launch(Launched::Held));
    let before = p.requests().len();
    {
        // a relaunch in flight: the first ask's thread waits at the operation lock, and every apply still answers
        // (the answer never waits for the relaunch)
        let l = Arc::clone(&p.launcher);
        let _held = l.relaunch.op.lock().unwrap();
        p.apply(&p2_doc(Some(P2_TWO), false));
        p.apply(&p2_doc(Some(r#"{"marker":"/srv/p2/marker-three"}"#), false));
        p.apply(&p2_doc(Some(r#"{"marker":"/srv/p2/marker-four"}"#), false));
        assert_eq!(p.launcher.ask_config_relaunch(), ConfigAsk::Queued);
        assert!(p.launcher.config_relaunch_busy());
    }
    p.settle();
    let reqs = p.requests();
    assert_eq!(
        unit_ops(&reqs[before..]),
        [UnitOp::Restart, UnitOp::Restart],
        "{:?}",
        p2_kinds(&reqs[before..])
    );
    assert_eq!(p.current().1["marker"], "/srv/p2/marker-four");
    assert_eq!(p.relaunched().len(), 2);
}

/// CP-001 P2 (module doc, "Relaunch on apply"; SEAM-17 INV-MGT-13): every relaunch journals one
/// `dep.storage.relaunched` record (kind 0x000A000F, action 163, the system actor, reason 1, effective generation 1 to
/// 2) whose digest is the SHA-256 of the new values' canonical bytes, computed here from the literal text, and whose
/// bytes hold no value. PRESERVE: the record passes the SEAM-18 codec.
#[test]
fn p2_the_relaunch_audit_record_carries_digests_only() {
    use nv_stx_telemetry::audit::proto::{actor::Actor as ActorForm, audit_details::Details};
    let mut p = p2_card();
    p.apply(&p2_doc(Some(P2_ONE), false));
    assert_eq!(p.start(), AtStart::Launch(Launched::Held));
    p.apply(&p2_doc(Some(P2_TWO), false));
    p.settle();
    let got = p.relaunched();
    assert_eq!(got.len(), 1);
    let (bytes, ev) = &got[0];
    assert_eq!(ev.action, 163);
    assert_eq!(ACTION_STORAGE_RELAUNCH, 163);
    assert!(matches!(
        ev.actor.as_ref().and_then(|a| a.actor.as_ref()),
        Some(ActorForm::System(s)) if s.service == "agent"
    ));
    let Some(Details::DepStorageRelaunched(m)) =
        ev.details.as_ref().and_then(|d| d.details.as_ref())
    else {
        panic!("no relaunch details: {ev:?}");
    };
    assert_eq!((m.reason, m.from_generation, m.to_generation), (1, 1, 2));
    let want = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, P2_TWO.as_bytes());
    assert_eq!(m.values_sha256.as_slice(), want.as_ref());
    assert_eq!(
        m.common.as_ref().map(|c| c.operation_name.as_str()),
        Some("agent.storage.relaunch")
    );
    for value in ["marker", "/srv/p2", "marker-two", "marker-one"] {
        assert!(
            !bytes.windows(value.len()).any(|w| w == value.as_bytes()),
            "the record carries {value}"
        );
    }
}

/// CP-001 P2, the XO's requirement (2): a document with `webhook_egress` in storage's values is applied and storage
/// launched on it; then a saved document whose storage entry has no `webhook_egress` is applied again; the relaunch
/// that follows gives storage a `current.json` (generation 2) with no `webhook_egress`, while the other value stays.
#[test]
fn p2_xo2_a_saved_document_without_webhook_egress_relaunches_storage_without_it() {
    let with = r#"{"listener":{"port":9000},"webhook_egress":{"webhook_trust_anchors":"/var/lib/nv-stx/services/storage/webhook/hooks-ca.pem"}}"#;
    let without = r#"{"listener":{"port":9000}}"#;
    let mut p = p2_card();
    p.apply(&p2_doc(Some(with), true));
    assert_eq!(p.start(), AtStart::Launch(Launched::Held));
    let (one, values) = p.current();
    assert_eq!(one, 1);
    assert!(values.get("webhook_egress").is_some());
    let before = p.requests().len();
    p.apply(&p2_doc(Some(without), true));
    p.settle();
    assert_eq!(unit_ops(&p.requests()[before..]), [UnitOp::Restart]);
    let (two, values) = p.current();
    assert_eq!(two, 2);
    assert!(
        values.get("webhook_egress").is_none(),
        "the relaunched storage still gets webhook_egress: {values:?}"
    );
    assert_eq!(values["listener"]["port"], 9000);
    assert_eq!(
        std::fs::read_link(p.dir.join(nv_stx_runtime::effective_file::CURRENT)).unwrap(),
        PathBuf::from("effective-2.json")
    );
}

// q134 self-recovery and the XO's rulings on the pilot review (23 Nov 2026): MAJOR (a) the token is kept through the
// steps before the restart, a failed restart is owed and backed off, and a run of failures is audited once; MAJOR (c)
// an apply before the attach relaunches once after it; (b) a document with no storage entry relaunches nothing.

/// XO MAJOR (a), the backoff alone (module doc, "Retry"): the waits double from the pause to the cap and stay there,
/// the ticker's look is not due before the wait has passed, and the failure record is owed exactly once per run of
/// failures, when they first reach the bound. A reset (a held token, a later apply, the agent's start) starts a new run
/// that is due at once and owes its own record. PRESERVE: production's pause and cap.
#[test]
fn p2_xo_a_the_backoff_doubles_to_the_cap_and_owes_one_record_per_run() {
    let d = Relaunch::default();
    assert_eq!(
        (d.pause, d.cap),
        (
            crate::mgmt::unit_requests::RETRY_PAUSE,
            RELAUNCH_BACKOFF_CAP
        )
    );
    assert_eq!(RELAUNCH_BACKOFF_CAP, Duration::from_secs(300));
    assert_eq!(RELAUNCH_FAILURES_AUDITED, 5);
    let mut r = Relaunch::with_pause(Duration::from_secs(10));
    r.cap = Duration::from_secs(40);
    let t0 = Instant::now();
    assert!(r.due(t0), "nothing failed yet, but the look is not due");
    let mut waits = Vec::new();
    let mut owed_at = Vec::new();
    for i in 1..=8u32 {
        let now = t0 + Duration::from_secs(1000 * u64::from(i));
        if r.failed(now) {
            owed_at.push(i);
        }
        let (n, wait, _) = r.backoff();
        assert_eq!(n, i);
        waits.push(wait.as_secs());
        assert!(!r.due(now));
        assert!(!r.due(now + wait - Duration::from_millis(1)));
        assert!(r.due(now + wait));
    }
    assert_eq!(waits, [10, 20, 40, 40, 40, 40, 40, 40]);
    assert_eq!(owed_at, [RELAUNCH_FAILURES_AUDITED]);
    assert!(r.backoff().2);
    r.reset();
    assert_eq!(r.backoff(), (0, Duration::ZERO, false));
    assert!(r.due(t0));
    let again: Vec<bool> = (0..RELAUNCH_FAILURES_AUDITED + 2)
        .map(|_| r.failed(t0))
        .collect();
    assert_eq!(
        again.iter().filter(|b| **b).count(),
        1,
        "a new run owes one record: {again:?}"
    );
}

/// XO MAJOR (a) DENY then ALLOW: an apply's relaunch whose restart the helper refuses (sent twice) holds no token and
/// is owed; each further look of the ticker that is refused again stays owed with the backoff doubling to the cap and
/// staying there (looks 2..=7); the run is audited exactly once, at the fifth, as `dep.storage.relaunched` with
/// outcome failed and the helper's own DEP code (reason 2, one generation, no digest). The first look the helper
/// executes relaunches storage on the applied values, holds the token, clears the debt and resets the count; no second
/// failure record follows.
#[test]
fn p2_xo_a_refused_restarts_are_owed_backed_off_audited_once_and_cleared_by_the_first_success() {
    const CODE: &str = "DEP_MODE_EPOCH_STALE";
    let mut p = p2_card();
    p.apply(&p2_doc(Some(P2_ONE), false));
    assert_eq!(p.start(), AtStart::Launch(Launched::Held));
    *p.helper.answers.lock().unwrap() = p2_refused_launch(CODE).into();
    p.apply(&p2_doc(Some(P2_TWO), false));
    p.settle();
    assert!(!p.scc.holds_launch());
    assert!(p.launcher.launch_is_owed(), "a refused restart is not owed");
    assert_eq!(
        p.launcher.relaunch.backoff(),
        (1, Duration::from_millis(1), false)
    );
    for i in 2..=7u32 {
        *p.helper.answers.lock().unwrap() = p2_refused_launch(CODE).into();
        let n = p.requests().len();
        assert!(
            matches!(
                p.launcher.relaunch_owed(),
                Some(AtStart::Launch(Launched::NotHeld(_)))
            ),
            "look {i}"
        );
        assert_eq!(
            unit_ops(&p.requests()[n..]),
            [UnitOp::Restart, UnitOp::Restart],
            "look {i}"
        );
        let (failures, wait, audited) = p.launcher.relaunch.backoff();
        assert_eq!(failures, i);
        assert_eq!(
            wait,
            Duration::from_millis(1 << (i - 1)).min(Duration::from_millis(4)),
            "look {i}"
        );
        assert_eq!(audited, i >= RELAUNCH_FAILURES_AUDITED, "look {i}");
        assert!(
            p.launcher.launch_is_owed(),
            "look {i}: the debt was dropped"
        );
        assert!(!p.scc.holds_launch());
        assert_eq!(
            p.failures().len(),
            usize::from(i >= RELAUNCH_FAILURES_AUDITED),
            "look {i}"
        );
    }
    let failures = p.failures();
    let (code, m) = &failures[0];
    assert_eq!(code, CODE);
    assert_eq!(
        (m.reason, m.from_generation, m.to_generation),
        (REASON_LAUNCH_FAILING, 2, 2)
    );
    assert!(m.values_sha256.is_empty());
    // the first success: relaunched on the applied values, the token held, nothing owed, the count reset
    let n = p.requests().len();
    assert_eq!(
        p.launcher.relaunch_owed(),
        Some(AtStart::Launch(Launched::Held))
    );
    assert_eq!(p2_kinds(&p.requests()[n..]), P2_LAUNCH);
    assert!(p.scc.holds_launch());
    assert!(!p.launcher.launch_is_owed());
    assert_eq!(p.launcher.relaunch.backoff(), (0, Duration::ZERO, false));
    assert_eq!(p.current().1["marker"], "/srv/p2/marker-two");
    assert_eq!(p.failures().len(), 1, "a second failure record");
    assert_eq!(p.launcher.relaunch_owed(), None);
}

/// XO MAJOR (a), the ticker's own thread: an owed launch whose backoff has not passed is not looked at (no request in
/// 100 ms of 5 ms ticks: never a tight loop); a reset (as a later apply does) makes it due and the ticker relaunches.
#[test]
fn p2_xo_a_the_ticker_waits_out_the_backoff_and_retries_after_a_reset() {
    let Card {
        rt: _rt,
        helper,
        scc,
        mut launcher,
        ..
    } = card(Ok(A));
    launcher.relaunch.cap = Duration::from_secs(3600);
    let l = Arc::new(launcher);
    assert_eq!(l.start(), AtStart::Launch(Launched::Held));
    *helper.answers.lock().unwrap() = vec![Answered::NoResult("no result".into())].into();
    assert!(matches!(
        l.launch_retrying(ADOPTED_SEQ, A),
        Launched::NotHeld(_)
    ));
    assert!(l.launch_is_owed());
    // a long run of failures: the next look is minutes away
    for _ in 0..19 {
        let _ = l.relaunch.failed(Instant::now());
    }
    assert!(l.relaunch.backoff().1 >= Duration::from_secs(500));
    let n = helper.seen.lock().unwrap().len();
    l.start_relaunches(Duration::from_millis(5));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        helper.seen.lock().unwrap().len(),
        n,
        "the ticker looked before the backoff passed"
    );
    assert!(l.launch_is_owed());
    assert!(!scc.holds_launch());
    l.relaunch.reset();
    let deadline = Instant::now() + BOUND;
    while !scc.holds_launch() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(scc.holds_launch(), "the ticker did not relaunch once due");
    assert!(!l.launch_is_owed());
}

/// XO MAJOR (a) and the coordinator's ruling (23 Nov 2026). DENY: with storage running under its token T, an apply's
/// relaunch whose preset drop-in, either worker unit start, or configuration install fails restarts nothing and keeps
/// T and its copy: the cluster session check still reaches the stand-in answering T (requests still served), and
/// `current.json` stays on the running generation. The relaunch is owed to the ticker: each look runs it again (still
/// nothing restarted while the step fails), the backoff doubles to the cap, and the fifth consecutive failure is
/// audited exactly once (reason 2, outcome failed, the refused step's DEP code: the helper's own, or
/// `DEP_INSTALL_INCOMPLETE`). ALLOW: once the step succeeds, the ticker's look relaunches storage on the new values
/// (generation 2, the token renewed), the debt clears and the count resets.
#[test]
fn p2_xo_a_a_failed_step_before_the_restart_keeps_the_token_and_storage_serves() {
    const CODE: &str = "DEP_MODE_EPOCH_STALE";
    let refused = || Answered::Refused(Some(CODE.into()), "refused by the test".into());
    for (case, answers, install_fails, code) in [
        ("drop-in", vec![refused()], false, CODE),
        (
            "worker slots",
            vec![Answered::Executed, refused()],
            false,
            CODE,
        ),
        (
            "worker ctl socket",
            vec![Answered::Executed, Answered::Executed, refused()],
            false,
            CODE,
        ),
        (
            "configuration install",
            vec![],
            true,
            "DEP_INSTALL_INCOMPLETE",
        ),
    ] {
        let mut p = p2_card();
        p.apply(&p2_doc(Some(P2_ONE), false));
        assert_eq!(p.start(), AtStart::Launch(Launched::Held));
        let t = p.token_at(3);
        let copy = read_copy(&p._rt.0, launch_copy::STORAGE);
        let s = serve(listen(&p._rt.0), wire(&t), 1);
        let before = p.requests().len();
        *p.helper.answers.lock().unwrap() = answers.clone().into();
        // the install refuses: generation 2 already exists with other bytes (immutable generations, SEAM-19 §3.10)
        let squatter = p
            .dir
            .join(nv_stx_runtime::effective_file::generation_file(2));
        if install_fails {
            std::fs::write(&squatter, b"not this generation").unwrap();
        }
        p.apply(&p2_doc(Some(P2_TWO), false));
        p.settle();
        // and the relaunch's own outcome, the same step failing again
        *p.helper.answers.lock().unwrap() = answers.clone().into();
        assert!(
            matches!(p.launcher.relaunch_for_config(), ConfigRelaunched::Kept(_)),
            "{case}"
        );
        assert!(
            unit_ops(&p.requests()[before..]).is_empty(),
            "{case}: storage was restarted"
        );
        assert!(p.scc.holds_launch(), "{case}: the token was released");
        assert!(
            !p.launcher.launch_is_owed(),
            "{case}: a launch (not the relaunch) is owed"
        );
        assert!(
            p.launcher.config_is_owed(),
            "{case}: the relaunch is not owed"
        );
        assert_eq!(p.launcher.relaunch.backoff().0, 2, "{case}");
        assert_eq!(read_copy(&p._rt.0, launch_copy::STORAGE), copy, "{case}");
        assert_eq!(
            scc_resolve(&p.scc).map(|a| a.status).ok(),
            Some(200),
            "{case}: storage no longer serves"
        );
        assert_eq!(
            p.current(),
            (1, serde_json::json!({"marker": "/srv/p2/marker-one"})),
            "{case}"
        );
        assert!(p.relaunched().is_empty(), "{case}");
        // the ticker's looks while the step keeps failing: owed, retried, backed off, audited once at the bound
        for i in 3..=6u32 {
            *p.helper.answers.lock().unwrap() = answers.clone().into();
            assert_eq!(p.launcher.relaunch_owed(), None, "{case}: look {i}");
            assert!(p.launcher.config_is_owed(), "{case}: look {i}");
            let (failures, wait, audited) = p.launcher.relaunch.backoff();
            assert_eq!(failures, i, "{case}");
            assert_eq!(
                wait,
                Duration::from_millis(1 << (i - 1)).min(Duration::from_millis(4)),
                "{case}: look {i}"
            );
            assert_eq!(audited, i >= RELAUNCH_FAILURES_AUDITED, "{case}: look {i}");
            assert_eq!(
                p.failures().len(),
                usize::from(i >= RELAUNCH_FAILURES_AUDITED),
                "{case}: look {i}"
            );
            assert!(p.scc.holds_launch(), "{case}: look {i}");
        }
        assert!(
            unit_ops(&p.requests()[before..]).is_empty(),
            "{case}: storage was restarted while the step failed"
        );
        let failures = p.failures();
        let (got, m) = &failures[0];
        assert_eq!(got, code, "{case}");
        assert_eq!(
            (m.reason, m.from_generation, m.to_generation),
            (REASON_LAUNCH_FAILING, 1, 1),
            "{case}"
        );
        assert!(m.values_sha256.is_empty());
        // ALLOW: the step succeeds; the ticker's next look relaunches storage on the new values and the debt clears
        if install_fails {
            std::fs::remove_file(&squatter).unwrap();
        }
        assert_eq!(p.launcher.relaunch_owed(), None, "{case}");
        assert_eq!(
            unit_ops(&p.requests()[before..]),
            [UnitOp::Restart],
            "{case}"
        );
        assert!(p.scc.holds_launch());
        assert!(!p.launcher.config_is_owed(), "{case}: still owed");
        assert!(!p.launcher.launch_is_owed(), "{case}");
        assert_eq!(
            p.launcher.relaunch.backoff(),
            (0, Duration::ZERO, false),
            "{case}"
        );
        assert_eq!(
            p.current(),
            (2, serde_json::json!({"marker": "/srv/p2/marker-two"})),
            "{case}"
        );
        assert_ne!(p.token_at(p.requests().len() - 1), t, "{case}");
        // one failure record and the relaunch's own
        assert_eq!(p.relaunched().len(), 2, "{case}");
        assert_eq!(p.failures().len(), 1, "{case}");
        assert_eq!(p.launcher.relaunch_owed(), None, "{case}");
        drop(p);
        let (_, conns) = s.join().unwrap();
        assert_eq!(conns.len(), 1, "{case}");
        assert_eq!(conns[0].dispatched.len(), 1, "{case}");
    }
}

/// XO MAJOR (c): an apply that lands between the agent's start (storage launched on the first values) and the attach
/// told no one; the attach compares the values the running launch was given (its `current.json`, read back) with the
/// applied document's and asks for exactly one relaunch, on the new values. PRESERVE: an attach with nothing landed
/// in between (a second attach, and a plain start) asks for nothing.
#[test]
fn p2_xo_c_an_apply_between_the_start_and_the_attach_relaunches_once_after_the_attach() {
    let mut p = p2_card();
    p.apply(&p2_doc(Some(P2_ONE), false));
    assert_eq!(p.launcher.start(), AtStart::Launch(Launched::Held));
    // the apply lands before the attach: no relauncher yet
    p.apply(&p2_doc(Some(P2_TWO), false));
    p.settle();
    assert_eq!(p.requests().len(), 4);
    assert!(p.launcher.attach_relauncher());
    p.settle();
    assert_eq!(unit_ops(&p.requests()[4..]), [UnitOp::Restart]);
    assert_eq!(
        p.current(),
        (2, serde_json::json!({"marker": "/srv/p2/marker-two"}))
    );
    assert_eq!(p.relaunched().len(), 1);
    // nothing new: nothing asked
    let n = p.requests().len();
    assert!(!p.launcher.attach_relauncher());
    p.settle();
    assert_eq!(p.requests().len(), n);
    let mut q = p2_card();
    q.apply(&p2_doc(Some(P2_ONE), false));
    assert_eq!(q.start(), AtStart::Launch(Launched::Held));
    q.settle();
    assert_eq!(
        q.requests().len(),
        4,
        "a plain start relaunched at the attach"
    );
    assert!(q.relaunched().is_empty());
}

/// XO (b) DENY: with storage running, an apply that removes storage's entry (kms's stays) relaunches nothing and
/// journals no `dep.storage.relaunched` record; storage keeps its token and the `current.json` it runs on (left as it
/// is, by design). The launch path's own guard: a relaunch on apply that finds no entry at install time restarts
/// nothing and keeps the token. ALLOW: putting an entry back relaunches on it.
#[test]
fn p2_xo_b_an_apply_without_a_storage_entry_relaunches_nothing() {
    let mut p = p2_card();
    p.apply(&p2_doc(Some(P2_ONE), false));
    assert_eq!(p.start(), AtStart::Launch(Launched::Held));
    let before = p.requests().len();
    p.apply(&p2_doc(None, true));
    p.settle();
    assert_eq!(p.requests().len(), before, "{:?}", p2_kinds(&p.requests()));
    assert!(p.relaunched().is_empty());
    assert!(p.scc.holds_launch());
    assert_eq!(
        p.current(),
        (1, serde_json::json!({"marker": "/srv/p2/marker-one"}))
    );
    assert_eq!(p.launcher.relaunch_for_config(), ConfigRelaunched::NoEntry);
    assert_eq!(p.requests().len(), before);
    assert!(matches!(
        p.launcher
            .launch_retrying_for(ADOPTED_SEQ, A, Purpose::Config),
        Launched::NotHeld(_)
    ));
    assert!(unit_ops(&p.requests()[before..]).is_empty());
    assert!(p.scc.holds_launch());
    assert!(!p.launcher.launch_is_owed());
    assert!(p.relaunched().is_empty());
    // ALLOW
    p.apply(&p2_doc(Some(P2_TWO), false));
    p.settle();
    assert_eq!(unit_ops(&p.requests()[before..]), [UnitOp::Restart]);
    assert_eq!(p.current().0, 2);
    assert_eq!(p.relaunched().len(), 1);
}

/// q192 G3: the storage account is read at each use, never latched at the agent's start. DENY: on a card with no
/// storage account (the agent started before any storage release was installed), the start reconciles and launches
/// nothing, and an admission is refused with nothing journalled or queued. ALLOW: once the account exists (the install
/// of a first storage release created it), the same launcher, in the same process, admits and launches storage.
#[test]
fn g3_a_storage_account_created_after_the_start_is_admitted_without_an_agent_restart() {
    use ActivationState::{Activating, Active};
    let c = card(Err("no link".into()));
    *c.units.0.lock().unwrap() = Some(false);
    let launcher = Arc::new(c.launcher);
    ACCOUNT.with(|a| a.set(false));
    assert!(matches!(
        launcher.run_at_start(None, Duration::from_secs(3600)),
        AtStart::NotAdmitted(_)
    ));
    assert!(matches!(launcher.admit(A), Activated::Refused(_)));
    assert!(c.helper.seen.lock().unwrap().is_empty());
    assert!(records(&c.journal).is_empty());
    assert!(!c.scc.holds_launch());
    ACCOUNT.with(|a| a.set(true));
    assert_eq!(launcher.admit(A), Activated::Active(Launched::Held));
    assert_eq!(
        records(&c.journal),
        [(2, srec(Activating, A, 1)), (3, srec(Active, A, 1))]
    );
    assert_eq!(
        launches(&c.helper.seen.lock().unwrap()),
        [(UnitOp::Restart, 3, A)]
    );
    assert!(c.scc.holds_launch());
}
