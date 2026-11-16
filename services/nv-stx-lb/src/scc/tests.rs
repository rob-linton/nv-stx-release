//! S4.22 task 2 slice 1b: the lb's SCC end. Oracles independent of the code under test: the agent side is
//! `nv_stx_mgmt_api::scc::SccSession` (the agent's own session code, decoding with the SEAM-17 codec and rebuilding
//! every family from the SEAM-18 registry), the expected exposition lines come from the recorded requests, and the peer
//! check runs over a real `SOCK_SEQPACKET` socket.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::AtomicU32;

use nv_stx_mgmt_api::scc::{
    Hello, NsMetricsError, ProductDispatchError, SccRefusal, SccSession, SccTransport,
    encode_packet,
};
use nv_stx_s3::op::S3OperationId;
use nv_stx_telemetry::export::prometheus::{ExportScope, RenderError, render};
use nv_stx_telemetry::metric::metrics;
use nv_stx_types::id::NamespaceId;

use super::*;
use crate::pipeline::s3_metrics::Outcome;

const TOKEN: [u8; 32] = [7; 32];

pub(crate) fn launch() -> SccLaunch {
    SccLaunch::new(InstanceToken::from_wire(&TOKEN).unwrap(), [0xd1; 32])
}

/// The agent's view of [`launch`]'s token.
pub(crate) fn token() -> InstanceToken {
    InstanceToken::from_wire(&TOKEN).unwrap()
}

/// A fixed snapshot (a real request's, taken by the pipeline test) as the session's source.
impl SnapshotSource for Snapshot {
    fn snapshot(&self) -> Snapshot {
        self.clone()
    }
}

fn ns(i: u128) -> NamespaceId {
    NamespaceId::from_bytes(i.to_be_bytes()).unwrap()
}

fn rid() -> [u8; 16] {
    [0x41; 16]
}

/// A recorder with namespace A's two served GETs and one denied PUT, and namespace B's one HEAD.
fn recorded() -> S3RequestMetrics {
    let m = S3RequestMetrics::new();
    let ms = Duration::from_millis(2);
    m.record(Some(ns(1)), Some(S3OperationId::GetObject), Outcome::Ok, ms);
    m.record(Some(ns(1)), Some(S3OperationId::GetObject), Outcome::Ok, ms);
    m.record(
        Some(ns(1)),
        Some(S3OperationId::PutObject),
        Outcome::Denied,
        ms,
    );
    m.record(
        Some(ns(2)),
        Some(S3OperationId::HeadBucket),
        Outcome::Ok,
        ms,
    );
    m
}

/// The agent's session over an in-process lb session: each packet the agent sends is the lb's input, each answer the
/// agent's next receive; a close ends the stream.
pub(crate) struct Bridge<'a, S: SnapshotSource> {
    lb: Session<'a, S>,
    out: VecDeque<Vec<u8>>,
    closed: Option<&'static str>,
}

impl<'a, S: SnapshotSource> Bridge<'a, S> {
    pub(crate) fn new(launch: &'a SccLaunch, source: &'a S) -> Self {
        Self {
            lb: Session::new(launch, source),
            out: VecDeque::new(),
            closed: None,
        }
    }
}

impl<S: SnapshotSource> SccTransport for Bridge<'_, S> {
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.closed.is_some() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        match self.lb.on_packet(packet) {
            Next::Answer(v) => {
                for b in v {
                    self.out.push_back(scc::encode_packet(b).unwrap());
                }
            }
            Next::Close(why) => self.closed = Some(why),
        }
        Ok(())
    }

    fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.out.pop_front())
    }
}

fn packet(b: ScBody) -> Vec<u8> {
    encode_packet(b).unwrap()
}

fn query(part: u32, snapshot_id: u64) -> Vec<u8> {
    packet(ScBody::NamespaceMetricsQuery(NamespaceMetricsQuery {
        request_id: rid().to_vec(),
        part,
        snapshot_id,
    }))
}

fn hello() -> Vec<u8> {
    packet(ScBody::Hello(Hello::current()))
}

/// The HelloAck names role lb, this pid, the launch's token and only `ns-metrics.v1`.
#[test]
fn hello_ack_offers_ns_metrics() {
    let (l, m) = (launch(), recorded());
    let mut s = Session::new(&l, &m);
    let Next::Answer(out) = s.on_packet(&hello()) else {
        panic!("Hello closed the session")
    };
    let [ScBody::HelloAck(a)] = out.as_slice() else {
        panic!("{out:?}")
    };
    assert_eq!(a.role, Role::Lb as i32);
    assert_eq!(a.pid, std::process::id());
    assert_eq!(a.instance_token, TOKEN.to_vec());
    assert_eq!(a.capabilities, vec![CAP_NS_METRICS_V1.to_owned()]);
    // the agent's own check accepts it as the lb launched with this token and lets it be queried
    let checked = scc::check_hello_ack(&token(), Role::Lb, a).unwrap();
    assert!(scc::may_query_ns_metrics(&checked));
}

/// DENY: a query before Hello, a second Hello, a message the lb does not accept and an undecodable packet close the
/// session unanswered.
#[test]
fn session_order_is_enforced() {
    let (l, m) = (launch(), recorded());
    assert!(matches!(
        Session::new(&l, &m).on_packet(&query(0, 0)),
        Next::Close(_)
    ));
    let mut s = Session::new(&l, &m);
    assert!(matches!(s.on_packet(&hello()), Next::Answer(_)));
    assert!(matches!(s.on_packet(&hello()), Next::Close(_)));
    let mut s = Session::new(&l, &m);
    assert!(matches!(s.on_packet(&hello()), Next::Answer(_)));
    let other = packet(ScBody::KmsAdmin(scc::KmsAdmin { request: vec![1] }));
    assert!(matches!(s.on_packet(&other), Next::Close(_)));
    let mut s = Session::new(&l, &m);
    assert!(matches!(s.on_packet(&hello()), Next::Answer(_)));
    assert!(matches!(s.on_packet(&[0xff, 0xff]), Next::Close(_)));
}

/// A recorder whose eight namespaces each hold every (op, outcome) series: enough for several reports.
fn big() -> S3RequestMetrics {
    let m = S3RequestMetrics::new();
    let ms = Duration::from_millis(1);
    let ops: Vec<S3OperationId> = (0..1024).filter_map(S3OperationId::from_code).collect();
    for i in 1..=8 {
        for op in &ops {
            for outcome in [
                Outcome::Ok,
                Outcome::Denied,
                Outcome::Failed,
                Outcome::Cancelled,
            ] {
                m.record(Some(ns(i)), Some(*op), outcome, ms);
            }
        }
    }
    m
}

/// DENY: a later part out of order, of another snapshot, without a held snapshot, part 0 naming a snapshot, and a
/// malformed request ID close the session.
#[test]
fn a_query_off_the_held_snapshot_closes_the_session() {
    let (l, m) = (launch(), big());
    let opened = || {
        let mut s = Session::new(&l, &m);
        assert!(matches!(s.on_packet(&hello()), Next::Answer(_)));
        s
    };
    let first = |s: &mut Session<'_, S3RequestMetrics>| -> NamespaceMetricsReport {
        let Next::Answer(out) = s.on_packet(&query(0, 0)) else {
            panic!("part 0 closed")
        };
        let [ScBody::NamespaceMetricsReport(r)] = out.as_slice() else {
            panic!("{out:?}")
        };
        r.clone()
    };
    let mut s = opened();
    let r = first(&mut s);
    assert!(!r.last, "harness: more than one part");
    assert_ne!(r.snapshot_id, 0);
    assert_eq!(r.request_id, rid().to_vec());
    assert!(matches!(
        s.on_packet(&query(2, r.snapshot_id)),
        Next::Close(_)
    ));
    let mut s = opened();
    let r = first(&mut s);
    assert!(matches!(
        s.on_packet(&query(1, r.snapshot_id + 1)),
        Next::Close(_)
    ));
    let mut s = opened();
    let _ = first(&mut s);
    assert!(matches!(s.on_packet(&query(1, 0)), Next::Close(_)));
    assert!(matches!(opened().on_packet(&query(1, 1)), Next::Close(_)));
    assert!(matches!(opened().on_packet(&query(0, 1)), Next::Close(_)));
    let mut s = opened();
    let zero = packet(ScBody::NamespaceMetricsQuery(NamespaceMetricsQuery {
        request_id: vec![0; 16],
        part: 0,
        snapshot_id: 0,
    }));
    assert!(matches!(s.on_packet(&zero), Next::Close(_)));
    // ALLOW: the next part of the held snapshot
    let mut s = opened();
    let r = first(&mut s);
    assert!(matches!(
        s.on_packet(&query(1, r.snapshot_id)),
        Next::Answer(_)
    ));
}

/// ALLOW: the agent's session code pulls the whole snapshot from the lb's session (several parts), and namespace A
/// renders with A's counts and no namespace B series; B's families are refused under A's scope.
#[test]
fn a_good_session_returns_the_namespace_families() {
    let (l, m) = (launch(), recorded());
    let mut bridge = Bridge::new(&l, &m);
    let mut s = SccSession::open(&mut bridge, &token(), Role::Lb).unwrap();
    let snap = s.namespace_metrics(rid()).unwrap();
    assert_eq!(snap.epoch, m.snapshot().epoch);
    let (a, b) = (&snap.namespaces[&ns(1)], &snap.namespaces[&ns(2)]);
    let scope_a = ExportScope::Namespace(ns(1).to_text());
    let text = render(&scope_a, a).unwrap();
    assert!(
        text.contains(
            "nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 2\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "nvstx_s3_request_duration_seconds_count{op=\"PutObject\",outcome=\"denied\"} 1\n"
        ),
        "{text}"
    );
    assert!(!text.contains("HeadBucket"), "{text}");
    assert_eq!(
        render(&scope_a, b),
        Err(RenderError::ForeignScope {
            metric: metrics::S3_REQUEST_DURATION_SECONDS.name
        })
    );
    // a second pull on the same session is a new snapshot
    let again = s.namespace_metrics([0x42; 16]).unwrap();
    assert_ne!(again.snapshot_id, snap.snapshot_id);
    // several parts: the big recorder's snapshot crosses whole
    let m = big();
    let mut bridge = Bridge::new(&l, &m);
    let mut s = SccSession::open(&mut bridge, &token(), Role::Lb).unwrap();
    let snap = s.namespace_metrics(rid()).unwrap();
    let want = m.snapshot();
    assert_eq!(snap.namespaces.len(), want.namespaces.len());
    for n in &want.namespaces {
        assert_eq!(snap.namespaces[&n.namespace], n.families);
    }
}

/// ALLOW (XO MAJOR, #2669 review M1; ruling R22): a recorder holding 1025 namespaces, past the telemetry channel's
/// 1,024 families, each with one request recorded directly into the recorder (not served through the pipeline), crosses
/// the lb's SCC session to the agent's session code whole: 1025 namespaces, and the highest one renders its `_count` 1.
#[test]
fn s422_slice2_namespace_1025_is_served_not_cut() {
    let m = S3RequestMetrics::new();
    for i in 1..=1025 {
        m.record(
            Some(ns(i)),
            Some(S3OperationId::GetObject),
            Outcome::Ok,
            Duration::from_millis(1),
        );
    }
    assert_eq!(m.snapshot().namespaces.len(), 1025, "harness");
    let l = launch();
    let mut bridge = Bridge::new(&l, &m);
    let mut s = SccSession::open(&mut bridge, &token(), Role::Lb).unwrap();
    let snap = s.namespace_metrics(rid()).unwrap();
    assert_eq!(snap.namespaces.len(), 1025);
    let top = ns(1025);
    let text = render(
        &ExportScope::Namespace(top.to_text()),
        &snap.namespaces[&top],
    )
    .unwrap();
    assert!(
        text.contains(
            "nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 1\n"
        ),
        "{text}"
    );
}

/// XO ruling on #2692 review L4: past the recorder's total series cap, a namespace it could not admit is absent from
/// the snapshot, and the report the agent assembles carries the recorder's `series_dropped`, which the agent's store
/// shows as "not recorded (recorder cap)".
#[test]
fn s422_slice2_past_the_recorder_cap_the_report_says_so() {
    let m = S3RequestMetrics::with_series_cap(1);
    let ms = Duration::from_millis(1);
    m.record(Some(ns(1)), Some(S3OperationId::GetObject), Outcome::Ok, ms);
    m.record(Some(ns(2)), Some(S3OperationId::GetObject), Outcome::Ok, ms);
    assert_eq!(
        m.series_dropped(),
        1,
        "harness: namespace 2 is past the cap"
    );
    let l = launch();
    let mut bridge = Bridge::new(&l, &m);
    let mut s = SccSession::open(&mut bridge, &token(), Role::Lb).unwrap();
    let snap = s.namespace_metrics(rid()).unwrap();
    assert_eq!(snap.series_dropped, 1);
    assert!(snap.namespaces.contains_key(&ns(1)));
    assert!(!snap.namespaces.contains_key(&ns(2)));
}

/// XO ruling on #2692 review M2: past the recorder's namespace limit, the namespace it could not hold is absent from the
/// snapshot, and the report the agent assembles carries the recorder's `unrecorded`, which the agent's store shows as
/// "not recorded" rather than "no data".
#[test]
fn s422_slice2_past_the_namespace_limit_the_report_says_so() {
    use crate::pipeline::s3_metrics::MAX_NAMESPACES;
    let m = S3RequestMetrics::new();
    let ms = Duration::from_millis(1);
    let over = MAX_NAMESPACES as u128 + 1;
    for i in 1..=over {
        m.record(Some(ns(i)), Some(S3OperationId::GetObject), Outcome::Ok, ms);
    }
    assert_eq!(
        m.unrecorded(),
        1,
        "harness: the last namespace is past the limit"
    );
    let l = launch();
    let mut bridge = Bridge::new(&l, &m);
    let mut s = SccSession::open(&mut bridge, &token(), Role::Lb).unwrap();
    let snap = s.namespace_metrics(rid()).unwrap();
    assert_eq!(snap.unrecorded, 1);
    assert_eq!(snap.namespaces.len(), MAX_NAMESPACES);
    assert!(!snap.namespaces.contains_key(&ns(over)));
}

/// DENY: an agent holding another launch's token does not manage this lb: the session never opens and no query is
/// answered.
#[test]
fn a_stale_token_is_not_managed() {
    let (l, m) = (launch(), recorded());
    let mut bridge = Bridge::new(&l, &m);
    let stale = InstanceToken::from_wire(&[8; 32]).unwrap();
    assert_eq!(
        SccSession::open(&mut bridge, &stale, Role::Lb).map(|_| ()),
        Err(ProductDispatchError::Refused(SccRefusal::TokenMismatch))
    );
    assert!(bridge.out.is_empty());
    // the role launched on this socket is the lb: an agent expecting another role behind it refuses the ack
    let mut bridge = Bridge::new(&l, &m);
    assert_eq!(
        SccSession::open(&mut bridge, &token(), Role::Storage).map(|_| ()),
        Err(ProductDispatchError::Refused(SccRefusal::RoleMismatch))
    );
    // an all-zero request ID is never sent
    let mut bridge = Bridge::new(&l, &m);
    let mut s = SccSession::open(&mut bridge, &token(), Role::Lb).unwrap();
    assert_eq!(s.namespace_metrics([0; 16]), Err(NsMetricsError::Malformed));
}

static N: AtomicU32 = AtomicU32::new(0);

struct TmpDir(PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A runtime directory with `supervisor/lb/` as the release lays it (modes only; the group is the test's own).
fn runtime() -> TmpDir {
    let d = std::env::temp_dir().join(format!(
        "nvstx-lb-scc-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (sub, mode) in [("supervisor", 0o755), ("supervisor/lb", 0o750)] {
        std::fs::create_dir(d.join(sub)).unwrap();
        std::fs::set_permissions(d.join(sub), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    TmpDir(d)
}

/// The agent's transport over a dialled connection.
struct Dialled(UnixSeqpacketConn);

impl SccTransport for Dialled {
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.0.send(packet)
    }

    fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; MAX_PACKET_BYTES];
        let n = self.0.recv(&mut buf)?;
        buf.truncate(n);
        Ok((n > 0).then_some(buf))
    }
}

/// The endpoint bound under a scratch runtime directory for agent uid `agent_uid`, accepting on its own thread.
fn serve(agent_uid: u32) -> (TmpDir, PathBuf) {
    let rt = runtime();
    let gid = std::fs::metadata(&rt.0).unwrap().gid();
    let ep = Arc::new(bind(&rt.0, agent_uid, gid, launch()).unwrap());
    let path = rt.0.join("supervisor/lb/supervisor.sock");
    assert_eq!(ep.listener.path(), path.as_path());
    let m = Arc::new(recorded());
    std::thread::spawn(move || accept_loop(&ep, &m));
    (rt, path)
}

/// Over the real socket. ALLOW: the agent's uid gets the whole pull. DENY: any other peer uid is closed before any
/// byte is read: its Hello gets no HelloAck.
#[test]
fn the_peer_uid_is_checked_on_the_real_socket() {
    let me = proc_ids::current().unwrap().euid;
    let (_rt, path) = serve(me);
    let c = nv_stx_net::bind::connect_unix_seqpacket(&path, Duration::from_secs(4)).unwrap();
    let mut s = SccSession::open(Dialled(c), &token(), Role::Lb).unwrap();
    let snap = s.namespace_metrics(rid()).unwrap();
    assert_eq!(snap.namespaces.len(), 2);

    let (_rt, path) = serve(me.wrapping_add(1));
    let c = nv_stx_net::bind::connect_unix_seqpacket(&path, Duration::from_secs(4)).unwrap();
    let mut t = Dialled(c);
    let _ = t.send(&hello());
    assert!(
        matches!(t.recv(), Ok(None) | Err(_)),
        "a refused peer got an answer"
    );
    assert!(matches!(
        SccSession::open(t, &token(), Role::Lb).map(|_| ()),
        Err(ProductDispatchError::Unavailable)
    ));
}
