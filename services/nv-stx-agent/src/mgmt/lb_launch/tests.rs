//! The lb launch token (S4.22 task 2 slice 1b-2; SEAM-19 §3.6, §3.7, §3.11 step 8, CT-DEP-54; ruling R14): the agent's
//! production-wired `SupervisorLbScc` (`SupervisorLbScc::new`, which dials the real supervisor socket) holds the token
//! the lb launch drew, or the token of the agent's copy a running lb proved, and only an lb whose `HelloAck` returns it
//! is queried for namespace metrics.
//!
//! Hermetic, on `storage_launch`'s doubles (#2659: in-memory host journal, a stub helper queue that records every
//! request, a stub systemd, the agent's launch copies written and read back independently), plus an lb stand-in on a
//! real `SOCK_SEQPACKET` supervisor socket (SEAM-12 0x0005, `supervisor/lb/supervisor.sock`) that answers `HelloAck`
//! as the lb role with a token the test chose and `ns-metrics.v1`, and each `NamespaceMetricsQuery` with reports
//! packed by the lb's own packer (`nv_stx_mgmt_api::scc::pack_reports`). The agent crate cannot link the lb's SCC
//! server (`services/nv-stx-lb/src/scc.rs`, a binary crate), so the stand-in speaks the SEAM-17 codec in its place.
//! Oracles independent of the code under test: the requests the stub received, the packets the stand-in decoded, the
//! copy's bytes read from disk, and the namespace exposition rendered from the stand-in's families.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nv_stx_mgmt_api::scc::{
    self, CAP_NS_METRICS_V1, HelloAck, NamespaceMetricsReport, Role, ScBody, decode_packet,
    encode_packet, pack_reports,
};
use nv_stx_net::bind::{BindPlan, UnixSeqpacketConn, UnixSeqpacketListener, bind_unix_seqpacket};
use nv_stx_telemetry::export::prometheus::{ExportScope, Family, Sample, Value};
use nv_stx_telemetry::metric::metrics;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::NamespaceId;
use nv_stx_types::topology::ServiceRole;

use super::*;
use crate::mgmt::ns_metrics::{NamespaceMetricStore, NsMetricsSource};
use crate::mgmt::storage_launch::tests::{
    A, BOUND, FILLER, MemJournal, StubHelper, StubRelease, StubUnits, TmpDir, captured, copies,
    copies_dir, read_copy, tmp, wire, write_copy,
};

/// One lb card: its runtime directory, the stub helper, the stub systemd, the production-wired lb SCC and the
/// launcher.
struct Card {
    rt: TmpDir,
    helper: Arc<StubHelper>,
    units: Arc<StubUnits>,
    scc: Arc<SupervisorLbScc>,
    launcher: LbLauncher,
}

fn card(admitted: Result<ArtifactDigest, String>) -> Card {
    let rt = tmp();
    let mut j = MemJournal(Vec::new());
    j.append_batch(&[(FILLER, 1, vec![0xf0])]).unwrap();
    let journal: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(j));
    let helper = Arc::new(StubHelper::default());
    let units = Arc::new(StubUnits(Mutex::new(Some(false))));
    // the production constructor: the socket path lifecycle::serve passes, under this card's runtime directory
    let scc = Arc::new(SupervisorLbScc::new(
        rt.0.join("supervisor/lb/supervisor.sock"),
    ));
    let launcher = LbLauncher {
        scc: Arc::clone(&scc),
        journal,
        helper: helper.clone(),
        release: Arc::new(StubRelease(admitted)),
        units: units.clone(),
        copies: copies(&rt.0),
        node: NodeId::from_bytes([0x4e; 16]).unwrap(),
        epoch: Arc::new(|| DevelopmentEpoch::new(1)),
    };
    Card {
        rt,
        helper,
        units,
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

    fn active(&self, active: Option<bool>) {
        *self.units.0.lock().unwrap() = active;
    }

    /// The namespace metric store over this card's lb SCC, as `lifecycle::serve` builds it (no cache: every read
    /// fetches).
    fn store(&self) -> NamespaceMetricStore {
        NamespaceMetricStore::with_cache(
            Arc::clone(&self.scc) as Arc<dyn NsMetricsSource>,
            Duration::ZERO,
        )
    }
}

/// The `UnitControl` ops the helper was asked for on nv-stx-lb.service.
fn unit_ops(reqs: &[HelperRequest]) -> Vec<UnitOp> {
    reqs.iter()
        .filter_map(|r| match &r.action {
            HelperAction::UnitControl { unit, op, .. } if unit.as_str() == LB_UNIT => Some(*op),
            _ => None,
        })
        .collect()
}

/// The launch request `req` carried: an `op` of `nv-stx-lb.service` expecting `A`, and its token as 64 lowercase hex
/// (checked independently of the token type's own parser).
fn launch_token(req: &HelperRequest, want: UnitOp) -> String {
    let HelperAction::UnitControl {
        unit,
        op,
        expected_release,
        instance_token: Some(t),
    } = &req.action
    else {
        panic!("not an lb launch: {req:?}");
    };
    assert_eq!(unit.as_str(), "nv-stx-lb.service");
    assert_eq!(*op, want);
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

fn ns(i: u128) -> NamespaceId {
    NamespaceId::from_bytes(i.to_be_bytes()).unwrap()
}

/// The stand-in lb's recorder: namespace 1 served `gets` GETs.
fn reports(gets: u64) -> Vec<NamespaceMetricsReport> {
    let id = ns(1);
    let mut buckets = vec![0; metrics::S3_REQUEST_DURATION_SECONDS.buckets.len()];
    buckets[4] = gets;
    let family = Family {
        desc: &metrics::S3_REQUEST_DURATION_SECONDS,
        samples: vec![Sample {
            scope: ExportScope::Namespace(id.to_text()),
            labels: vec![("op", "GetObject".to_owned()), ("outcome", "ok".to_owned())],
            value: Value::Histogram {
                buckets,
                sum: 0.002 * gets as f64,
            },
        }],
    };
    pack_reports(5, 5, 0, &[(id, vec![family])]).parts
}

/// The lb stand-in's listener on the real supervisor socket under `rt` (nonblocking: every wait below is bounded).
fn listen(rt: &Path) -> UnixSeqpacketListener {
    for (d, mode) in [("supervisor", 0o755), ("supervisor/lb", 0o750)] {
        let _ = std::fs::create_dir(rt.join(d));
        std::fs::set_permissions(rt.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let _ = std::fs::remove_file(rt.join("supervisor/lb/supervisor.sock"));
    let spec = nv_stx_net::registry::listener_by_name("svc.supervisor").unwrap();
    let gid = std::fs::metadata(rt).unwrap().gid();
    let l = bind_unix_seqpacket(
        spec,
        &BindPlan::Unix {
            path: "supervisor/<role>/supervisor.sock",
        },
        rt,
        Some(gid),
        ServiceRole::Lb,
    )
    .unwrap();
    rustix::io::ioctl_fionbio(l.listener(), true).unwrap();
    l
}

/// Whether a connection is pending on `l` (nonblocking accept): the agent dialled.
fn dialled(l: &UnixSeqpacketListener) -> bool {
    l.accept().is_ok()
}

/// The stand-in serves `conns` connections in turn, answering `HelloAck` with `token` and each query with `parts`;
/// each connection ends when the agent closes it (or at [`BOUND`]). Returns the listener and every connection's
/// packets, decoded.
fn serve(
    l: UnixSeqpacketListener,
    token: Vec<u8>,
    conns: usize,
) -> JoinHandle<(UnixSeqpacketListener, Vec<Vec<ScBody>>)> {
    std::thread::spawn(move || {
        let parts = reports(3);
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
            all.push(session(&c, &token, &parts, deadline));
        }
        (l, all)
    })
}

fn session(
    c: &UnixSeqpacketConn,
    token: &[u8],
    parts: &[NamespaceMetricsReport],
    deadline: Instant,
) -> Vec<ScBody> {
    let mut seen = Vec::new();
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
        let reply = match &body {
            ScBody::Hello(_) => Some(ScBody::HelloAck(HelloAck {
                protocol_major: 1,
                protocol_minor: 0,
                role: i32::from(Role::Lb),
                pid: 4244,
                instance_token: token.to_vec(),
                loaded_artifact_digest: vec![0xa1; 32],
                release_version: "0.1.0".into(),
                capabilities: vec![CAP_NS_METRICS_V1.to_owned()],
            })),
            ScBody::NamespaceMetricsQuery(q) => parts.get(q.part as usize).map(|p| {
                let mut r = p.clone();
                r.request_id.clone_from(&q.request_id);
                ScBody::NamespaceMetricsReport(r)
            }),
            _ => None,
        };
        seen.push(body);
        if let Some(r) = reply {
            c.send(&encode_packet(r).unwrap()).unwrap();
        }
    }
    seen
}

/// Only `Hello` reached the stand-in on `conn`: nothing was queried.
fn hello_only(conn: &[ScBody]) {
    assert_eq!(conn.len(), 1, "{conn:?}");
    assert!(matches!(conn[0], ScBody::Hello(_)), "{conn:?}");
}

/// The namespace 1 GET count line the stand-in's families render to.
const GETS: &str = "nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 3\n";

// ---------------------------------------------------------------------------------------------------------------
// An agent restart adopts the running lb it launched (SEAM-19 §3.11 step 8; XO 16 Nov: never restart a running lb)

/// ALLOW (SEAM-19 §3.11 step 8; XO ruling of 16 November 2026: an agent restart never restarts a running lb): the
/// agent restarts while nv-stx-lb runs the admitted release A under the previous agent run's launch token T, whose copy
/// that run left. systemd reports the unit active and the running lb's `HelloAck` returns T, so the lb is adopted: no
/// `UnitControl` start or restart is queued (nothing at all), T is held, the copy stands, and the namespace metric
/// store fetches namespace 1's families from the lb answering T. T is in no log.
#[test]
fn adopt_lb_agent_restart_adopts_the_running_lb_without_a_restart() {
    let c = card(Ok(A));
    c.active(Some(true));
    let t = InstanceToken::generate().unwrap();
    write_copy(&c.rt.0, "lb", t.wire_bytes(), A, 0o600);
    let s = serve(listen(&c.rt.0), t.wire_bytes().to_vec(), 2);
    let (out, logs) = captured(|| c.launcher.start());
    assert_eq!(out, AtStart::Launch(Launched::Adopted));
    let reqs = c.requests();
    assert!(
        reqs.is_empty(),
        "an agent restart queued {reqs:?} for the running nv-stx-lb (SEAM-19 §3.11 step 8: must not restart running \
         roles)"
    );
    assert!(
        c.scc.holds_launch(),
        "the adopted launch's token is not held"
    );
    assert!(!logs.contains(&t.env_value()), "the token reached a log");
    assert!(logs.contains("adopted"), "{logs}");
    let mut want = t.wire_bytes().to_vec();
    want.extend_from_slice(&A.0);
    assert_eq!(read_copy(&c.rt.0, "lb"), want);
    // the held token is the copy's: the store reads the lb answering T
    let rendered = c.store().render(&ns(1)).unwrap();
    assert!(rendered.contains(GETS), "{rendered}");
    drop(c);
    let (_, conns) = s.join().unwrap();
    assert_eq!(conns.len(), 2, "{conns:?}");
    // the adoption's proof was one Hello; the query came on the store's own session
    hello_only(&conns[0]);
    assert!(
        conns[1]
            .iter()
            .any(|b| matches!(b, ScBody::NamespaceMetricsQuery(_))),
        "{:?}",
        conns[1]
    );
}

/// DENY: a copy that does not prove the running lb is the agent's launch is never adopted; the lb is launched with a
/// fresh token (neither the copy's nor the running lb's): the running lb's `HelloAck` returns another token T2
/// (restart); no lb answers `Hello` (restart); the copy names another release than the admitted one (restart); systemd
/// reports the unit inactive (start).
#[test]
fn adopt_lb_deny_mismatched_copy_launches_with_a_fresh_token() {
    const B: ArtifactDigest = ArtifactDigest([0xb2; 32]);
    let t = InstanceToken::generate().unwrap();
    let t2 = InstanceToken::generate().unwrap();
    for (case, release, answer, active, op) in [
        (
            "HelloAck T2",
            A,
            Some(t2.wire_bytes().to_vec()),
            Some(true),
            UnitOp::Restart,
        ),
        ("no Hello answer", A, None, Some(true), UnitOp::Restart),
        ("copy of release B", B, None, Some(true), UnitOp::Restart),
        ("unit inactive", A, None, Some(false), UnitOp::Start),
    ] {
        let c = card(Ok(A));
        c.active(active);
        write_copy(&c.rt.0, "lb", t.wire_bytes(), release, 0o600);
        let s = answer.map(|tok| serve(listen(&c.rt.0), tok, 1));
        assert_eq!(
            c.launcher.start(),
            AtStart::Launch(Launched::Held),
            "{case}"
        );
        let reqs = c.requests();
        assert_eq!(unit_ops(&reqs), [op], "{case}");
        let fresh = launch_token(&reqs[0], op);
        assert_ne!(fresh, t.env_value(), "{case}: the copy's token was reused");
        assert_ne!(
            fresh,
            t2.env_value(),
            "{case}: the running lb's token was reused"
        );
        // the copy now names the fresh launch
        let mut want = wire(&fresh);
        want.extend_from_slice(&A.0);
        assert_eq!(read_copy(&c.rt.0, "lb"), want, "{case}");
        let l = match s {
            Some(s) => {
                // the refused lb got Hello only
                let (l, conns) = s.join().unwrap();
                assert_eq!(conns.len(), 1, "{case}: {conns:?}");
                hello_only(&conns[0]);
                l
            }
            None => listen(&c.rt.0),
        };
        // the lb answering the fresh token is queried
        let s = serve(l, wire(&fresh), 1);
        assert!(c.store().render(&ns(1)).unwrap().contains(GETS), "{case}");
        drop(c);
        s.join().unwrap();
    }
}

/// DENY (the SEAM-19 co-owner's addendum (1), as storage's): a copy that is missing, not mode 0600, unreadable, not the
/// agent's or a symlink counts as a mismatch even though the running lb answers its token T and the unit is active:
/// the lb is restarted with a fresh token and never adopted, and the lb still answering T is not queried (Hello only).
#[test]
fn adopt_lb_deny_untrusted_copy_launches_with_a_fresh_token() {
    let t = InstanceToken::generate().unwrap();
    let me = nv_stx_net::proc_ids::current().unwrap();
    let other = nv_stx_net::proc_ids::ProcessIds {
        euid: me.euid.wrapping_add(1),
        overflow: me.overflow,
    };
    // (case, the copy's file mode, None: no copy at all, the uid the agent trusts, the copy a symlink to a good file)
    for (case, mode, uid, symlink) in [
        ("missing", None, me, false),
        ("mode 0640", Some(0o640), me, false),
        ("mode 0400", Some(0o400), me, false),
        ("unreadable (mode 0000)", Some(0o000), me, false),
        (
            "owned by another uid than the agent's",
            Some(0o600),
            other,
            false,
        ),
        ("a symlink to a good copy", Some(0o600), me, true),
    ] {
        let mut c = card(Ok(A));
        c.active(Some(true));
        if let Some(mode) = mode {
            write_copy(&c.rt.0, "lb", t.wire_bytes(), A, mode);
        }
        if symlink {
            let dir = copies_dir(&c.rt.0);
            std::fs::rename(dir.join("lb.token"), dir.join("good.copy")).unwrap();
            std::os::unix::fs::symlink("good.copy", dir.join("lb.token")).unwrap();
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
        let fresh = launch_token(&reqs[0], UnitOp::Restart);
        assert_ne!(fresh, t.env_value(), "{case}: the copy's token was reused");
        // the lb answering the copy's token is not queried
        assert_eq!(c.store().render(&ns(1)), None, "{case}");
        drop(c);
        let (_, conns) = s.join().unwrap();
        assert_eq!(conns.len(), 1, "{case}: {conns:?}");
        hello_only(&conns[0]);
    }
}

/// First launch: with no copy, the agent's start starts nv-stx-lb with a fresh token when systemd reports the unit
/// inactive, and restarts it when systemd reports it active or cannot say (no copy proves the running process is this
/// agent's launch: the one-time restart of the first agent start after this lands); it holds the token and leaves its
/// copy. End to end in-process: the namespace metric store then fetches namespace 1 from the lb answering the token
/// the launch sent; the token is in no log.
#[test]
fn lb_token_allow_first_launch_holds_the_token_and_the_store_fetches() {
    for (active, op) in [
        (Some(false), UnitOp::Start),
        (Some(true), UnitOp::Restart),
        (None, UnitOp::Restart),
    ] {
        let c = card(Ok(A));
        c.active(active);
        let (out, logs) = captured(|| c.launcher.start());
        assert_eq!(out, AtStart::Launch(Launched::Held), "{active:?}");
        let reqs = c.requests();
        assert_eq!(reqs.len(), 1, "{reqs:?}");
        assert_eq!(reqs[0].journal_seq, 1);
        let t = launch_token(&reqs[0], op);
        assert!(c.scc.holds_launch());
        assert!(logs.contains("lb launch"), "{logs}");
        assert!(!logs.contains(&t), "the token reached a log");
        let mut want = wire(&t);
        want.extend_from_slice(&A.0);
        assert_eq!(read_copy(&c.rt.0, "lb"), want, "{active:?}");
        let s = serve(listen(&c.rt.0), wire(&t), 1);
        let store = c.store();
        let families = store.fetch(&ns(1)).unwrap();
        assert_eq!(families.len(), 1);
        assert_eq!(store.epoch(), Some(5));
        assert!(store.render(&ns(1)).unwrap().contains(GETS));
        // a namespace the lb holds no series of is absent
        assert_eq!(store.render(&ns(2)), None);
        drop(store);
        drop(c);
        let (_, conns) = s.join().unwrap();
        assert_eq!(conns.len(), 1, "{conns:?}");
        assert!(matches!(conns[0][0], ScBody::Hello(_)));
    }
}

/// DENY: before any launch ran the lb SCC dials nothing and the store is empty: with no admitted lb release (nothing
/// queued), after a launch the helper refused or answered nothing for (no token held, no copy left), and with no
/// committed journal record (nothing queued).
#[test]
fn lb_token_deny_no_launch_holds_nothing_and_dials_nothing() {
    // no admitted release: nothing launched, nothing queued
    let c = card(Err("roles/lb/active: No such file or directory".into()));
    let l = listen(&c.rt.0);
    assert!(matches!(c.launcher.start(), AtStart::NotAdmitted(_)));
    assert!(c.requests().is_empty());
    assert!(!c.scc.holds_launch());
    assert_eq!(c.store().render(&ns(1)), None);
    assert!(!dialled(&l), "the lb SCC dialled without a launch");
    // the helper refused, or answered nothing: no token held, and one held before is released
    let c = card(Ok(A));
    let l = listen(&c.rt.0);
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    for answer in [
        Answered::Refused(
            Some("DEP_HELPER_REFUSED".into()),
            "role lb has no admitted release".into(),
        ),
        Answered::NoResult("no result within the wait".into()),
    ] {
        c.answer(vec![answer]);
        assert!(matches!(c.launcher.launch(A), Launched::NotHeld(_)));
        assert!(!c.scc.holds_launch());
        assert_eq!(c.store().render(&ns(1)), None);
        assert!(!dialled(&l));
        assert!(!copies_dir(&c.rt.0).join("lb.token").exists());
    }
    // a journal with no committed record: nothing queued
    let c = card(Ok(A));
    let empty: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(MemJournal(Vec::new())));
    let launcher = LbLauncher {
        journal: empty,
        scc: Arc::clone(&c.scc),
        helper: c.helper.clone(),
        release: Arc::new(StubRelease(Ok(A))),
        units: c.units.clone(),
        copies: copies(&c.rt.0),
        node: NodeId::from_bytes([0x4e; 16]).unwrap(),
        epoch: Arc::new(|| DevelopmentEpoch::new(1)),
    };
    assert!(matches!(launcher.launch(A), Launched::NotHeld(_)));
    assert!(c.requests().is_empty());
    assert!(!c.scc.holds_launch());
}
