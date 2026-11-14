//! D36 D9-1b: the real `nv-stx-storage` binary (bed build) accepts one nvrpc/1 session on `storage/rpc.sock` from an
//! in-process initiator built from the same crates (plan §4; SEAM-08 §3.6 rules 8-15; SEAM-13 0.23 §3.15a
//! "Symmetric bed checks", INV-ID-57).
//!
//! PRESERVE: the handshake reaches Ready, a PING is answered, a REQUEST is answered `METHOD_UNSUPPORTED` (8), and
//! SIGTERM gives a GOAWAY and exit 0. DENY: each rule broken alone closes the session with one SESSION_ERROR naming its
//! status and SEAM-20 code, never Ready; each DENY run then completes a PRESERVE handshake against the same storage
//! process, so a refusal is never vacuous (the process is alive and serving). Startup: a bad own identity exits 78 with
//! no READY.
//!
//! Harness health: READY=1 is seen on the notify socket before any connection; a connection that never reaches storage
//! panics as NO DATA (never a DENY pass); after each run storage is still alive and stops with exit 0. In a user
//! namespace that does not map this uid, a bed storage refuses every private file by design (exit 78): the tests then
//! assert that refusal and run nothing else (reported on stderr).
#![cfg(all(target_os = "linux", feature = "bed-file-identity"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)] // an integration-test file; SEAM-01 §3.11

mod support;

use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nv_stx_errors::{err, id};
use nv_stx_identity::cert::bed_pki::{BedCa, LeafUsage};
use nv_stx_identity::peer_binding::SignerSide;
use nv_stx_rpc::features::Feature;
use nv_stx_rpc::frame::FrameType;
use nv_stx_rpc::proto;
use prost::Message;
use serde_json::{Map, Value, json};
use support::bed::{Bed, ROLE_LB, ROLE_STORAGE, StorageFiles, now, unmapped};
use support::lb::{Got, Initiator, Lb, ProofBinding};

const EXE: &str = env!("CARGO_BIN_EXE_nv-stx-storage");
const WAIT: Duration = Duration::from_secs(20);
/// SEAM-08 §6.1 statuses.
const FAILED: u32 = 23;
const PROTOCOL_VIOLATION: u32 = 21;
const DEADLINE_EXCEEDED: u32 = 9;
const REQUIRED_FEATURE_UNKNOWN: u32 = 7;
const METHOD_UNSUPPORTED: u32 = 8;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let d = PathBuf::from(format!("/tmp/nva-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("pool")).expect("harness: scratch");
    Scratch(d)
}

fn config(dir: &Path, identity: Value, topology: Value) -> PathBuf {
    let values = json!({
        "pools": [dir.join("pool").to_str().expect("utf-8")],
        "metadata": { "pd_endpoints": ["127.0.0.1:2379"] },
        "runtime_dir": dir.join("run").to_str().expect("utf-8"),
        "identity": identity,
        "topology": topology
    });
    let mut env = Map::new();
    env.insert("schema".into(), json!(nv_stx_config::effective::SCHEMA));
    env.insert("role".into(), json!("storage"));
    env.insert("generation".into(), json!("1"));
    env.insert("release".into(), json!("00".repeat(32)));
    env.insert("preset".into(), json!("storage-acceptor"));
    env.insert("provenance".into(), json!({}));
    env.insert("values".into(), values);
    let digest = nv_stx_config::effective::digest_of(&env).expect("digest");
    env.insert("digest".into(), json!(digest));
    let path = dir.join("storage.json");
    std::fs::write(
        &path,
        nv_stx_config::effective::canonical(&Value::Object(env)).expect("canonical"),
    )
    .expect("write config");
    path
}

/// The running binary, its notify socket, and a kill on drop.
struct Storage {
    child: Option<Child>,
    notify: UnixDatagram,
    rpc: PathBuf,
}

impl Drop for Storage {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Storage {
    fn spawn(dir: &Path, files: &StorageFiles) -> Self {
        let (identity, topology) = files.write(dir);
        let cfg = config(dir, identity, topology);
        let p = dir.join("notify.sock");
        let _ = std::fs::remove_file(&p);
        let notify = UnixDatagram::bind(&p).expect("harness: notify socket");
        notify
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("harness: timeout");
        let child = Command::new(EXE)
            .args(["--config", cfg.to_str().expect("utf-8")])
            .env("NOTIFY_SOCKET", &p)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("harness: spawn");
        Storage {
            child: Some(child),
            notify,
            rpc: dir.join("run/storage/rpc.sock"),
        }
    }

    /// Waits for a notify line equal to `want`; `Err(code)` when the child exits first.
    fn wait_for(&mut self, want: &str) -> Result<(), Option<i32>> {
        self.wait_bounded(want).unwrap_or_else(|| {
            panic!("harness: no {want} within {WAIT:?} from a running child (NO DATA)")
        })
    }

    /// [`Self::wait_for`], with `None` when the child neither sent `want` nor exited within [`WAIT`].
    fn wait_bounded(&mut self, want: &str) -> Option<Result<(), Option<i32>>> {
        let deadline = Instant::now() + WAIT;
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            if let Ok(n) = self.notify.recv(&mut buf)
                && String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .any(|l| l == want)
            {
                return Some(Ok(()));
            }
            if let Some(st) = self
                .child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten())
            {
                return Some(Err(st.code()));
            }
        }
        None
    }

    fn alive(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|c| c.try_wait().ok().flatten().is_none())
    }

    fn sigterm(&self) {
        let pid = self.child.as_ref().expect("running").id();
        let pid = rustix::process::Pid::from_raw(i32::try_from(pid).expect("pid")).expect("pid");
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).expect("SIGTERM");
    }

    fn exit_code(&mut self) -> Option<i32> {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(st) = self
                .child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten())
            {
                self.child = None;
                return st.code();
            }
            assert!(Instant::now() < deadline, "storage did not exit in time");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Starts storage on valid fixtures and runs `body`; then a PRESERVE handshake against the same process (the DENY was
/// not vacuous), SIGTERM and exit 0. In an unmapped user namespace it asserts the fail-closed start (78) instead.
fn with_storage(tag: &str, body: impl FnOnce(&Path, &Bed, &mut Storage)) {
    let s = scratch(tag);
    let bed = Bed::new();
    let files = StorageFiles::valid(&bed);
    let mut st = Storage::spawn(&s.0, &files);
    if unmapped() {
        assert_eq!(st.wait_for("READY=1"), Err(Some(78)));
        eprintln!(
            "{tag}: unmapped user namespace: the bed start is refused (78); the acceptor was not exercised"
        );
        return;
    }
    st.wait_for("READY=1")
        .expect("harness: READY=1 (NO DATA otherwise)");
    let rpc = st.rpc.clone();
    body(&rpc, &bed, &mut st);
    assert!(st.alive(), "storage died during the run");
    let lb = Lb::valid(&bed);
    let i = Initiator::ready(&rpc, &lb, &bed);
    drop(i);
    st.sigterm();
    assert_eq!(st.exit_code(), Some(0));
}

/// Runs a handshake for `lb` up to HELLO_FINISH (sent), then expects the refusal.
fn refused_at_finish(rpc: &Path, bed: &Bed, lb: &Lb) {
    let mut i = Initiator::connect(rpc);
    i.send_hello(lb);
    let acked = i.expect_ack(lb, bed);
    i.send_finish(lb, &acked);
    // a REQUEST pipelined behind HELLO_FINISH (SEAM-08 rule 15) is never answered when the proof fails (the send
    // itself may already meet the closed socket)
    let _ = i.conn.try_send(
        FrameType::Request,
        nv_stx_rpc::frame::END_STREAM,
        1,
        &proto::Envelope::default().encode_to_vec(),
    );
    i.conn
        .expect_session_error(FAILED, id::ID_KEY_POSSESSION_FAILED, Duration::from_secs(5));
}

/// Expects the HELLO itself to be refused with `status`/`code`, before any HELLO_ACK.
fn refused_at_hello(rpc: &Path, lb: &Lb, status: u32, code: nv_stx_errors::ErrorCode) {
    let i = Initiator::connect(rpc);
    i.send_hello(lb);
    i.conn
        .expect_session_error(status, code, Duration::from_secs(5));
}

#[test]
fn handshake_reaches_ready_ping_is_answered_and_sigterm_gives_goaway() {
    let s = scratch("ready");
    let bed = Bed::new();
    let files = StorageFiles::valid(&bed);
    let mut st = Storage::spawn(&s.0, &files);
    if unmapped() {
        assert_eq!(st.wait_for("READY=1"), Err(Some(78)));
        eprintln!("unmapped user namespace: the bed start is refused (78)");
        return;
    }
    st.wait_for("READY=1").expect("harness: READY=1");
    let lb = Lb::valid(&bed);
    // PRESERVE: HELLO -> HELLO_ACK (the lb's checks pass: chain, decision, role, admission_ref, acceptor proof) ->
    // HELLO_FINISH -> Ready (a PING is answered)
    let i = Initiator::ready(&st.rpc, &lb, &bed);
    i.conn.ping(42);
    // a REQUEST is answered METHOD_UNSUPPORTED with a SEAM-20 ErrorStatus, END_STREAM, never OK (plan §6)
    i.request(1);
    let f = i.conn.frame(Duration::from_secs(5));
    assert_eq!(f.header.frame_type(), FrameType::Response);
    assert_eq!(f.header.stream_id(), 1);
    assert!(f.header.end_stream());
    let r = proto::ResponseEnvelope::decode(f.body.as_slice()).expect("RESPONSE");
    assert_eq!(r.status, METHOD_UNSUPPORTED);
    assert_eq!(r.error.map(|e| e.code), Some(err::ERR_UNSUPPORTED.get()));
    // the session survives it
    i.conn.ping(43);
    // SIGTERM: GOAWAY (reason 1, drain) on the Ready session, then close, STOPPING=1 and exit 0
    st.sigterm();
    let g = i.conn.frame(Duration::from_secs(5));
    assert_eq!(g.header.frame_type(), FrameType::GoAway);
    let body = proto::GoAway::decode(g.body.as_slice()).expect("GOAWAY");
    assert_eq!(body.reason, 1);
    assert!(matches!(i.conn.recv(Duration::from_secs(5)), Got::Closed));
    st.wait_for("STOPPING=1").expect("STOPPING=1");
    assert_eq!(st.exit_code(), Some(0));
}

#[test]
fn an_initiator_proof_signed_as_acceptor_is_refused() {
    // DENY (B1): a valid key and transcript, but signed with the acceptor's side
    with_storage("b1", |rpc, bed, _| {
        let mut lb = Lb::valid(bed);
        lb.proof_side = SignerSide::Acceptor;
        refused_at_finish(rpc, bed, &lb);
    });
}

#[test]
fn a_proof_by_another_key_is_refused() {
    with_storage("otherkey", |rpc, bed, _| {
        let mut lb = Lb::valid(bed);
        lb.proof_key = bed.leaf("other", LeafUsage::Client).key_pkcs8_der.to_vec();
        refused_at_finish(rpc, bed, &lb);
    });
}

#[test]
fn an_lb_decision_for_another_spki_is_refused() {
    with_storage("spki", |rpc, bed, _| {
        // a valid Lb decision, bound to another leaf's key, presented with the lb's own chain
        let lb = Lb::valid(bed);
        let other = bed.leaf("other", LeafUsage::Client);
        let (decision, payload) = bed.decision(&other.cert_der, ROLE_LB, |_| {});
        let mut bad = Lb::from_parts(lb.leaf, decision, payload);
        bad.proof_key = other.key_pkcs8_der.to_vec();
        refused_at_hello(rpc, &bad, FAILED, id::ID_KEY_POSSESSION_FAILED);
    });
}

#[test]
fn an_expired_lb_decision_is_refused() {
    with_storage("expired", |rpc, bed, _| {
        let leaf = bed.leaf("lb", LeafUsage::Client);
        let (_, ms) = now();
        let (decision, payload) = bed.decision(&leaf.cert_der, ROLE_LB, |d| {
            d.common.issued_at_ms = ms - 7_200_000;
            d.common.not_after_ms = ms - 1_000;
        });
        let lb = Lb::from_parts(leaf, decision, payload);
        refused_at_hello(rpc, &lb, FAILED, id::ID_ADMISSION_EXPIRED);
    });
}

#[test]
fn an_lb_chain_from_another_ca_is_refused() {
    with_storage("otherca", |rpc, bed, _| {
        // a leaf from another CA, with a valid decision bound to it: only check 1 can refuse it
        let (s, _) = now();
        let other = BedCa::new("other-ca", s - 3600, s + 86_400).expect("CA");
        let leaf = other
            .issue_leaf("lb", LeafUsage::Client, s - 3600, s + 86_400)
            .expect("leaf");
        let lb = Lb::with_leaf(bed, leaf, ROLE_LB);
        refused_at_hello(rpc, &lb, FAILED, id::ID_CERT_CHAIN_INVALID);
    });
}

#[test]
fn a_server_only_lb_leaf_is_refused() {
    with_storage("eku", |rpc, bed, _| {
        // the initiator's leaf needs clientAuth (§3.15a check 1)
        let lb = Lb::with_leaf(bed, bed.leaf("lb", LeafUsage::Server), ROLE_LB);
        refused_at_hello(rpc, &lb, FAILED, id::ID_CERT_CHAIN_INVALID);
    });
}

#[test]
fn a_storage_decision_under_role_lb_is_refused() {
    with_storage("role", |rpc, bed, _| {
        // a valid Storage decision with its own key (and a leaf that passes check 1), presented under HELLO role Lb
        let lb = Lb::with_leaf(bed, bed.leaf("storage-2", LeafUsage::Both), ROLE_STORAGE);
        refused_at_hello(rpc, &lb, FAILED, id::ID_ROLE_MISMATCH);
    });
}

#[test]
fn an_lb_decision_under_hello_role_storage_is_refused() {
    // DENY: the HELLO-role half of check 3. A valid Lb decision with its own clientAuth leaf (checks 1 and 2 pass),
    // presented under HELLO role Storage. The admission_ref role is Storage too, so nv-stx-rpc's structural
    // AdmissionRoleMismatch does not fire, and the Storage/Storage pairing is allowed by negotiation: only the
    // acceptor's `vh.role != Lb` refuses it
    with_storage("hellorole", |rpc, bed, _| {
        let storage = u32::try_from(ROLE_STORAGE).expect("role");
        let mut lb = Lb::valid(bed);
        lb.role = storage;
        lb.admission_ref.service.as_mut().expect("service").role = storage;
        refused_at_hello(rpc, &lb, FAILED, id::ID_ROLE_MISMATCH);
    });
}

#[test]
fn an_lb_proof_over_another_transport_binding_is_refused() {
    // DENY: a valid key, side and transcript, signed over a transport binding that is not the lb's own SO_PEERCRED
    // over the dialled path (SEAM-13 §3.14): storage's pid in place of the lb's, the lb's pid plus one, another path
    with_storage("binding", |rpc, bed, _| {
        for b in [
            ProofBinding::PeerPid,
            ProofBinding::OtherPid,
            ProofBinding::OtherPath,
        ] {
            let mut lb = Lb::valid(bed);
            lb.proof_binding = b;
            refused_at_finish(rpc, bed, &lb);
        }
    });
}

#[test]
fn an_admission_ref_naming_another_decision_is_refused() {
    with_storage("aref", |rpc, bed, _| {
        for which in ["admission_id", "generation", "node_id"] {
            let mut lb = Lb::valid(bed);
            match which {
                "admission_id" => lb.admission_ref.admission_id[1] ^= 0x01,
                "generation" => lb.admission_ref.generation += 1,
                _ => {
                    lb.admission_ref.service.as_mut().expect("service").node_id[1] ^= 0x01;
                }
            }
            refused_at_hello(rpc, &lb, FAILED, id::ID_ADMISSION_MISSING);
        }
    });
}

#[test]
fn a_required_feature_storage_lacks_is_status_7() {
    with_storage("feature", |rpc, bed, _| {
        let mut lb = Lb::valid(bed);
        lb.features_required = lb.features_required.with(Feature::META_POLICY_STATE);
        refused_at_hello(rpc, &lb, REQUIRED_FEATURE_UNKNOWN, err::ERR_UNSUPPORTED);
    });
}

#[test]
fn a_missing_hello_finish_times_out() {
    with_storage("nofinish", |rpc, bed, _| {
        let lb = Lb::valid(bed);
        let mut i = Initiator::connect(rpc);
        let t0 = Instant::now();
        i.send_hello(&lb);
        let _acked = i.expect_ack(&lb, bed);
        // no HELLO_FINISH: the 5 s handshake deadline closes the session (DEADLINE_EXCEEDED), never Ready
        i.conn.expect_session_error(
            DEADLINE_EXCEEDED,
            err::ERR_DEADLINE_EXCEEDED,
            Duration::from_secs(8),
        );
        let took = t0.elapsed();
        assert!(
            took >= Duration::from_millis(4_500) && took < Duration::from_secs(8),
            "deadline after {took:?}"
        );
    });
}

#[test]
fn a_request_before_ready_is_refused() {
    with_storage("earlyreq", |rpc, bed, _| {
        let lb = Lb::valid(bed);
        let mut i = Initiator::connect(rpc);
        i.send_hello(&lb);
        let _acked = i.expect_ack(&lb, bed);
        // a REQUEST in place of HELLO_FINISH: PROTOCOL_VIOLATION, never a RESPONSE
        i.request(1);
        i.conn.expect_session_error(
            PROTOCOL_VIOLATION,
            err::ERR_MALFORMED_MESSAGE,
            Duration::from_secs(5),
        );
    });
}

#[test]
fn a_second_hello_is_refused() {
    with_storage("hello2", |rpc, bed, _| {
        let lb = Lb::valid(bed);
        let mut i = Initiator::connect(rpc);
        i.send_hello(&lb);
        let _acked = i.expect_ack(&lb, bed);
        i.send_hello(&lb);
        i.conn.expect_session_error(
            PROTOCOL_VIOLATION,
            err::ERR_MALFORMED_MESSAGE,
            Duration::from_secs(5),
        );
    });
}

#[test]
fn a_session_beyond_the_cap_is_closed_at_once() {
    // storage's `acceptor::max_sessions` (D9-4c: 40, for the lb's exec pool of 32; q114: 56 only on a generic build on
    // a big host, ≥ 96 CPUs and ≥ 700 GiB MemTotal, read the way the storage process reads it)
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get);
    let mem_kib = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("MemTotal:"))
                .and_then(|v| v.trim().strip_suffix("kB"))
                .and_then(|v| v.trim().parse::<u64>().ok())
        })
        .unwrap_or(0);
    let big = cpus >= 96 && mem_kib >= 700 * 1024 * 1024;
    let cap: usize = if cfg!(feature = "generic") && big {
        56
    } else {
        40
    };
    with_storage("nine", |rpc, _, _| {
        // `cap` connections that never send HELLO hold every session slot (each until its 5 s deadline)
        let held: Vec<_> = (0..cap).map(|_| support::lb::Conn::open(rpc)).collect();
        std::thread::sleep(Duration::from_millis(500));
        let extra = support::lb::Conn::open(rpc);
        let t0 = Instant::now();
        assert!(matches!(extra.recv(Duration::from_secs(3)), Got::Closed));
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "the connection beyond the cap was not closed at once"
        );
        // PRESERVE pair: once the held ones time out (SESSION_ERROR 9), a slot frees for the final handshake
        for c in &held {
            c.expect_session_error(
                DEADLINE_EXCEEDED,
                err::ERR_DEADLINE_EXCEEDED,
                Duration::from_secs(8),
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    });
}

/// Startup (plan §2): each bad own identity exits 78 with no READY and no socket; the valid one reaches READY.
#[test]
fn a_bad_own_identity_refuses_the_start() {
    if unmapped() {
        eprintln!(
            "unmapped user namespace: every bed start is refused (78); covered by the other tests"
        );
    }
    let bed = Bed::new();
    let start = |tag: &str, files: &StorageFiles| -> Result<(), Option<i32>> {
        let s = scratch(tag);
        let mut st = Storage::spawn(&s.0, files);
        let r = st.wait_for("READY=1");
        if r.is_err() {
            assert!(
                std::fs::symlink_metadata(&st.rpc).is_err(),
                "{tag}: a refused start left rpc.sock"
            );
        } else {
            st.sigterm();
            assert_eq!(st.exit_code(), Some(0));
        }
        r
    };
    let preserve = if unmapped() { Err(Some(78)) } else { Ok(()) };
    // PRESERVE
    assert_eq!(start("own-ok", &StorageFiles::valid(&bed)), preserve);
    // DENY: a `prod` signers file (the same canonical bytes with the trust domain renamed, same length)
    let mut f = StorageFiles::valid(&bed);
    let pos = f
        .signers
        .windows(7)
        .position(|w| w == b"dev-bed")
        .expect("trust domain in the signers file");
    f.signers[pos..pos + 7].copy_from_slice(b"prod-xx");
    assert_eq!(start("own-prod", &f), Err(Some(78)));
    // DENY: storage's own decision for role Lb
    let mut f = StorageFiles::valid(&bed);
    f.decision = bed.decision(&f.leaf.cert_der, ROLE_LB, |_| {}).0;
    assert_eq!(start("own-role", &f), Err(Some(78)));
    // DENY: storage's own decision bound to another key
    let mut f = StorageFiles::valid(&bed);
    let other = bed.leaf("other", LeafUsage::Server);
    f.decision = bed.decision(&other.cert_der, ROLE_STORAGE, |_| {}).0;
    assert_eq!(start("own-spki", &f), Err(Some(78)));
    // DENY: A4, the service key is not the certificate's
    let mut f = StorageFiles::valid(&bed);
    f.key_pkcs8 = other.key_pkcs8_der.to_vec();
    assert_eq!(start("own-a4", &f), Err(Some(78)));
    // DENY: storage's own decision expired
    let mut f = StorageFiles::valid(&bed);
    let (_, ms) = now();
    f.decision = bed
        .decision(&f.leaf.cert_der, ROLE_STORAGE, |d| {
            d.common.issued_at_ms = ms - 7_200_000;
            d.common.not_after_ms = ms - 1_000;
        })
        .0;
    assert_eq!(start("own-expired", &f), Err(Some(78)));
    // DENY: a decision signed by a member the signers file does not list
    let mut f = StorageFiles::valid(&bed);
    f.signers = Bed::new().signers_bytes();
    assert_eq!(start("own-signer", &f), Err(Some(78)));
}

/// Startup: a FIFO no process writes, at a public identity path (`service_cert_chain`, `trust_bundle`,
/// `metadata_trust_bundle`), refuses the
/// start (exit 78, no READY, no rpc.sock) within the wait, never blocking it; the valid files reach READY.
#[test]
fn a_fifo_at_a_public_identity_file_refuses_the_start() {
    let unmapped = unmapped();
    if unmapped {
        eprintln!(
            "unmapped user namespace: every bed start is refused (78) at the private signers file, before a public file is opened"
        );
    }
    let bed = Bed::new();
    let start = |tag: &str, files: &StorageFiles| -> Result<(), Option<i32>> {
        let s = scratch(tag);
        let mut st = Storage::spawn(&s.0, files);
        let r = st.wait_bounded("READY=1").unwrap_or_else(|| {
            panic!(
                "{tag}: storage neither became READY nor exited within {WAIT:?}: the start blocked"
            )
        });
        if r.is_err() {
            assert!(
                std::fs::symlink_metadata(&st.rpc).is_err(),
                "{tag}: a refused start left rpc.sock"
            );
        } else {
            st.sigterm();
            assert_eq!(st.exit_code(), Some(0));
        }
        r
    };
    // PRESERVE
    let preserve = if unmapped { Err(Some(78)) } else { Ok(()) };
    assert_eq!(start("fifo-ok", &StorageFiles::valid(&bed)), preserve);
    // DENY: each public file as a FIFO (Q8: the meta-plane bundle under the same rule as trust_bundle)
    for which in [
        "service_cert_chain",
        "trust_bundle",
        "metadata_trust_bundle",
    ] {
        let mut f = StorageFiles::valid(&bed);
        f.fifo = Some(which);
        assert_eq!(
            start(&format!("fifo-{which}"), &f),
            Err(Some(78)),
            "{which}"
        );
    }
}
