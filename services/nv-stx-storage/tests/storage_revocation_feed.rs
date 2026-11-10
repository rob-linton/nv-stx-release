//! S4.17 (a1), XO ruling (2): storage's HELLO gate reads the verifier's revocation feed (SEAM-13 §3.16 rules 1 and 3),
//! end to end over the real nvrpc/1 HELLO, with a live `nv-stx-verifier serve` process.
//!
//! The bed is provisioned from the verifier itself (test tooling, never a product path): the card's `MK` opens a
//! challenge and submits `DevelopmentNone` evidence (the device decision); the card's `agent` identity
//! (`DevRoot::issue_agent_identity`, as the agent makes it at mode entry) asks `RequestServiceAdmission` for storage's
//! and the lb's keys; the admission-signers file names the verifier's member key, published in its run file. Storage
//! runs with `[identity.feed]` and a test-short `max_staleness_s`.
//!
//! - DENY: after the lb is re-admitted (a new key), its old decision is refused at HELLO with `ID_ADMISSION_REVOKED`.
//!   The same decision was admitted before the re-admission, so the refusal is the feed's.
//! - ALLOW: the new decision is admitted (Ready, a PING answered).
//! - DENY: with the verifier gone and the feed older than `max_staleness_s`, a new session is refused with
//!   `ID_REVOCATION_FEED_STALE`; PRESERVE: a session that was Ready before keeps answering.
//!
//! Time on both sides is the bed system clock: storage's `bed_system_clock` is the named stand-in for SEAM-06 trusted
//! time (SEAM-13 §3.15a's bed-only exception).
//!
//! The verifier binary: storage cannot link a binary-only package, so this test binary builds it once with the cargo
//! that runs the tests (`$CARGO`) and takes the executable from cargo's `compiler-artifact` message (the precedent of
//! nv-stx-agent's real-console e2e); a timeout or failure panics, never a skip.
#![cfg(all(target_os = "linux", feature = "bed-file-identity"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)] // an integration-test file; SEAM-01 §3.11

mod support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_errors::id;
use nv_stx_identity::cert::bed_pki::{BedCa, BedLeaf, LeafUsage, pem};
use nv_stx_identity::cert::dev_root::{DevRoot, dev_cluster, svc_pop_message};
use nv_stx_identity::cert::{IssueTime, issue_mgmt_chain};
use nv_stx_identity::decision::signers::{AdmissionSigners, encode_admission_signers};
use nv_stx_identity::decision::{DecisionKind, MemberKey, VerifyContext, verify_decision};
use nv_stx_identity::evidence::EvidenceFormat;
use nv_stx_identity::evidence::bundle::{BundleManifest, Collection, seal_bundle};
use nv_stx_identity::evidence::wire::decode_challenge;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::mgmt::{KeyStoreTlsKey, MgmtPin};
use nv_stx_identity::tls::verifier_api::{VerifierServerCheck, verifier_api_client_config};
use nv_stx_identity::verifier_rpc::{
    FrameHeader, HEADER_LEN, Message, OpenChallengeRequest, ServiceAdmissionRequest, decode_body,
    encode_frame,
};
use nv_stx_rpc::frame::FrameType;
use nv_stx_rpc::proto;
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use prost::Message as _;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConnection, StreamOwned};
use serde_json::{Map, Value, json};
use support::bed::{StorageFiles, now, unmapped};
use support::lb::{Initiator, Lb};
use zeroize::Zeroizing;

const STORAGE_EXE: &str = env!("CARGO_BIN_EXE_nv-stx-storage");
const WAIT: Duration = Duration::from_secs(20);
const BUILD_TIMEOUT: Duration = Duration::from_secs(900);
/// The test-short `identity.feed.max_staleness_s`; the verifier heartbeats every 200 ms, so a live feed stays fresh.
const MAX_STALENESS_S: u64 = 2;

fn now_s() -> u64 {
    now().0
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A child killed on drop.
struct Proc(Option<Child>);
impl Drop for Proc {
    fn drop(&mut self) {
        if let Some(c) = self.0.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Proc {
    fn alive(&mut self) -> bool {
        self.0
            .as_mut()
            .is_some_and(|c| c.try_wait().ok().flatten().is_none())
    }
}

fn tail(path: &Path) -> String {
    let s = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(30)..].join("\n")
}

// ---- the verifier binary and its run file

/// The nested build's own target directory, beside this test binary's (`<target>/debug/deps/<test>` → `<target>`).
/// It is never the shared one: in ci's all-features step the shared `<target>/debug/nv-stx-verifier` is the verifier
/// that `nv-stx-verifier`'s own tests spawn (`CARGO_BIN_EXE_nv-stx-verifier`, built with that step's features), and a
/// nested build with other features there would overwrite it mid-run (the batch-19 failure of #1606).
fn nested_target_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("harness: no current_exe");
    let target = exe
        .ancestors()
        .nth(3)
        .expect("harness: test binary is not under <target>/<profile>/deps");
    target.join("nvstx-nested-dev-host-verifier")
}

fn build_verifier() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target_dir = nested_target_dir();
    let started = Instant::now();
    let mut child = Command::new(&cargo)
        .current_dir(&root)
        .args([
            "build",
            "--offline",
            "--locked",
            "-p",
            "nv-stx-verifier",
            "--bin",
            "nv-stx-verifier",
            // operator ruling q74 (c): `serve` (the host development verifier this harness runs) is compiled only
            // with this feature; a test-harness build only, never an artifact (nv-stx-build's `forbidden_feature`)
            "--features",
            "dev-host-verifier",
            "--message-format=json-render-diagnostics",
        ])
        .arg("--target-dir")
        .arg(&target_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("harness: cannot run {cargo:?} build: {e}"));
    // both pipes drained on their own threads, so a chatty build never blocks on a full pipe
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let out_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if started.elapsed() > BUILD_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "harness: the nested verifier build passed {BUILD_TIMEOUT:?} (NO DATA):\n{}",
                err_t.join().unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = out_t.join().unwrap();
    let stderr = err_t.join().unwrap();
    assert!(
        status.success(),
        "harness: the nested verifier build failed ({status}) (NO DATA):\n{stderr}"
    );
    stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == "nv-stx-verifier")
        .filter(|m| {
            m["target"]["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x == "bin"))
        })
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .expect("harness: cargo named no nv-stx-verifier executable")
}

struct Run {
    addr: SocketAddr,
    member_id: [u8; 16],
    member_public: [u8; 65],
    trust_domain: String,
    feed_cluster_hex: String,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn read_run_file(path: &Path, verifier: &mut Proc, log: &Path) -> Run {
    let start = Instant::now();
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            let get = |k: &str| {
                text.lines()
                    .find_map(|l| l.strip_prefix(&format!("{k}=")))
                    .unwrap()
                    .to_owned()
            };
            return Run {
                addr: get("listen").parse().unwrap(),
                member_id: unhex(&get("member_id")).try_into().unwrap(),
                member_public: unhex(&get("member_public_key")).try_into().unwrap(),
                trust_domain: get("trust_domain"),
                feed_cluster_hex: get("feed_cluster_id"),
            };
        }
        assert!(
            verifier.alive(),
            "harness: the verifier exited before binding (NO DATA):\n{}",
            tail(log)
        );
        assert!(
            start.elapsed() < WAIT,
            "harness: the verifier wrote no run file (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---- verifier.api, a blocking client

struct Api(StreamOwned<ClientConnection, TcpStream>);

impl Api {
    fn connect(run: &Run, root: &DevRoot, identity: Arc<CertifiedKey>) -> Api {
        let check = VerifierServerCheck::from_root(&root.certificate(), &run.trust_domain).unwrap();
        let cfg = verifier_api_client_config(identity, check).unwrap();
        let tcp = TcpStream::connect(run.addr).expect("harness: verifier.api connect");
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let conn = ClientConnection::new(
            Arc::new(cfg),
            ServerName::try_from("verifier.invalid").unwrap(),
        )
        .unwrap();
        Api(StreamOwned::new(conn, tcp))
    }

    fn call(&mut self, request_id: u64, m: &Message) -> Message {
        self.0
            .write_all(&encode_frame(request_id, m).unwrap())
            .unwrap();
        self.0.flush().unwrap();
        let mut head = [0u8; HEADER_LEN];
        self.0
            .read_exact(&mut head)
            .expect("harness: verifier.api reply");
        let h = FrameHeader::decode(&head).unwrap();
        assert_eq!(h.request_id, request_id);
        let mut body = vec![0u8; h.body_len as usize];
        self.0.read_exact(&mut body).unwrap();
        decode_body(&h, &body).unwrap()
    }
}

/// The card's `MK` in a file-backed store, presented as its `MK` certificate.
struct Card {
    node: NodeId,
    store: Arc<FileKeyStore>,
    mk: Arc<CertifiedKey>,
    pin: MgmtPin,
}

impl Card {
    fn new(dir: &Path, node: [u8; 16]) -> Card {
        let node = NodeId::from_bytes(node).unwrap();
        let store = Arc::new(FileKeyStore::create(dir).unwrap());
        store.generate("mk").unwrap();
        let chain =
            issue_mgmt_chain(store.as_ref(), "mk", "mtk", &node, &[], IssueTime(now_s())).unwrap();
        let mk_cert = chain.chain[1].clone();
        let pin = MgmtPin::from_mk_certificate(&mk_cert).unwrap();
        let key = KeyStoreTlsKey::new(Arc::clone(&store) as _, "mk").unwrap();
        let mk = Arc::new(CertifiedKey::new(vec![mk_cert], Arc::new(key)));
        Card {
            node,
            store,
            mk,
            pin,
        }
    }

    /// `MK`'s ES256 signature as fixed `r || s`.
    fn sign_fixed(&self, msg: &[u8]) -> Option<[u8; 64]> {
        der_to_fixed(&self.store.sign("mk", msg).ok()?)
    }
}

fn der_to_fixed(der: &[u8]) -> Option<[u8; 64]> {
    fn int(b: &[u8]) -> Option<(&[u8], &[u8])> {
        let (&tag, rest) = b.split_first()?;
        let (&len, rest) = rest.split_first()?;
        if tag != 0x02 || usize::from(len) > rest.len() {
            return None;
        }
        Some(rest.split_at(usize::from(len)))
    }
    let (r, rest) = int(der.get(2..)?)?;
    let (s, _) = int(rest)?;
    let mut out = [0u8; 64];
    for (v, off) in [(r, 0usize), (s, 32usize)] {
        let v = v.strip_prefix(&[0u8]).unwrap_or(v);
        if v.len() > 32 {
            return None;
        }
        out[off + 32 - v.len()..off + 32].copy_from_slice(v);
    }
    Some(out)
}

/// The card's device decision: `OpenChallenge`, then `DevelopmentNone` evidence signed by `MK`.
fn device_decision(run: &Run, root: &DevRoot, card: &Card) -> Vec<u8> {
    let mut s = Api::connect(run, root, Arc::clone(&card.mk));
    let challenge = s.call(
        1,
        &Message::OpenChallenge(OpenChallengeRequest {
            node_id: card.node.as_bytes().to_vec(),
            purpose: 1,
            formats_supported: vec![EvidenceFormat::DevelopmentNone.code()],
        }),
    );
    let Message::Challenge(c) = challenge else {
        panic!("harness: expected a challenge, got {challenge:?}");
    };
    let w = decode_challenge(&c.challenge).unwrap();
    let m = BundleManifest {
        evidence_id: [0x5A; 16],
        challenge_id: w.challenge_id,
        node_id: *card.node.as_bytes(),
        format: EvidenceFormat::DevelopmentNone,
        format_version: 1,
        key_epoch: 1,
        collection: Collection {
            elapsed_ms: 0,
            task_id: None,
            source: None,
        },
        observations: Vec::new(),
        extensions: Vec::new(),
    };
    let wire = seal_bundle(&m, Vec::new(), Vec::new(), |msg| card.sign_fixed(msg)).unwrap();
    match s.call(2, &Message::SubmitEvidence(wire.into())) {
        Message::Decision(d) => d.decision,
        other => panic!("harness: expected the device decision, got {other:?}"),
    }
}

/// A service's P-256 key, kept as the PKCS#8 document the service's key file holds.
struct SvcKey {
    pkcs8: Vec<u8>,
    pair: EcdsaKeyPair,
}

impl SvcKey {
    fn new() -> SvcKey {
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
        SvcKey {
            pkcs8: doc.as_ref().to_vec(),
            pair,
        }
    }
}

/// The verifier's admission of `key` for `role` on the card: the decision bytes and the leaf the development root
/// issued for it.
struct Admitted {
    decision: Vec<u8>,
    leaf: BedLeaf,
}

fn admit(
    agent: &mut Api,
    run: &Run,
    card: &Card,
    device: &[u8],
    key: &SvcKey,
    role: ServiceRole,
    request_id: u64,
) -> Admitted {
    let device_id = verify_device(run, card, device);
    let pop = key
        .pair
        .sign(
            &SystemRandom::new(),
            &svc_pop_message(&run.trust_domain, &card.node, role, &device_id, 1),
        )
        .unwrap();
    let reply = agent.call(
        request_id,
        &Message::ServiceAdmission(ServiceAdmissionRequest {
            service_key: key.pair.public_key().as_ref().to_vec(),
            pop: pop.as_ref().to_vec(),
            role: u64::from(role.code()),
            qualifier: String::new(),
            device_decision: device.to_vec(),
            config_generation: 1,
        }),
    );
    let Message::ServiceDecision(sd) = reply else {
        panic!("harness: expected a service decision for {role:?}, got {reply:?}");
    };
    Admitted {
        decision: sd.decision,
        leaf: BedLeaf {
            cert_der: sd.chain[0].clone(),
            key_pkcs8_der: Zeroizing::new(key.pkcs8.clone()),
        },
    }
}

fn members(run: &Run) -> [MemberKey<'_>; 1] {
    [MemberKey {
        member_id: run.member_id,
        public_key: &run.member_public,
    }]
}

fn never(_: &[u8; 16], _: u64) -> bool {
    false
}

/// The device decision's admission ID (the verifier's own consumer check).
fn verify_device(run: &Run, card: &Card, device: &[u8]) -> [u8; 16] {
    let keys = members(run);
    let v = verify_decision(
        device,
        &VerifyContext {
            trust_domain: &run.trust_domain,
            cluster_id: *dev_cluster(&card.node).unwrap().as_bytes(),
            audience: "svc-issuer",
            expected_kind: DecisionKind::Device,
            now_ms: now().1,
            member_keys: &keys,
            require_production: false,
            is_revoked: &never,
            presented_spki_sha256: None,
        },
    )
    .expect("harness: the device decision verifies");
    v.decision.common.admission_id
}

/// An [`Lb`] from a verifier-issued admission (its decoded payload from a plain consumer verification).
fn lb_of(run: &Run, card: &Card, a: Admitted) -> Lb {
    let keys = members(run);
    let v = verify_decision(
        &a.decision,
        &VerifyContext {
            trust_domain: &run.trust_domain,
            cluster_id: *dev_cluster(&card.node).unwrap().as_bytes(),
            audience: "peers",
            expected_kind: DecisionKind::Service,
            now_ms: now().1,
            member_keys: &keys,
            require_production: false,
            is_revoked: &never,
            presented_spki_sha256: leaf_spki_sha256(&a.leaf.cert_der),
        },
    )
    .expect("harness: the lb decision verifies");
    Lb::from_parts(a.leaf, a.decision, v.decision)
}

// ---- storage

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

/// Waits for `READY=1` on the notify socket; `Err(code)` when storage exits first.
fn wait_ready(notify: &UnixDatagram, st: &mut Proc) -> Result<(), Option<i32>> {
    let deadline = Instant::now() + WAIT;
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        if let Ok(n) = notify.recv(&mut buf)
            && String::from_utf8_lossy(&buf[..n])
                .lines()
                .any(|l| l == "READY=1")
        {
            return Ok(());
        }
        if let Some(s) = st.0.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
            return Err(s.code());
        }
    }
    panic!("harness: no READY=1 within {WAIT:?} (NO DATA)");
}

/// One HELLO with `lb`: Ready (a PING answered) or storage's SESSION_ERROR `(status, code)`.
enum Hello {
    Ready(Initiator),
    Refused(u32, u32),
}

fn hello(rpc: &Path, lb: &Lb, bundle_pem: &str, signers: &AdmissionSigners) -> Hello {
    let mut i = Initiator::connect(rpc);
    i.send_hello(lb);
    let f = i.conn.frame(Duration::from_secs(10));
    if f.header.frame_type() == FrameType::SessionError {
        let e = proto::SessionError::decode(f.body.as_slice()).expect("SESSION_ERROR body");
        return Hello::Refused(e.status, e.error.map_or(0, |s| s.code));
    }
    let acked = i.check_ack(f, lb, bundle_pem, signers);
    i.send_finish(lb, &acked);
    i.conn.ping(7);
    Hello::Ready(i)
}

/// HELLO until storage's answer is not `skip` (a refusal code), within 10 s.
fn hello_until(
    rpc: &Path,
    lb: &Lb,
    bundle_pem: &str,
    signers: &AdmissionSigners,
    skip: impl Fn(&Hello) -> bool,
    what: &str,
) -> Hello {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let h = hello(rpc, lb, bundle_pem, signers);
        if !skip(&h) {
            return h;
        }
        assert!(Instant::now() < deadline, "no {what} within 10 s");
        std::thread::sleep(Duration::from_millis(100));
    }
}

const FAILED: u32 = 23;

#[test]
fn storage_refuses_a_revoked_lb_and_new_sessions_on_a_stale_feed() {
    let scratch = Scratch(PathBuf::from(format!("/tmp/nvrf-{}", std::process::id())));
    let dir = scratch.0.clone();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("pool")).unwrap();

    // The verifier: its development root, the card (MK) and the verifier's own node, associated.
    let root = DevRoot::create(&dir.join("dev-root"), IssueTime(now_s())).unwrap();
    let card = Card::new(&dir.join("card"), [0x21; 16]);
    let host = Card::new(&dir.join("host"), [0x11; 16]);
    let assoc = dir.join("associations");
    std::fs::write(
        &assoc,
        format!(
            "# node fingerprint key_epoch\n{} {} 1\n{} {} 1\n",
            card.node.to_text(),
            card.pin.fingerprint.display(),
            host.node.to_text(),
            host.pin.fingerprint.display(),
        ),
    )
    .unwrap();
    let run_file = dir.join("verifier.run");
    let vlog = dir.join("verifier.log");
    let mut verifier = Proc(Some(
        Command::new(build_verifier())
            .args(["serve", "--dir"])
            .arg(dir.join("dev-root"))
            .arg("--node")
            .arg(host.node.to_text())
            .args(["--listen", "127.0.0.1:0", "--associations"])
            .arg(&assoc)
            .arg("--run-file")
            .arg(&run_file)
            .args(["--heartbeat-ms", "200"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&vlog).unwrap())
            .spawn()
            .unwrap(),
    ));
    let run = read_run_file(&run_file, &mut verifier, &vlog);

    // Provisioning from the verifier: the device decision, then storage's and the lb's service admissions, asked by
    // the card's agent identity.
    let device = device_decision(&run, &root, &card);
    let agent_id = root
        .issue_agent_identity(&card.node, IssueTime(now_s()))
        .unwrap();
    let agent_key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(agent_id.private_key_pkcs8().to_vec()),
    ))
    .unwrap();
    let mut agent = Api::connect(
        &run,
        &root,
        Arc::new(CertifiedKey::new(
            vec![agent_id.leaf().cert_der.clone()],
            agent_key,
        )),
    );
    let storage_key = SvcKey::new();
    let storage = admit(
        &mut agent,
        &run,
        &card,
        &device,
        &storage_key,
        ServiceRole::Storage,
        1,
    );
    let lb1 = lb_of(
        &run,
        &card,
        admit(
            &mut agent,
            &run,
            &card,
            &device,
            &SvcKey::new(),
            ServiceRole::Lb,
            2,
        ),
    );

    // The signers file: the verifier's one member, in the card's development cluster (the decisions' cluster).
    let signers = AdmissionSigners::new(
        &run.trust_domain,
        *dev_cluster(&card.node).unwrap().as_bytes(),
        vec![(run.member_id, run.member_public)],
    )
    .unwrap();
    let bundle_pem = pem("CERTIFICATE", root.certificate().as_ref());
    // the meta-plane files are unused here (no META host); a scratch CA's
    let (s, _) = now();
    let meta_ca = BedCa::new("meta-ca", s - 3600, s + 86_400).unwrap();
    let files = StorageFiles {
        leaf: storage.leaf,
        decision: storage.decision,
        signers: encode_admission_signers(&signers).unwrap(),
        bundle_pem: bundle_pem.clone(),
        key_pkcs8: storage_key.pkcs8.clone(),
        meta_leaf: meta_ca
            .issue_leaf("storage-meta", LeafUsage::Client, s - 3600, s + 86_400)
            .unwrap(),
        meta_bundle_pem: meta_ca.cert_pem(),
        fifo: None,
    };
    let (mut identity, topology) = files.write(&dir);
    // one voter: the verifier's one member, at its address, its leaf naming the host node it runs on (the SEAM-13
    // restart read of one is the single-member development case, unchanged)
    identity["feed"] = json!({
        "voters": [{
            "member_id": run.member_id.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "node": host.node.to_text(),
            "addr": run.addr.to_string(),
        }],
        "cluster_id": run.feed_cluster_hex,
        "max_staleness_s": MAX_STALENESS_S,
    });
    let cfg = config(&dir, identity, topology);
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    notify
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let slog = dir.join("storage.log");
    let mut st = Proc(Some(
        Command::new(STORAGE_EXE)
            .args(["--config", cfg.to_str().unwrap()])
            .env("NOTIFY_SOCKET", &notify_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&slog).unwrap())
            .spawn()
            .unwrap(),
    ));
    if unmapped() {
        // a bed storage refuses every private file in an unmapped user namespace, by design
        assert_eq!(wait_ready(&notify, &mut st), Err(Some(78)));
        eprintln!(
            "storage_revocation_feed: unmapped user namespace, start refused (78) as designed"
        );
        return;
    }
    assert_eq!(
        wait_ready(&notify, &mut st),
        Ok(()),
        "storage did not start:\n{}",
        tail(&slog)
    );
    let rpc = dir.join("run/storage/rpc.sock");
    let stale = id::ID_REVOCATION_FEED_STALE.get();
    let revoked = id::ID_ADMISSION_REVOKED.get();

    // PRESERVE: once the first snapshot is applied (a new session is refused as stale until then, rule 3), the lb's
    // current decision is admitted, and that session stays Ready.
    let first = hello_until(
        &rpc,
        &lb1,
        &bundle_pem,
        &signers,
        |h| matches!(h, Hello::Refused(FAILED, c) if *c == stale),
        "fresh feed",
    );
    let existing1 = match first {
        Hello::Ready(i) => i,
        Hello::Refused(s, c) => panic!("lb1 refused ({s}, {c}) on a fresh feed:\n{}", tail(&slog)),
    };

    // Re-admission: a new key for the lb; the verifier's feed revokes every earlier (node, lb) decision.
    let lb2 = lb_of(
        &run,
        &card,
        admit(
            &mut agent,
            &run,
            &card,
            &device,
            &SvcKey::new(),
            ServiceRole::Lb,
            3,
        ),
    );
    // DENY: the old decision, admitted above, is refused once the delta reaches storage.
    let h = hello_until(
        &rpc,
        &lb1,
        &bundle_pem,
        &signers,
        |h| matches!(h, Hello::Ready(_)),
        "revocation of the old lb decision",
    );
    assert!(
        matches!(h, Hello::Refused(FAILED, c) if c == revoked),
        "the old lb decision must be refused with ID_ADMISSION_REVOKED:\n{}",
        tail(&slog)
    );
    // ALLOW: the new decision is admitted.
    let Hello::Ready(existing2) = hello(&rpc, &lb2, &bundle_pem, &signers) else {
        panic!("the re-admitted lb must be admitted:\n{}", tail(&slog));
    };
    // (the old decision's Ready session is (a2)'s: rule 2's GOAWAY on revoke is not in this slice)
    drop(existing1);

    // Stale: the verifier goes away; once the last applied message is older than max_staleness_s, rule 3 holds.
    drop(verifier);
    std::thread::sleep(Duration::from_millis(MAX_STALENESS_S * 1000 + 1500));
    // DENY: a new session, even with the current decision.
    match hello(&rpc, &lb2, &bundle_pem, &signers) {
        Hello::Refused(FAILED, c) if c == stale => {}
        Hello::Refused(s, c) => panic!("expected ID_REVOCATION_FEED_STALE, got ({s}, {c})"),
        Hello::Ready(_) => panic!("a new session on a stale feed must be refused"),
    }
    // PRESERVE: the session that was Ready before still answers.
    existing2.conn.ping(9);
    assert!(st.alive(), "storage is still serving");
}
