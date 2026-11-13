//! S4.17 end to end (XO ruling, 13 November 2026): the agent's feed client ([`source::start_feed`], presenting the
//! node's `MK` certificate) reads the revocation feed from a REAL `nv-stx-verifier serve` process, and the KmsAdmin
//! relay moves from 503 `ID_REVOCATION_FEED_STALE` to admitting a valid CP-023 leaf.
//!
//! - The verifier is the shipping binary, built once by this test binary with the cargo that runs the tests (`$CARGO`,
//!   feature `dev-host-verifier`, operator ruling q74 (c)) into its own nested target directory, and taken from cargo's
//!   `compiler-artifact` message (the precedent of `storage_revocation_feed.rs` and `real_console_e2e.rs`); a build
//!   timeout or failure panics, never a skip.
//! - The trust bundle is signed by a run-scoped root (`bed_pki::sign_bundle`): its trust domain and cluster are the
//!   verifier's (a development domain), its `svc` plane the verifier's development root (the verifier's leaf) and the
//!   bed CA (CP-023's leaf), its one member the verifier's published member key (`bed_pki::issue_for_point`).
//! - The relay route is driven directly with `development` true (the domain is `dev-*`; this host has no development
//!   state machine to put in development), over the real route function.
//!
//! DENY: before the verifier admits the node, it refuses the `MK` session's feed reads, so the feed stays stale and
//! the route is 503 `ID_REVOCATION_FEED_STALE` with nothing relayed. ALLOW: after the node's `MK` opens a challenge and
//! submits `DevelopmentNone` evidence (the device decision), the feed client installs the member-signed snapshot and
//! the same CP-023 leaf is relayed (200, the SCC's answer).

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nv_stx_config::bootstrap::{FeedVoter, IdentityFeed, IdentityStore};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::bed_pki::sign_bundle;
use nv_stx_identity::cert::dev_root::DevRoot;
use nv_stx_identity::evidence::EvidenceFormat;
use nv_stx_identity::evidence::bundle::{BundleManifest, Collection, seal_bundle};
use nv_stx_identity::evidence::wire::decode_challenge;
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_identity::tls::verifier_api::{VerifierServerCheck, verifier_api_client_config};
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, cert_spki_sha256,
};
use nv_stx_identity::verifier_rpc::{
    FrameHeader, HEADER_LEN, Message, OpenChallengeRequest, decode_body, encode_frame,
};
use nv_stx_types::id::NodeId;
use rustls::pki_types::ServerName;
use rustls::sign::CertifiedKey;
use rustls::{ClientConnection, StreamOwned};

use super::super::{ADMIN_REQUESTS_PATH, KmsRelay, reason, route, source};
use super::{Bed, CP023_NODE, Recorder, bed, now_s, opaque, rt, tmp};
use crate::mgmt::local::{Headers, Refusal};
use crate::mgmt::session::{Answer, Head};

const WAIT: Duration = Duration::from_secs(20);
const BUILD_TIMEOUT: Duration = Duration::from_secs(900);
/// The feed client's restart read retries within `BACKOFF_MAX` (5 s); this bounds the wait for the snapshot.
const OPEN_WITHIN: Duration = Duration::from_secs(30);

/// The verifier executable, built once per test binary.
fn verifier_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(build_verifier)
}

/// The nested build's own target directory beside this test binary's (`<target>/debug/deps/<test>` → `<target>`),
/// never the shared one (storage's precedent: another feature set there would overwrite the verifier's own tests').
fn nested_target_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("harness: no current_exe");
    exe.ancestors()
        .nth(3)
        .expect("harness: test binary is not under <target>/<profile>/deps")
        .join("nvstx-nested-dev-host-verifier")
}

fn build_verifier() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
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
            // operator ruling q74 (c): `serve` is compiled only with this feature; a test-harness build only
            "--features",
            "dev-host-verifier",
            "--message-format=json-render-diagnostics",
        ])
        .arg("--target-dir")
        .arg(nested_target_dir())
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
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == "nv-stx-verifier")
        .filter(|m| {
            m["target"]["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x == "bin"))
        })
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .expect("harness: cargo named no nv-stx-verifier executable")
}

/// The verifier process, killed on drop.
struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Proc {
    fn alive(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
}

struct Run {
    addr: SocketAddr,
    member_id: [u8; 16],
    member_public: Vec<u8>,
    trust_domain: String,
    feed_cluster: [u8; 16],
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
                member_public: unhex(&get("member_public_key")),
                trust_domain: get("trust_domain"),
                feed_cluster: unhex(&get("feed_cluster_id")).try_into().unwrap(),
            };
        }
        assert!(
            verifier.alive(),
            "harness: the verifier exited before binding (NO DATA):\n{}",
            std::fs::read_to_string(log).unwrap_or_default()
        );
        assert!(
            start.elapsed() < WAIT,
            "harness: the verifier wrote no run file (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// An ASN.1 DER ECDSA-Sig-Value as 32-byte `r || s`.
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

/// One blocking call on a `verifier.api` session.
fn call(s: &mut StreamOwned<ClientConnection, TcpStream>, id: u64, m: &Message) -> Message {
    s.write_all(&encode_frame(id, m).unwrap()).unwrap();
    s.flush().unwrap();
    let mut head = [0u8; HEADER_LEN];
    s.read_exact(&mut head)
        .expect("harness: verifier.api reply");
    let h = FrameHeader::decode(&head).unwrap();
    let mut body = vec![0u8; usize::try_from(h.body_len).unwrap()];
    s.read_exact(&mut body).unwrap();
    decode_body(&h, &body).unwrap()
}

/// The node's device decision from the verifier: its `MK` (the bed's key store, key `mk`) opens a challenge and
/// submits `DevelopmentNone` evidence it signs (test provisioning, the verifier's own e2e path).
fn admit_node(run: &Run, root: &DevRoot, b: &Bed) {
    let key = KeyStoreTlsKey::new(Arc::clone(&b.id.keys) as _, "mk").unwrap();
    let mk = Arc::new(CertifiedKey::new(
        vec![b.id.certified.cert[1].clone()],
        Arc::new(key),
    ));
    let check = VerifierServerCheck::from_root(&root.certificate(), &run.trust_domain).unwrap();
    let cfg = verifier_api_client_config(mk, check).unwrap();
    let tcp = TcpStream::connect(run.addr).unwrap();
    tcp.set_read_timeout(Some(WAIT)).unwrap();
    let conn = ClientConnection::new(
        Arc::new(cfg),
        ServerName::try_from("verifier.invalid").unwrap(),
    )
    .unwrap();
    let mut s = StreamOwned::new(conn, tcp);
    let node = *b.id.node_id.as_bytes();
    let challenge = call(
        &mut s,
        1,
        &Message::OpenChallenge(OpenChallengeRequest {
            node_id: node.to_vec(),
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
        node_id: node,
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
    let wire = seal_bundle(&m, Vec::new(), Vec::new(), |msg| {
        der_to_fixed(&b.id.keys.sign("mk", msg).ok()?)
    })
    .unwrap();
    match call(&mut s, 2, &Message::SubmitEvidence(wire.into())) {
        Message::Decision(_) => {}
        other => panic!("harness: expected the device decision, got {other:?}"),
    }
}

/// The relay route for `leaf`, posting `body`, on a node in development (the bundle's domain is `dev-*`).
fn post(relay: &Arc<KmsRelay>, leaf: &Arc<CertifiedKey>, body: &[u8]) -> Answer {
    let head = Head::for_channel(
        "POST",
        ADMIN_REQUESTS_PATH.to_owned(),
        Headers::from_pairs(vec![("content-length".to_owned(), body.len().to_string())]),
        body.len(),
    );
    let mut r = body;
    rt().block_on(route(&mut r, head, Some(leaf.cert.as_slice()), true, relay))
}

fn refused(a: &Answer) -> Option<nv_stx_errors::ErrorCode> {
    match a {
        Answer::Refused(Refusal::Problem { code, .. }) => Some(*code),
        _ => None,
    }
}

#[test]
fn s4_17_e2e_the_real_verifier_feed_opens_the_relay() {
    let exe = verifier_bin();
    let b = bed("e2e");
    let dir = tmp("e2e-verifier");
    let root = DevRoot::create(&dir.0.join("dev-root"), IssueTime(now_s())).unwrap();
    let vnode = NodeId::from_bytes([0x11; 16]).unwrap();
    let assoc = dir.0.join("associations");
    std::fs::write(
        &assoc,
        format!(
            "{} {} 1\n",
            b.id.node_id.to_text(),
            b.pin().fingerprint.display()
        ),
    )
    .unwrap();
    let (run_file, vlog) = (dir.0.join("serve.run"), dir.0.join("verifier.log"));
    let mut verifier = Proc(
        Command::new(exe)
            .args(["serve", "--dir"])
            .arg(dir.0.join("dev-root"))
            .arg("--node")
            .arg(vnode.to_text())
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
    );
    let run = read_run_file(&run_file, &mut verifier, &vlog);

    // The cluster's signed bundle (test provisioning): the verifier's domain and cluster, its development root and the
    // bed CA as the svc plane, its member key as the one feed signer.
    let member =
        b.ca.issue_for_point(
            "verifier member",
            &run.member_public,
            now_s() - 300,
            now_s() + 3600,
        )
        .unwrap();
    let content = TrustBundleContent {
        trust_domain: run.trust_domain.clone(),
        cluster_id: run.feed_cluster,
        generation: 1,
        issued_at_ms: now_s() * 1000,
        planes: vec![(
            Plane::Svc,
            vec![
                root.certificate().as_ref().to_vec(),
                b.ca.cert_der().to_vec(),
            ],
        )],
        feed_signers: vec![cert_spki_sha256(&member).unwrap()],
        members: vec![BundleMember {
            id: run.member_id,
            node: *vnode.as_bytes(),
            cert: member,
            capabilities: vec![Capability::AdmissionSign, Capability::FeedSign],
        }],
        retired: Vec::new(),
        min_peer_bundle: 1,
        nvidia_roots: Vec::new(),
    };
    let (bytes, pin) = sign_bundle(&content).unwrap();
    let path = dir.0.join("bundle.cbor");
    std::fs::write(&path, bytes).unwrap();
    let (trust, bundle) = source::load_trust(
        &IdentityStore {
            root_spki_sha256: pin,
            trust_bundle: path,
        },
        0,
    )
    .unwrap();

    // The agent's feed client, presenting its MK certificate, against the live verifier.
    let held = source::start_feed(
        &IdentityFeed {
            voters: vec![FeedVoter {
                member_id: run.member_id,
                node: vnode,
                addr: run.addr,
            }],
            cluster_id: run.feed_cluster,
            max_staleness_s: 120,
            max_clock_skew_s: 300,
        },
        &bundle,
        &b.id.keys,
        b.id.certified.cert[1].as_ref(),
    )
    .unwrap();
    let rec = Recorder::new(Ok(b"relayed".to_vec()));
    let relay =
        Arc::new(KmsRelay::new(Some(trust), rec.clone()).with_feed(Some(Arc::new(held)), 120_000));
    let leaf = Bed::leaf_of(
        &b.ca,
        &run.trust_domain,
        run.feed_cluster,
        NodeId::from_bytes(CP023_NODE).unwrap(),
        "plugin-worker",
        Some("cp-023"),
    );

    // DENY: the node is not admitted yet, so the verifier refuses its MK session the feed: the client keeps trying
    // (several passes inside this wait) and the relay stays closed, stale
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(relay.closed_reason(true), Some(reason::FEED_STALE));
    let a = post(&relay, &leaf, &opaque(10));
    assert!(
        refused(&a) == Some(nv_stx_errors::id::ID_REVOCATION_FEED_STALE),
        "{:?}",
        refused(&a).map(nv_stx_errors::ErrorCode::get)
    );
    assert!(rec.seen().is_empty(), "nothing relayed while stale");

    // the node's admission by the verifier, then the feed client's next pass installs the snapshot
    admit_node(&run, &root, &b);
    let start = Instant::now();
    while relay.closed_reason(true).is_some() {
        assert!(
            verifier.alive(),
            "harness: the verifier exited (NO DATA):\n{}",
            std::fs::read_to_string(&vlog).unwrap_or_default()
        );
        assert!(
            start.elapsed() < OPEN_WITHIN,
            "the feed never opened the relay: {:?}\n{}",
            relay.closed_reason(true),
            std::fs::read_to_string(&vlog).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // ALLOW: the same CP-023 leaf is relayed, and the SCC's answer is the 200 body
    match post(&relay, &leaf, &opaque(10)) {
        Answer::Text(200, _, body) => assert_eq!(body, b"relayed"),
        other => panic!(
            "not relayed: {:?}",
            refused(&other).map(nv_stx_errors::ErrorCode::get)
        ),
    }
    assert_eq!(rec.seen(), vec![opaque(10)]);
}
