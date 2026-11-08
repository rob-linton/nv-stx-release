//! S4.17 (WP-D3-17 slice 1): `nv-stx-verifier serve` end to end, over a real TLS listener on 127.0.0.1:0.
//!
//! The real binary serves (its `worker` child included); the cards are real file-backed key stores with `MK`
//! certificates from `cert::issue_mgmt_chain`, and the decision counts only when the consumer path `verify_decision`
//! accepts it under the member key the server published.
//!
//! ALLOW: an associated card gets a challenge, submits a `DevelopmentNone` bundle signed by its `MK`, and receives a
//! development device decision for its own node. DENY: an unassociated `MK` cannot complete a call; a challenge for
//! another node's `NodeId`; a replayed challenge; the verifier's own node (no decision bytes). The production-domain
//! refusal is the worker's unit test `development_none_verifies_only_in_a_development_domain`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nv_stx_identity::cert::dev_root::{DevRoot, dev_cluster};
use nv_stx_identity::cert::{IssueTime, issue_mgmt_chain};
use nv_stx_identity::decision::{
    DecisionKind, DecisionMode, MemberKey, VerifyContext, verify_decision,
};
use nv_stx_identity::evidence::EvidenceFormat;
use nv_stx_identity::evidence::bundle::{BundleManifest, Collection, seal_bundle};
use nv_stx_identity::evidence::wire::decode_challenge;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::tls::mgmt::{KeyStoreTlsKey, MgmtPin};
use nv_stx_identity::tls::verifier_api::{VerifierServerCheck, verifier_api_client_config};
use nv_stx_identity::verifier_rpc::{
    FrameHeader, HEADER_LEN, Message, OpenChallengeRequest, decode_body, encode_frame,
};
use nv_stx_types::id::NodeId;
use rustls::pki_types::ServerName;
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A card: its `MK` in a file-backed store and the `MK` certificate it presents.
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

    fn node_bytes(&self) -> [u8; 16] {
        *self.node.as_bytes()
    }

    /// `MK`'s ES256 signature in the fixed `r || s` form the forwarder signature takes.
    fn sign_fixed(&self, msg: &[u8]) -> Option<[u8; 64]> {
        der_to_fixed(&self.store.sign("mk", msg).ok()?)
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
    let body = der.get(2..)?;
    let (r, rest) = int(body)?;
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

struct Run {
    addr: SocketAddr,
    member_id: [u8; 16],
    member_public: Vec<u8>,
    trust_domain: String,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn read_run_file(path: &Path, server: &mut Server) -> Run {
    let start = Instant::now();
    loop {
        if let Ok(text) = fs::read_to_string(path) {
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
            };
        }
        if let Some(status) = server.0.try_wait().unwrap() {
            panic!("harness: serve exited before binding: {status} (NO DATA)");
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "harness: serve never wrote its run file (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

async fn connect(run: &Run, root: &DevRoot, card: &Card) -> std::io::Result<TlsStream<TcpStream>> {
    let check = VerifierServerCheck::from_root(&root.certificate(), &run.trust_domain).unwrap();
    let cfg = verifier_api_client_config(Arc::clone(&card.mk), check).unwrap();
    let tcp = TcpStream::connect(run.addr).await?;
    TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("verifier.invalid").unwrap(), tcp)
        .await
}

async fn call(s: &mut TlsStream<TcpStream>, id: u64, msg: &Message) -> std::io::Result<Message> {
    s.write_all(&encode_frame(id, msg).unwrap()).await?;
    s.flush().await?;
    let mut head = [0u8; HEADER_LEN];
    s.read_exact(&mut head).await?;
    let h = FrameHeader::decode(&head).unwrap();
    assert_eq!(h.request_id, id, "a response repeats its request id");
    let mut body = vec![0u8; h.body_len as usize];
    s.read_exact(&mut body).await?;
    Ok(decode_body(&h, &body).unwrap())
}

fn open(node: [u8; 16]) -> Message {
    Message::OpenChallenge(OpenChallengeRequest {
        node_id: node.to_vec(),
        purpose: 1,
        formats_supported: vec![EvidenceFormat::DevelopmentNone.code()],
    })
}

/// The card's `DevelopmentNone` bundle answering `challenge`.
fn bundle(card: &Card, challenge: &Message) -> Message {
    let Message::Challenge(c) = challenge else {
        panic!("expected a challenge, got {challenge:?}");
    };
    let w = decode_challenge(&c.challenge).unwrap();
    assert_eq!(w.node_id, card.node_bytes());
    assert_eq!(w.format, EvidenceFormat::DevelopmentNone);
    bundle_for(card, w.challenge_id)
}

/// The card's well-formed `DevelopmentNone` bundle naming `challenge_id` (issued or not).
fn bundle_for(card: &Card, challenge_id: [u8; 16]) -> Message {
    let m = BundleManifest {
        evidence_id: [0x5A; 16],
        challenge_id,
        node_id: card.node_bytes(),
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
    Message::SubmitEvidence(wire.into())
}

fn refusal_code(m: &Message) -> &str {
    match m {
        Message::Refusal(r) => &r.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn never_revoked(_: &[u8; 16], _: u64) -> bool {
    false
}

#[test]
fn verifier_serve_admits_an_associated_card_and_refuses_the_rest() {
    let base = std::env::temp_dir().join(format!("nvstx-verifier-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let _tmp = Tmp(base.clone());

    let root = DevRoot::create(&base.join("dev-root"), IssueTime(now_s())).unwrap();
    let card = Card::new(&base.join("card"), [0x21; 16]);
    let host = Card::new(&base.join("host"), [0x11; 16]);
    let stranger = Card::new(&base.join("stranger"), [0x31; 16]);
    let assoc = base.join("associations");
    fs::write(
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
    let run_file = base.join("serve.run");
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_nv-stx-verifier"))
            .arg("serve")
            .arg("--dir")
            .arg(base.join("dev-root"))
            .arg("--node")
            .arg(host.node.to_text())
            .arg("--listen")
            .arg("127.0.0.1:0")
            .arg("--associations")
            .arg(&assoc)
            .arg("--run-file")
            .arg(&run_file)
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let run = read_run_file(&run_file, &mut server);
    assert!(run.trust_domain.starts_with("dev-"));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // ALLOW: the associated card, for its own node.
        let mut s = connect(&run, &root, &card).await.unwrap();
        let challenge = call(&mut s, 1, &open(card.node_bytes())).await.unwrap();
        let submit = bundle(&card, &challenge);
        let reply = call(&mut s, 2, &submit).await.unwrap();
        let Message::Decision(d) = reply else {
            panic!("expected a decision, got {reply:?}");
        };
        let members = [MemberKey {
            member_id: run.member_id,
            public_key: &run.member_public,
        }];
        let cluster = *dev_cluster(&card.node).unwrap().as_bytes();
        let ctx = VerifyContext {
            trust_domain: &run.trust_domain,
            cluster_id: cluster,
            audience: "svc-issuer",
            expected_kind: DecisionKind::Device,
            now_ms: now_s() * 1000,
            member_keys: &members,
            require_production: false,
            is_revoked: &never_revoked,
            presented_spki_sha256: None,
        };
        let v = verify_decision(&d.decision, &ctx).expect("a consumer verifies the decision");
        assert_eq!(v.signer, run.member_id);
        assert_eq!(v.decision.common.node_id, card.node_bytes());
        assert_eq!(v.decision.common.mode, DecisionMode::Development);
        assert!(
            v.decision.common.claims.is_empty(),
            "DevelopmentNone yields no hardware claim"
        );

        // DENY: the same challenge again (single use, INV-ID-06).
        let again = call(&mut s, 3, &submit).await.unwrap();
        assert_eq!(refusal_code(&again), "ID_EVIDENCE_REPLAY");
        // DENY: a challenge for another node's NodeId (INV-ID-44).
        let other = call(&mut s, 4, &open(host.node_bytes())).await.unwrap();
        assert_eq!(refusal_code(&other), "ID_DEVICE_ASSOCIATION_MISMATCH");
        // PRESERVE: the connection still serves its own node after the refusals.
        let fresh = call(&mut s, 5, &open(card.node_bytes())).await.unwrap();
        assert!(matches!(fresh, Message::Challenge(_)), "{fresh:?}");

        // DENY: the verifier's own node is never admitted by its own signer (INV-ID-41), and no decision bytes leave.
        let mut h = connect(&run, &root, &host).await.unwrap();
        let hc = call(&mut h, 1, &open(host.node_bytes())).await.unwrap();
        let hr = call(&mut h, 2, &bundle(&host, &hc)).await.unwrap();
        assert_eq!(refusal_code(&hr), "ID_SELF_APPROVAL_FORBIDDEN");

        // DENY: an MK with no association completes no call (the server refuses its certificate).
        let refused = match connect(&run, &root, &stranger).await {
            Err(_) => true,
            Ok(mut x) => call(&mut x, 1, &open(stranger.node_bytes())).await.is_err(),
        };
        assert!(refused, "an unassociated MK must not be served");
    });
}

/// `nv-stx-verifier serve` for `host`'s node with `time_source`; the run file at `run_file`.
fn spawn_serve(
    base: &Path,
    host: &Card,
    assoc: &Path,
    run_file: &Path,
    time_source: &str,
) -> Server {
    Server(
        Command::new(env!("CARGO_BIN_EXE_nv-stx-verifier"))
            .arg("serve")
            .arg("--dir")
            .arg(base.join("dev-root"))
            .arg("--node")
            .arg(host.node.to_text())
            .arg("--listen")
            .arg("127.0.0.1:0")
            .arg("--associations")
            .arg(assoc)
            .arg("--run-file")
            .arg(run_file)
            .arg("--time-source")
            .arg(time_source)
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

/// The value of `key` in a run file, if present.
fn run_key(path: &Path, key: &str) -> Option<String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")).map(str::to_owned))
}

/// SEAM-13 CT-ID-37 (the verifier half): with no admitted time source, verifier.api issues no challenge and no
/// decision (`ID_TIME_UNTRUSTED` on both calls) and reports not ready; the same run with the host source admitted
/// (the dev-domain default, §3.15a) still issues both.
#[test]
fn verifier_serve_without_admitted_time_refuses_and_is_not_ready() {
    let base = std::env::temp_dir().join(format!("nvstx-verifier-time-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let _tmp = Tmp(base.clone());

    let root = DevRoot::create(&base.join("dev-root"), IssueTime(now_s())).unwrap();
    let card = Card::new(&base.join("card"), [0x22; 16]);
    let host = Card::new(&base.join("host"), [0x12; 16]);
    let assoc = base.join("associations");
    fs::write(
        &assoc,
        format!(
            "# node fingerprint key_epoch\n{} {} 1\n",
            card.node.to_text(),
            card.pin.fingerprint.display(),
        ),
    )
    .unwrap();
    let none_file = base.join("none.run");
    let host_file = base.join("host.run");
    let mut none_srv = spawn_serve(&base, &host, &assoc, &none_file, "none");
    let none_run = read_run_file(&none_file, &mut none_srv);
    let mut host_srv = spawn_serve(&base, &host, &assoc, &host_file, "host");
    let host_run = read_run_file(&host_file, &mut host_srv);

    // DENY: the run file says not ready, with the reason.
    assert_eq!(run_key(&none_file, "ready").as_deref(), Some("false"));
    assert_eq!(
        run_key(&none_file, "not_ready_reason").as_deref(),
        Some("ID_TIME_UNTRUSTED")
    );
    // ALLOW (control): the admitted host source is ready and gives no reason.
    assert_eq!(run_key(&host_file, "ready").as_deref(), Some("true"));
    assert_eq!(run_key(&host_file, "not_ready_reason"), None);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // DENY: no challenge is issued, and a well-formed bundle for the caller's own node gets no decision.
        let mut s = connect(&none_run, &root, &card).await.unwrap();
        let c = call(&mut s, 1, &open(card.node_bytes())).await.unwrap();
        assert_eq!(refusal_code(&c), "ID_TIME_UNTRUSTED");
        let d = call(&mut s, 2, &bundle_for(&card, [0x77; 16]))
            .await
            .unwrap();
        assert_eq!(refusal_code(&d), "ID_TIME_UNTRUSTED");

        // ALLOW (control, same run): the host source issues a challenge and a decision as before.
        let mut h = connect(&host_run, &root, &card).await.unwrap();
        let challenge = call(&mut h, 1, &open(card.node_bytes())).await.unwrap();
        assert!(matches!(challenge, Message::Challenge(_)), "{challenge:?}");
        let reply = call(&mut h, 2, &bundle(&card, &challenge)).await.unwrap();
        assert!(matches!(reply, Message::Decision(_)), "{reply:?}");
    });
}
