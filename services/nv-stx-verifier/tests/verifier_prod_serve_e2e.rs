//! S5.4 slice 3 (WP-D4-04 task 0, SEAM-13 OD-ID-03 (a)): the production `nv-stx-verifier serve`, in every build (the
//! default `bluefield` features, `--no-default-features --features generic`, and `--all-features`), end to end over a
//! real TLS listener on 127.0.0.1:0 through the built binary.
//!
//! The verifier's leaf is an operator-provisioned file pair (a P-256 leaf of role `verifier` in the production trust
//! domain `prod`, issued by the test's scratch CA `cert::bed_pki`, a dev-dependency only, and its PKCS#8 key, 0600); the
//! cards are real file-backed key stores with `MK` certificates from `cert::issue_mgmt_chain`; every feed counts only
//! when `RevocationView::apply` accepts it under the member key the server published.
//!
//! ALLOW (`production_serve_keeps_the_feed_across_a_restart_and_refuses_admission`): the production serve with the
//! leaf files, `--member-key` and `--journal-raft` starts (run file `mode=production`, `ready=true`); an associated
//! card's `MK` session reads a member-signed snapshot; an approved `MK` rotation in `--associations` (SIGHUP) publishes
//! a `Node` revocation; after a restart on the same journal and member key the snapshot still carries it, at a
//! generation that did not fall. DENY on the same server: `OpenChallenge` and `SubmitEvidence` (a well-formed
//! `DevelopmentNone` bundle signed by the card's `MK`) answer `ID_UNSUPPORTED_EVIDENCE_FORMAT`, and
//! `RequestServiceAdmission` answers `ID_ADMISSION_MISSING`, before any ceremony; the rotated-out `MK` gets no session.
//!
//! DENY (`production_serve_refuses_to_start_without_its_safeguards`): no journal (usage, 64); a leaf key, a member key
//! or a journal directory readable by group or others (INV-ID-58, 78); a development-domain leaf (INV-ID-17, 78,
//! `ID_DEVELOPMENT_MODE_FORBIDDEN`). None of them binds (no run file). A product build's refusal of `--dir` is
//! `tests/serve_refused_without_dev_host_verifier.rs`.
//!
//! S5.4 P2 and P3 (SEAM-19 INV-DEP-45, CT-DEP-44, unit half; the XO's P3 ruling on D35.2: the production serve runs on
//! the `bluefield` profile and on the `generic-host` production profile). The tests above, and the ceremony test,
//! run in every build with a deployment profile: the default features (`bluefield`), `--features generic` and
//! `--all-features` (the generic-host production profile's ALLOW, `ct_dep_44_the_generic_host_profile_starts_the_production_serve`
//! names it); the allow test also refuses the verifier's own card's requests with `ID_SELF_APPROVAL_FORBIDDEN`, ahead
//! of the production refusal. A build with neither profile (the zero-provider verifier, `--no-default-features`)
//! does not start the production serve at all: `ct_dep_44_a_build_without_a_profile_refuses_the_production_serve`
//! (DENY, exit 78, before the member key or the journal exists).
//!
//! S5.4 P3 (SEAM-13 INV-ID-40, INV-ID-41): `production_serve_records_the_bootstrap_ceremony_once`. ALLOW: the serve
//! started with a root-signed bootstrap artefact naming this member, its card and its leaf records the ceremony (run
//! file `ceremony=recorded`, the root pin and the pinned approval key's SPKI digest), and keeps it after a restart
//! without the artefact. DENY: the artefact under another root pin, or naming another listener leaf, refuses the
//! start (78) and records nothing.
//!
//! S5.4 P4 (SEAM-13 §3.22, INV-ID-34): `ct_id_29_a_replaced_card_is_quarantined_and_a_returning_one_stays_so` (card
//! replacement, the old node quarantined across a restart, the new node inheriting nothing).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]
// a build with no deployment profile (the zero-provider verifier) runs only the refusal test, which needs part of the
// harness
#![cfg_attr(
    not(any(feature = "generic", feature = "provider-attest-bf3")),
    allow(dead_code, unused_imports)
)]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nv_stx_identity::cert::bed_pki::{BedCa, LeafUsage, pem};
use nv_stx_identity::cert::{IssueTime, issue_mgmt_chain};
use nv_stx_identity::decision::MemberKey;
use nv_stx_identity::evidence::EvidenceFormat;
use nv_stx_identity::evidence::bundle::{BundleManifest, Collection, seal_bundle};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::revocation::{RevocationView, Subject};
use nv_stx_identity::tls::mgmt::{KeyStoreTlsKey, MgmtPin};
use nv_stx_identity::tls::verifier_api::{VerifierServerCheck, verifier_api_client_config};
use nv_stx_identity::verifier_rpc::{
    FrameHeader, GetRevocationSnapshotRequest, HEADER_LEN, Message, OpenChallengeRequest,
    ServiceAdmissionRequest, decode_body, encode_frame,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{ClusterId, NodeId};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// `nv_stx_runtime::exit::CONFIG` and `USAGE`.
const EXIT_CONFIG: i32 = 78;
const EXIT_USAGE: i32 = 64;
/// The production trust domain (SEAM-13 §3.12).
const PROD: &str = "prod";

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

fn scratch(tag: &str) -> (PathBuf, Tmp) {
    let base =
        std::env::temp_dir().join(format!("nvstx-verifier-prod-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    (base.clone(), Tmp(base))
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

    fn line(&self, epoch: u64) -> String {
        format!(
            "{} {} {epoch}\n",
            self.node.to_text(),
            self.pin.fingerprint.display()
        )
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

/// The operator-provisioned verifier identity: the CA a client anchors on, and the leaf and key files.
struct Pki {
    ca_der: Vec<u8>,
    chain: PathBuf,
    key: PathBuf,
    cluster: ClusterId,
    /// (S5.4 P3) The leaf, DER.
    leaf_der: Vec<u8>,
}

/// A scratch CA and a `verifier` leaf for `host` in `domain` (cluster `[0x0C; 16]`), written as `verifier.pem` and
/// `verifier.key` (0600) under `dir`.
fn provision(dir: &Path, host: &NodeId, domain: &str) -> Pki {
    let now = now_s();
    let ca = BedCa::new("nv-stx verifier test CA", now - 60, now + 3600).unwrap();
    let cluster = ClusterId::from_bytes([0x0C; 16]).unwrap();
    let uri = format!(
        "nvstx://{domain}/{}/node/{}/role/verifier",
        cluster.to_text(),
        host.to_text()
    );
    let leaf = ca
        .issue_leaf_with_uri("verifier", LeafUsage::Server, &uri, now - 60, now + 3600)
        .unwrap();
    let chain = dir.join("verifier.pem");
    fs::write(&chain, pem("CERTIFICATE", &leaf.cert_der)).unwrap();
    let key = dir.join("verifier.key");
    fs::write(&key, pem("PRIVATE KEY", &leaf.key_pkcs8_der)).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    Pki {
        ca_der: ca.cert_der().to_vec(),
        chain,
        key,
        cluster,
        leaf_der: leaf.cert_der.clone(),
    }
}

/// The production command line for `host` on `base`'s files; `journal` is `Some((flag, path))` or none at all.
fn production(
    base: &Path,
    pki: &Pki,
    host: &NodeId,
    run_file: &Path,
    journal: Option<(&str, PathBuf)>,
) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nv-stx-verifier"));
    c.arg("serve")
        .arg("--tls-chain")
        .arg(&pki.chain)
        .arg("--tls-key")
        .arg(&pki.key)
        .arg("--member-key")
        .arg(base.join("member.key"))
        .arg("--node")
        .arg(host.to_text())
        .arg("--listen")
        .arg("127.0.0.1:0")
        .arg("--associations")
        .arg(base.join("associations"))
        .arg("--run-file")
        .arg(run_file);
    if let Some((flag, p)) = journal {
        c.arg(flag).arg(p);
    }
    c.stdin(Stdio::null());
    c
}

struct Run {
    addr: SocketAddr,
    member_id: [u8; 16],
    member_public: Vec<u8>,
    trust_domain: String,
    feed_cluster: [u8; 16],
    mode: String,
    ready: String,
    /// (S5.4 P3) The whole run file.
    text: String,
}

impl Run {
    /// (S5.4 P3) The value of `key` in the run file, if any.
    fn value(&self, key: &str) -> Option<String> {
        self.text
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .map(str::to_owned)
    }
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
                feed_cluster: unhex(&get("feed_cluster_id")).try_into().unwrap(),
                mode: get("mode"),
                ready: get("ready"),
                text: text.clone(),
            };
        }
        if let Some(status) = server.0.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut e) = server.0.stderr.take() {
                use std::io::Read as _;
                let _ = e.read_to_string(&mut err);
            }
            panic!("harness: serve exited before binding: {status}: {err} (NO DATA)");
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "harness: serve never wrote its run file (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

async fn connect(run: &Run, pki: &Pki, card: &Card) -> std::io::Result<TlsStream<TcpStream>> {
    let check = VerifierServerCheck::from_root(
        &CertificateDer::from(pki.ca_der.clone()),
        &run.trust_domain,
    )
    .unwrap();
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

fn refusal_code(m: &Message) -> &str {
    match m {
        Message::Refusal(r) => &r.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The snapshot a session reads, installed in a fresh view under the run's member key.
async fn snapshot(s: &mut TlsStream<TcpStream>, id: u64, run: &Run) -> RevocationView {
    let m = call(
        s,
        id,
        &Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {}),
    )
    .await
    .unwrap();
    let Message::RevocationFeed(f) = m else {
        panic!("expected a feed message, got {m:?}");
    };
    let members = [MemberKey {
        member_id: run.member_id,
        public_key: &run.member_public,
    }];
    let mut view = RevocationView::new(&run.trust_domain, run.feed_cluster);
    view.apply(&f.feed, &members)
        .expect("a member-signed snapshot");
    view
}

/// The card's well-formed `DevelopmentNone` bundle naming `challenge_id`.
fn bundle_for(card: &Card, challenge_id: [u8; 16]) -> Message {
    let m = BundleManifest {
        evidence_id: [0x5A; 16],
        challenge_id,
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
    Message::SubmitEvidence(wire.into())
}

#[cfg(any(feature = "generic", feature = "provider-attest-bf3"))]
#[test]
fn production_serve_keeps_the_feed_across_a_restart_and_refuses_admission() {
    let (base, _tmp) = scratch("allow");
    let card = Card::new(&base.join("card"), [0x21; 16]);
    let host = NodeId::from_bytes([0x11; 16]).unwrap();
    // (S5.4 P2) the verifier's own card, associated: its requests are refused as its own, not as the ceremony's
    let own = Card::new(&base.join("own"), *host.as_bytes());
    let pki = provision(&base, &host, PROD);
    fs::write(
        base.join("associations"),
        format!("{}{}", card.line(1), own.line(1)),
    )
    .unwrap();
    let journal = || Some(("--journal-raft", base.join("verifier.raft")));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let run_file = base.join("serve-1.run");
    let mut server = Server(
        production(&base, &pki, &host, &run_file, journal())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let run = read_run_file(&run_file, &mut server);
    // ALLOW: the production mode, ready, in the leaf's trust domain and cluster
    assert_eq!(run.mode, "production");
    assert_eq!(run.ready, "true");
    assert_eq!(run.trust_domain, PROD);
    assert_eq!(&run.feed_cluster, pki.cluster.as_bytes());

    // a rotated MK for the card's node: the administrator's approval below publishes the revocation
    let rotated = Card::new(&base.join("card-rotated"), [0x21; 16]);
    let generation_before = rt.block_on(async {
        let mut s = connect(&run, &pki, &card).await.unwrap();
        // ALLOW: the associated card's MK session reads a member-signed snapshot; nothing is revoked yet
        let view = snapshot(&mut s, 1, &run).await;
        assert!(view.entries().is_empty(), "{:?}", view.entries());

        // DENY: every admission request, before any ceremony; the session stays usable
        let open = Message::OpenChallenge(OpenChallengeRequest {
            node_id: card.node.as_bytes().to_vec(),
            purpose: 1,
            formats_supported: vec![EvidenceFormat::DevelopmentNone.code()],
        });
        let r = call(&mut s, 2, &open).await.unwrap();
        assert_eq!(refusal_code(&r), "ID_UNSUPPORTED_EVIDENCE_FORMAT");
        let r = call(&mut s, 3, &bundle_for(&card, [0x77; 16]))
            .await
            .unwrap();
        assert_eq!(refusal_code(&r), "ID_UNSUPPORTED_EVIDENCE_FORMAT");
        let service = Message::ServiceAdmission(ServiceAdmissionRequest {
            service_key: vec![4; 65],
            pop: vec![5; 64],
            role: u64::from(ServiceRole::Storage.code()),
            qualifier: String::new(),
            device_decision: vec![6; 32],
            config_generation: 1,
        });
        let r = call(&mut s, 4, &service).await.unwrap();
        assert_eq!(refusal_code(&r), "ID_ADMISSION_MISSING");
        // DENY (S5.4 P2, SEAM-19 INV-DEP-45): the verifier's own card is refused as its own card first, ahead of the
        // production refusal, so the rule stays when the ceremony opens admission
        let mut h = connect(&run, &pki, &own).await.unwrap();
        let own_open = Message::OpenChallenge(OpenChallengeRequest {
            node_id: own.node.as_bytes().to_vec(),
            purpose: 1,
            formats_supported: vec![EvidenceFormat::DevelopmentNone.code()],
        });
        let r = call(&mut h, 1, &own_open).await.unwrap();
        assert_eq!(refusal_code(&r), "ID_SELF_APPROVAL_FORBIDDEN");
        let r = call(&mut h, 2, &bundle_for(&own, [0x77; 16]))
            .await
            .unwrap();
        assert_eq!(refusal_code(&r), "ID_SELF_APPROVAL_FORBIDDEN");
        // still serving the feed on the same session after the refusals
        snapshot(&mut s, 5, &run).await.generation().unwrap()
    });

    // ALLOW: the administrator approves the rotated MK at key epoch 2 (SIGHUP reload): a Node entry is published
    fs::write(base.join("associations"), rotated.line(2)).unwrap();
    let hup = Command::new("kill")
        .arg("-HUP")
        .arg(server.0.id().to_string())
        .status()
        .unwrap();
    assert!(hup.success(), "harness: kill -HUP (NO DATA)");
    let expected = Subject::Node {
        node_id: *card.node.as_bytes(),
        below_key_epoch: Some(2),
    };
    let published = rt.block_on(async {
        let start = Instant::now();
        loop {
            // the rotated MK is the associated one once the reload is in; before it, its handshake fails
            if let Ok(mut s) = connect(&run, &pki, &rotated).await {
                let ask = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
                if let Ok(Message::RevocationFeed(_)) = call(&mut s, 1, &ask).await {
                    let view = snapshot(&mut s, 2, &run).await;
                    if !view.entries().is_empty() {
                        return view;
                    }
                }
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "the reload never published the revocation"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    assert_eq!(published.entries().len(), 1);
    assert_eq!(published.entries()[0].subject, expected);
    assert!(published.generation().unwrap() > generation_before);
    // DENY: the rotated-out MK gets no session (or none that answers)
    rt.block_on(async {
        if let Ok(mut s) = connect(&run, &pki, &card).await {
            assert!(
                call(
                    &mut s,
                    1,
                    &Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {})
                )
                .await
                .is_err(),
                "the old MK's handshake must fail"
            );
        }
    });
    let generation_published = published.generation().unwrap();
    drop(server);

    // ALLOW: the restart on the same journal and member key still serves the revocation
    let run_file = base.join("serve-2.run");
    let mut server = Server(
        production(&base, &pki, &host, &run_file, journal())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let run2 = read_run_file(&run_file, &mut server);
    assert_eq!(run2.member_id, run.member_id, "the same member");
    assert_eq!(run2.member_public, run.member_public);
    rt.block_on(async {
        let mut s = connect(&run2, &pki, &rotated).await.unwrap();
        let view = snapshot(&mut s, 1, &run2).await;
        assert_eq!(
            view.entries().len(),
            1,
            "the revocation survived the restart"
        );
        assert_eq!(view.entries()[0].subject, expected);
        assert!(view.generation().unwrap() >= generation_published);
        // DENY, after the restart too
        let open = Message::OpenChallenge(OpenChallengeRequest {
            node_id: rotated.node.as_bytes().to_vec(),
            purpose: 1,
            formats_supported: vec![EvidenceFormat::DevelopmentNone.code()],
        });
        let r = call(&mut s, 2, &open).await.unwrap();
        assert_eq!(refusal_code(&r), "ID_UNSUPPORTED_EVIDENCE_FORMAT");
    });
}

/// Runs `c` to its end (at most 30 s; killed on drop otherwise) and returns its exit code and stderr; it must not bind
/// (`run_file` stays absent).
fn refused(mut c: Command, run_file: &Path) -> Refusal {
    use std::io::Read as _;
    let mut child = Server(
        c.stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.0.try_wait().unwrap() {
            break s;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "serve kept running: it must refuse at start"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    child
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(!run_file.exists(), "serve bound and wrote its run file");
    Refusal {
        code: status.code(),
        stderr,
    }
}

/// How a start was refused.
struct Refusal {
    code: Option<i32>,
    stderr: String,
}

#[cfg(any(feature = "generic", feature = "provider-attest-bf3"))]
#[test]
fn production_serve_refuses_to_start_without_its_safeguards() {
    let (base, _tmp) = scratch("deny");
    let card = Card::new(&base.join("card"), [0x21; 16]);
    let host = NodeId::from_bytes([0x11; 16]).unwrap();
    let pki = provision(&base, &host, PROD);
    fs::write(base.join("associations"), card.line(1)).unwrap();
    let run_file = base.join("serve.run");
    let raft = || Some(("--journal-raft", base.join("verifier.raft")));
    let stderr = |o: &Refusal| o.stderr.clone();

    // DENY: no journal: a published revocation must survive a restart (usage)
    let o = refused(production(&base, &pki, &host, &run_file, None), &run_file);
    assert_eq!(o.code, Some(EXIT_USAGE), "{}", stderr(&o));
    assert!(stderr(&o).contains("journal"), "{}", stderr(&o));

    // DENY (INV-ID-58): the leaf key readable by group or others
    fs::set_permissions(&pki.key, fs::Permissions::from_mode(0o640)).unwrap();
    let o = refused(production(&base, &pki, &host, &run_file, raft()), &run_file);
    assert_eq!(o.code, Some(EXIT_CONFIG), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("--tls-key") && stderr(&o).contains("readable by group or others"),
        "{}",
        stderr(&o)
    );
    fs::set_permissions(&pki.key, fs::Permissions::from_mode(0o600)).unwrap();

    // DENY (INV-ID-58): the member key readable by group or others
    let member = base.join("member.key");
    fs::write(&member, b"not used").unwrap();
    fs::set_permissions(&member, fs::Permissions::from_mode(0o644)).unwrap();
    let o = refused(production(&base, &pki, &host, &run_file, raft()), &run_file);
    assert_eq!(o.code, Some(EXIT_CONFIG), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("member key") && stderr(&o).contains("readable by group or others"),
        "{}",
        stderr(&o)
    );
    fs::remove_file(&member).unwrap();

    // DENY (INV-ID-58): the journal directory open to group or others
    let open_dir = base.join("open.raft");
    fs::create_dir(&open_dir).unwrap();
    fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let o = refused(
        production(
            &base,
            &pki,
            &host,
            &run_file,
            Some(("--journal-raft", open_dir.clone())),
        ),
        &run_file,
    );
    assert_eq!(o.code, Some(EXIT_CONFIG), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("open.raft") && stderr(&o).contains("group or others"),
        "{}",
        stderr(&o)
    );

    // DENY (INV-ID-17): a development-domain leaf in the production mode
    let dev_dir = base.join("dev-pki");
    fs::create_dir(&dev_dir).unwrap();
    let dev_pki = provision(&dev_dir, &host, "dev-0123456789abcdef");
    let o = refused(
        production(&base, &dev_pki, &host, &run_file, raft()),
        &run_file,
    );
    assert_eq!(o.code, Some(EXIT_CONFIG), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("ID_DEVELOPMENT_MODE_FORBIDDEN"),
        "{}",
        stderr(&o)
    );

    // DENY: a leaf for another node than --node
    let other = NodeId::from_bytes([0x12; 16]).unwrap();
    let other_dir = base.join("other-pki");
    fs::create_dir(&other_dir).unwrap();
    let other_pki = provision(&other_dir, &other, PROD);
    let o = refused(
        production(&base, &other_pki, &host, &run_file, raft()),
        &run_file,
    );
    assert_eq!(o.code, Some(EXIT_CONFIG), "{}", stderr(&o));
    assert!(stderr(&o).contains("--node"), "{}", stderr(&o));

    // DENY (S5.4 P1, INV-ID-58): a --member-approvals directory open to group or others refuses the start
    let admin = aws_lc_rs::signature::EcdsaKeyPair::generate(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
    )
    .unwrap();
    // a P-256 SubjectPublicKeyInfo: its fixed DER prefix, then the uncompressed point
    let mut spki = unhex("3059301306072a8648ce3d020106082a8648ce3d030107034200");
    spki.extend_from_slice(aws_lc_rs::signature::KeyPair::public_key(&admin).as_ref());
    let admin_key = base.join("admin.pem");
    fs::write(&admin_key, pem("PUBLIC KEY", &spki)).unwrap();
    fs::set_permissions(&admin_key, fs::Permissions::from_mode(0o600)).unwrap();
    let approvals = base.join("approvals");
    fs::create_dir(&approvals).unwrap();
    fs::set_permissions(&approvals, fs::Permissions::from_mode(0o755)).unwrap();
    let with_approvals = || {
        let mut c = production(&base, &pki, &host, &run_file, raft());
        c.arg("--member-approvals")
            .arg(&approvals)
            .arg("--admin-approval-key")
            .arg(&admin_key);
        c
    };
    let o = refused(with_approvals(), &run_file);
    assert_eq!(o.code, Some(EXIT_CONFIG), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("--member-approvals") && stderr(&o).contains("group or others"),
        "{}",
        stderr(&o)
    );
    fs::set_permissions(&approvals, fs::Permissions::from_mode(0o700)).unwrap();

    // ALLOW (control): the same command line with the safeguards in place (a private approvals directory) starts and
    // binds
    let mut server = Server(with_approvals().stderr(Stdio::piped()).spawn().unwrap());
    let run = read_run_file(&run_file, &mut server);
    assert_eq!(run.mode, "production");
}

/// S5.4 P3 (XO ruling on D35.2), SEAM-19 INV-DEP-45 / CT-DEP-44 (unit half): the `generic-host` production profile (the
/// `generic` feature) runs the production serve. ALLOW (was P2's exit-78 DENY): the complete production command line
/// starts, binds and serves in mode `production`, with the member key and the journal created; every admission
/// guarantee is the one the `bluefield` build has (the own-card refusal first and the ceremony gate:
/// `production_serve_keeps_the_feed_across_a_restart_and_refuses_admission`, which runs in this build too).
#[cfg(feature = "generic")]
#[test]
fn ct_dep_44_the_generic_host_profile_starts_the_production_serve() {
    let (base, _tmp) = scratch("generic");
    let card = Card::new(&base.join("card"), [0x21; 16]);
    let host = NodeId::from_bytes([0x11; 16]).unwrap();
    let pki = provision(&base, &host, PROD);
    fs::write(base.join("associations"), card.line(1)).unwrap();
    let run_file = base.join("serve.run");
    let raft = base.join("verifier.raft");
    let mut server = Server(
        production(
            &base,
            &pki,
            &host,
            &run_file,
            Some(("--journal-raft", raft.clone())),
        )
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
    );
    let run = read_run_file(&run_file, &mut server);
    assert_eq!(run.mode, "production");
    assert_eq!(run.trust_domain, PROD);
    assert_eq!(run.value("ceremony").as_deref(), Some("none"));
    assert!(raft.exists() && base.join("member.key").exists());
}

/// S5.4 P3 (review L2), SEAM-19 INV-DEP-45 / CT-DEP-44 (unit half): a build with no deployment profile (the
/// zero-provider verifier, `--no-default-features`: neither `bluefield` nor `generic-host`) never runs the production
/// serve; the product has no runtime BlueField signal the verifier could use instead. DENY: the complete production
/// command line with every safeguard in place exits 78 naming INV-DEP-45, never binds (no run file), and is refused
/// before the member key or the journal is touched (neither exists afterwards). ALLOW halves: the same command line
/// serves in a profiled build (the tests above), and every build serves a development trust domain.
#[cfg(not(any(feature = "generic", feature = "provider-attest-bf3")))]
#[test]
fn ct_dep_44_a_build_without_a_profile_refuses_the_production_serve() {
    let (base, _tmp) = scratch("unprofiled");
    let card = Card::new(&base.join("card"), [0x21; 16]);
    let host = NodeId::from_bytes([0x11; 16]).unwrap();
    let pki = provision(&base, &host, PROD);
    fs::write(base.join("associations"), card.line(1)).unwrap();
    let run_file = base.join("serve.run");
    let raft = base.join("verifier.raft");
    let o = refused(
        production(
            &base,
            &pki,
            &host,
            &run_file,
            Some(("--journal-raft", raft.clone())),
        ),
        &run_file,
    );
    assert_eq!(o.code, Some(EXIT_CONFIG), "{}", o.stderr);
    assert!(
        o.stderr.contains("SEAM-19 INV-DEP-45") && o.stderr.contains("zero-provider"),
        "{}",
        o.stderr
    );
    assert!(!raft.exists(), "the journal was opened before the refusal");
    assert!(
        !base.join("member.key").exists(),
        "the member key was drawn before the refusal"
    );
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// S5.4 P3, the bootstrap ceremony through the built binary (module docs). The root and the administrator key are
/// generated here and never leave the test.
#[cfg(any(feature = "generic", feature = "provider-attest-bf3"))]
#[test]
fn production_serve_records_the_bootstrap_ceremony_once() {
    use nv_stx_identity::cert::bed_pki::BedRoot;
    use nv_stx_identity::member_approval::p256_spki_sha256;
    use nv_stx_identity::trust::cert_spki_sha256;
    use nv_stx_identity::verifier_bootstrap::{VerifierBootstrap, sign_verifier_bootstrap};

    let (base, _tmp) = scratch("ceremony");
    let card = Card::new(&base.join("card"), [0x21; 16]);
    let host = NodeId::from_bytes([0x11; 16]).unwrap();
    let pki = provision(&base, &host, PROD);
    fs::write(base.join("associations"), card.line(1)).unwrap();
    let raft = || Some(("--journal-raft", base.join("verifier.raft")));
    // a first start learns the member (its key file persists) and has no ceremony
    let run_file = base.join("serve-0.run");
    let mut server = Server(
        production(&base, &pki, &host, &run_file, raft())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let run = read_run_file(&run_file, &mut server);
    assert_eq!(run.value("ceremony").as_deref(), Some("none"));
    drop(server);
    // the security administrator's root-signed artefact naming this member, its card and its leaf
    let root = BedRoot::new().unwrap();
    let admin = aws_lc_rs::signature::EcdsaKeyPair::generate(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
    )
    .unwrap();
    let admin_point: [u8; 65] = aws_lc_rs::signature::KeyPair::public_key(&admin)
        .as_ref()
        .try_into()
        .unwrap();
    let now_ms = now_s() * 1_000;
    let artefact = |leaf: [u8; 32]| VerifierBootstrap {
        trust_domain: PROD.to_owned(),
        cluster_id: *pki.cluster.as_bytes(),
        node_id: *host.as_bytes(),
        member_id: run.member_id,
        member_key_spki_sha256: p256_spki_sha256(&run.member_public),
        raft_node: 1,
        admin_approval_key: admin_point,
        issued_at_ms: now_ms - 60_000,
        not_after_ms: now_ms + 3_600_000,
        listener_leaf_spki_sha256: leaf,
    };
    let leaf = cert_spki_sha256(&pki.leaf_der).unwrap();
    let write = |name: &str, b: &VerifierBootstrap| {
        let p = base.join(name);
        let bytes = sign_verifier_bootstrap(b, root.cert_der(), |tbs| root.sign(tbs)).unwrap();
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        p
    };
    let good = write("bootstrap.cose", &artefact(leaf));
    let other_leaf = write("bootstrap-other-leaf.cose", &artefact([0xB2; 32]));
    let with = |run_file: &Path, file: &Path, pin: &[u8; 32]| {
        let mut c = production(&base, &pki, &host, run_file, raft());
        c.arg("--bootstrap-artefact")
            .arg(file)
            .arg("--bootstrap-root-pin")
            .arg(hex(pin));
        c
    };
    // DENY: another root pin, another listener leaf: the start is refused and nothing is recorded
    let deny_run = base.join("serve-deny.run");
    let other_pin = BedRoot::new().unwrap().pin();
    for (what, file, pin) in [
        ("another root", &good, &other_pin),
        ("another leaf", &other_leaf, &root.pin()),
    ] {
        let o = refused(with(&deny_run, file, pin), &deny_run);
        assert_eq!(o.code, Some(EXIT_CONFIG), "{what}: {}", o.stderr);
        assert!(
            o.stderr.contains("ID_CERT_CHAIN_INVALID"),
            "{what}: {}",
            o.stderr
        );
    }
    let run_file = base.join("serve-after-deny.run");
    let mut server = Server(
        production(&base, &pki, &host, &run_file, raft())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let r = read_run_file(&run_file, &mut server);
    assert_eq!(
        r.value("ceremony").as_deref(),
        Some("none"),
        "nothing recorded"
    );
    drop(server);
    // ALLOW: the artefact records the ceremony
    let run_file = base.join("serve-1.run");
    let mut server = Server(
        with(&run_file, &good, &root.pin())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let run1 = read_run_file(&run_file, &mut server);
    assert_eq!(run1.member_id, run.member_id, "the same member");
    assert_eq!(run1.value("ceremony").as_deref(), Some("recorded"));
    assert_eq!(run1.value("bootstrap_root_pin"), Some(hex(&root.pin())));
    assert_eq!(
        run1.value("admin_approval_key_spki_sha256"),
        Some(hex(&p256_spki_sha256(&admin_point)))
    );
    assert_eq!(run1.value("bootstrap_founder"), Some(hex(&run.member_id)));
    drop(server);
    // ALLOW: a restart without the artefact keeps the ceremony; the same artefact again changes nothing
    for (name, cmd) in [
        (
            "serve-2.run",
            production(&base, &pki, &host, &base.join("serve-2.run"), raft()),
        ),
        (
            "serve-3.run",
            with(&base.join("serve-3.run"), &good, &root.pin()),
        ),
    ] {
        let mut cmd = cmd;
        let mut server = Server(cmd.stderr(Stdio::piped()).spawn().unwrap());
        let r = read_run_file(&base.join(name), &mut server);
        assert_eq!(r.value("ceremony").as_deref(), Some("recorded"), "{name}");
        assert_eq!(r.value("bootstrap_root_pin"), Some(hex(&root.pin())));
    }
}

/// Sends SIGHUP to `server` (the administrator's approval step).
fn hangup(server: &Server) {
    let hup = Command::new("kill")
        .arg("-HUP")
        .arg(server.0.id().to_string())
        .status()
        .unwrap();
    assert!(hup.success(), "harness: kill -HUP (NO DATA)");
}

/// `card`'s answer to `OpenChallenge` once its `MK` session is up and answers (within 20 s: an associations reload in
/// flight), or `None` while its handshake is refused.
async fn open_answer(run: &Run, pki: &Pki, card: &Card) -> Option<Message> {
    let mut s = connect(run, pki, card).await.ok()?;
    let open = Message::OpenChallenge(OpenChallengeRequest {
        node_id: card.node.as_bytes().to_vec(),
        purpose: 1,
        formats_supported: vec![EvidenceFormat::DevelopmentNone.code()],
    });
    call(&mut s, 1, &open).await.ok()
}

/// S5.4 P4 (WP-D4-04 tasks 6 and 7; SEAM-13 §3.22, INV-ID-13, INV-ID-34; CT-ID-29's verifier half on one host: engine
/// evidence, never multi-card), through the built binary in every build with a deployment profile. ALLOW: the
/// administrator approves card B (a new `NodeId` with its own `MK`) replacing card A (`replaces=` on B's associations
/// line, SIGHUP): the member-signed snapshot carries one `Node` entry revoking A whole with reason 2 (node replaced); B's
/// `MK` session reads the feed and its `OpenChallenge` gets past the quarantine to the production mode's own answer
/// (`ID_UNSUPPORTED_EVIDENCE_FORMAT`, no production policy yet), so B inherits nothing of A's revocation. DENY: A's
/// `MK` gets no session once replaced; when A returns (listed again, SIGHUP) its `OpenChallenge` and `SubmitEvidence`
/// answer `ID_ADMISSION_REVOKED` and its feed read `ID_ROLE_MISMATCH`, and after a restart on the same journal A is
/// still quarantined while B is not.
#[cfg(any(feature = "generic", feature = "provider-attest-bf3"))]
#[test]
fn ct_id_29_a_replaced_card_is_quarantined_and_a_returning_one_stays_so() {
    let (base, _tmp) = scratch("replace");
    let old = Card::new(&base.join("card-a"), [0x21; 16]);
    let new = Card::new(&base.join("card-b"), [0x22; 16]);
    let host = NodeId::from_bytes([0x11; 16]).unwrap();
    let pki = provision(&base, &host, PROD);
    let assoc = base.join("associations");
    fs::write(&assoc, old.line(1)).unwrap();
    let journal = || Some(("--journal-raft", base.join("verifier.raft")));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let run_file = base.join("serve-1.run");
    let mut server = Server(
        production(&base, &pki, &host, &run_file, journal())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let run = read_run_file(&run_file, &mut server);
    let quarantined = Subject::Node {
        node_id: *old.node.as_bytes(),
        below_key_epoch: None,
    };
    rt.block_on(async {
        // control: before the replacement A is answered by the production mode itself
        let r = open_answer(&run, &pki, &old).await.unwrap();
        assert_eq!(refusal_code(&r), "ID_UNSUPPORTED_EVIDENCE_FORMAT");
    });

    // ALLOW: the administrator approves B replacing A
    let b_line = format!(
        "{} {} 1 replaces={}\n",
        new.node.to_text(),
        new.pin.fingerprint.display(),
        old.node.to_text()
    );
    fs::write(&assoc, &b_line).unwrap();
    hangup(&server);
    let view = rt.block_on(async {
        let start = Instant::now();
        loop {
            if let Ok(mut s) = connect(&run, &pki, &new).await {
                let ask = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
                if let Ok(Message::RevocationFeed(_)) = call(&mut s, 1, &ask).await {
                    break snapshot(&mut s, 2, &run).await;
                }
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "the reload never associated the replacement"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    assert_eq!(view.entries().len(), 1, "{:?}", view.entries());
    assert_eq!(view.entries()[0].subject, quarantined);
    assert_eq!(view.entries()[0].reason, 2, "reason 2: node replaced");
    rt.block_on(async {
        // ALLOW: B is past the quarantine; the production mode answers it as any admitted-to-ask card
        let r = open_answer(&run, &pki, &new).await.unwrap();
        assert_eq!(refusal_code(&r), "ID_UNSUPPORTED_EVIDENCE_FORMAT");
        // DENY: A, replaced, has no session that answers
        assert!(open_answer(&run, &pki, &old).await.is_none(), "A's MK");
    });

    // DENY: A returns (the operator lists it again; B's approval line is done and a replaced node is never listed beside
    // its replacement's replaces=): quarantined, with the named reason
    fs::write(&assoc, format!("{}{}", new.line(1), old.line(1))).unwrap();
    hangup(&server);
    let returning = |run: &Run| {
        rt.block_on(async {
            let start = Instant::now();
            loop {
                if let Some(r) = open_answer(run, &pki, &old).await {
                    let mut s = connect(run, &pki, &old).await.unwrap();
                    let submit = call(&mut s, 1, &bundle_for(&old, [0x77; 16]))
                        .await
                        .unwrap();
                    let ask = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
                    let feed = call(&mut s, 2, &ask).await.unwrap();
                    break (r, submit, feed);
                }
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "the reload never associated the returning card"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
    };
    let (open, submit, feed) = returning(&run);
    assert_eq!(refusal_code(&open), "ID_ADMISSION_REVOKED");
    assert_eq!(refusal_code(&submit), "ID_ADMISSION_REVOKED");
    assert_eq!(refusal_code(&feed), "ID_ROLE_MISMATCH");
    drop(server);

    // DENY after a restart on the same journal: A still quarantined; ALLOW: B is not
    let run_file = base.join("serve-2.run");
    let mut server = Server(
        production(&base, &pki, &host, &run_file, journal())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let run2 = read_run_file(&run_file, &mut server);
    let (open, submit, _) = returning(&run2);
    assert_eq!(refusal_code(&open), "ID_ADMISSION_REVOKED");
    assert_eq!(refusal_code(&submit), "ID_ADMISSION_REVOKED");
    rt.block_on(async {
        let r = open_answer(&run2, &pki, &new).await.unwrap();
        assert_eq!(refusal_code(&r), "ID_UNSUPPORTED_EVIDENCE_FORMAT");
        let mut s = connect(&run2, &pki, &new).await.unwrap();
        let view = snapshot(&mut s, 1, &run2).await;
        assert_eq!(view.entries().len(), 1, "no second entry at the restart");
        assert_eq!(view.entries()[0].subject, quarantined);
    });
}
