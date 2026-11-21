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
//!
//! Slice 2 (`RequestServiceAdmission`, XO ruling (i)). ALLOW: the card's `agent` leaf with its current device decision
//! gets a `kms` service decision a peer verifies (key bound to the issued leaf) and a leaf chaining to the development
//! root. DENY: role `verifier`; no device decision; a proof made for another role; `OpenChallenge` on the agent
//! session; `RequestServiceAdmission` on the `MK` session; an unassociated node's agent leaf. An expired device decision
//! is serve's unit test `a_service_admission_needs_a_current_device_decision_of_this_member` (24 h validity). The
//! agent's identity is made by `DevRoot::issue_agent_identity`, the function the agent's `DevMode` calls at mode entry.
//! The own-node refusal on the service path is the signer's (no device decision for the verifier's own node can
//! exist): `crates/nv-stx-identity/tests/ct_id_06_41_signer.rs`, `ct_id_06_41_signer_refuses_a_service_decision_...`.
//!
//! S5.4 P2 (SEAM-19 INV-DEP-45, CT-DEP-44, unit half). DENY: every admission request on a session of the verifier's
//! own node (its `MK`'s `OpenChallenge` and `SubmitEvidence`, its agent leaf's `RequestServiceAdmission`) answers
//! `ID_SELF_APPROVAL_FORBIDDEN` before any challenge, bundle or device decision is read. ALLOW: another card is still
//! challenged and admitted on the same server. Under `--all-features` (which holds `generic`) this file is also the
//! ALLOW half of the host-profile rule: a generic-host build serves a development trust domain.
//!
//! Slice (a) (the revocation feed, SEAM-13 §3.16, WP-D3-17 task 2). ALLOW: the agent session's snapshot verifies under
//! the published member key and installs in a `RevocationView`; `WatchRevocations` sends a heartbeat, then the delta of
//! the next admission. DENY: after a second `kms` admission of the same node, `RevocationView::verify_decision` refuses
//! the first decision with `ID_ADMISSION_REVOKED` (PRESERVE: the second verifies); a feed no current member key signed;
//! a delta whose base is not the held generation. An unknown or reserved subject code is the identity unit test
//! `an_unknown_or_unsupported_subject_is_refused_never_skipped` (this server never emits one).
//!
//! S4.17 (XO rulings, 13 November 2026): an associated, unrevoked node's `MK` session reads the feed. ALLOW: the
//! card's snapshot installs in a view and a watch answers member-signed; so do the verifier's own node's, associated
//! but never admitted (association alone opens the feed); a renewal keeps the node's one device lineage. DENY: an
//! unassociated `MK` gets no session (a feed read included); an associated `MK` calling `RequestServiceAdmission`. An
//! `MK` revoked by node or by device lineage is the serve unit test
//! `s4_17_an_mk_reads_the_feed_only_for_an_associated_unrevoked_node` (no route revokes a node or a lineage yet).
//!
//! `serve` exists only with the feature `dev-host-verifier` (operator ruling q74 (c)), so this file is compiled only
//! there: `cargo test -p nv-stx-verifier --features dev-host-verifier`, or ci's `--all-features` feature-package step.
//! The default build's refusal is `tests/serve_refused_without_dev_host_verifier.rs`.
//!
//! S5.4 P4 (SEAM-13 INV-ID-47): `inv_id_47_a_platform_change_needs_a_fresh_device_admission`: only the node's latest
//! device decision admits a service, and none from before a declared platform change.
#![cfg(feature = "dev-host-verifier")]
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

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::cert::dev_root::{DevRoot, dev_cluster, pop_message, svc_pop_message};
use nv_stx_identity::cert::{IssueTime, issue_mgmt_chain};
use nv_stx_identity::decision::{
    DecisionError, DecisionKind, DecisionMode, MemberKey, NamespaceScope, VerifyContext,
    verify_decision,
};
use nv_stx_identity::evidence::EvidenceFormat;
use nv_stx_identity::evidence::bundle::{BundleManifest, Collection, seal_bundle};
use nv_stx_identity::evidence::wire::decode_challenge;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_identity::peer_binding::{leaf_spki, leaf_spki_sha256};
use nv_stx_identity::revocation::{FeedError, RevocationView, Subject, verify_feed};
use nv_stx_identity::tls::mgmt::{KeyStoreTlsKey, MgmtPin};
use nv_stx_identity::tls::verifier_api::{VerifierServerCheck, verifier_api_client_config};
use nv_stx_identity::verifier_rpc::{
    FrameHeader, GetRevocationSnapshotRequest, HEADER_LEN, Message, OpenChallengeRequest,
    ServiceAdmissionRequest, ServiceAdmissionResponse, WatchRevocationsRequest, decode_body,
    encode_frame,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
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
    feed_cluster: [u8; 16],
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
    recv(s, id).await
}

/// The next frame on `s`, which must answer request `id`.
async fn recv(s: &mut TlsStream<TcpStream>, id: u64) -> std::io::Result<Message> {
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
            .arg("--heartbeat-ms")
            .arg("200")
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
        // S4.17: a renewal stays in the node's one device lineage (§3.10 key 3) at a higher generation, the lineage
        // the MK feed gate checks.
        let Message::Decision(renewed) = call(&mut s, 6, &bundle(&card, &fresh)).await.unwrap()
        else {
            panic!("expected the renewed decision");
        };
        let rv = verify_decision(&renewed.decision, &ctx).expect("the renewal verifies");
        assert_eq!(
            rv.decision.common.admission_id,
            v.decision.common.admission_id
        );
        assert!(rv.decision.common.generation > v.decision.common.generation);

        // DENY (S5.4 P2, SEAM-19 INV-DEP-45, CT-DEP-44; SEAM-13 INV-ID-41): the verifier's own card is never admitted
        // by it, and the refusal comes first: no challenge is issued for it, a well-formed bundle for it is refused
        // before the bundle is opened or its challenge looked up (an unknown challenge id would otherwise answer
        // ID_CHALLENGE_*), and no decision bytes leave.
        let mut h = connect(&run, &root, &host).await.unwrap();
        let hc = call(&mut h, 1, &open(host.node_bytes())).await.unwrap();
        assert_eq!(refusal_code(&hc), "ID_SELF_APPROVAL_FORBIDDEN");
        let hr = call(&mut h, 2, &bundle_for(&host, [0x77; 16]))
            .await
            .unwrap();
        assert_eq!(refusal_code(&hr), "ID_SELF_APPROVAL_FORBIDDEN");
        // DENY: the own card's agent leaf asking service admission is refused first too, before its device decision is
        // read (an empty one would otherwise answer ID_ADMISSION_MISSING) or the worker checks its proof
        let mut ha = connect_as(&run, &root, agent_leaf(&root, &host.node))
            .await
            .unwrap();
        let own_service = Message::ServiceAdmission(ServiceAdmissionRequest {
            service_key: vec![4; 65],
            pop: vec![5; 64],
            role: u64::from(ServiceRole::Kms.code()),
            qualifier: String::new(),
            device_decision: Vec::new(),
            config_generation: 1,
        });
        let hs = call(&mut ha, 1, &own_service).await.unwrap();
        assert_eq!(refusal_code(&hs), "ID_SELF_APPROVAL_FORBIDDEN");
        // ALLOW (same server, after the refusals): another card is still admitted
        let again = call(&mut s, 7, &open(card.node_bytes())).await.unwrap();
        assert!(matches!(again, Message::Challenge(_)), "{again:?}");
        // (S5.4 P4, INV-ID-47) the card's latest device decision: only it admits a service below
        let Message::Decision(d) = call(&mut s, 8, &bundle(&card, &again)).await.unwrap() else {
            panic!("expected the other card's decision");
        };

        // DENY: an MK with no association gets no session (the server refuses its certificate at the handshake): no
        // call is answered, a challenge or (S4.17) a feed read alike.
        let snapshot0 = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
        for m in [open(stranger.node_bytes()), snapshot0] {
            let refused = match connect(&run, &root, &stranger).await {
                Err(_) => true,
                Ok(mut x) => call(&mut x, 1, &m).await.is_err(),
            };
            assert!(refused, "an unassociated MK must not get a session: {m:?}");
        }

        // ---- Slice 2: RequestServiceAdmission (SEAM-13 §3.12; XO ruling (i): only the card's agent leaf calls it).
        let device_id = v.decision.common.admission_id;
        let agent = agent_leaf(&root, &card.node);
        let mut a = connect_as(&run, &root, Arc::clone(&agent)).await.unwrap();
        let svc = ServiceKey::new();
        let kms = ServiceRole::Kms;
        let ask = |key: &ServiceKey, role: ServiceRole, sign_role: ServiceRole, device: &[u8]| {
            Message::ServiceAdmission(ServiceAdmissionRequest {
                service_key: key.point(),
                pop: key.pop(&run.trust_domain, &card.node, sign_role, &device_id, 1),
                role: u64::from(role.code()),
                qualifier: String::new(),
                device_decision: device.to_vec(),
                config_generation: 1,
            })
        };
        // ALLOW: the agent leaf, a current device decision of this member, an admitted role and the key's proof.
        let reply = call(&mut a, 1, &ask(&svc, kms, kms, &d.decision))
            .await
            .unwrap();
        let Message::ServiceDecision(sd) = reply else {
            panic!("expected a service decision, got {reply:?}");
        };
        let leaf = CertificateDer::from(sd.chain[0].clone());
        let spki = leaf_spki_sha256(leaf.as_ref()).unwrap();
        let sctx = VerifyContext {
            audience: "peers",
            expected_kind: DecisionKind::Service,
            presented_spki_sha256: Some(spki),
            ..ctx
        };
        let sv =
            verify_decision(&sd.decision, &sctx).expect("a peer verifies the service decision");
        let terms = sv.decision.service.as_ref().unwrap();
        assert_eq!(sv.decision.common.node_id, card.node_bytes());
        assert_eq!(sv.decision.common.mode, DecisionMode::Development);
        assert_eq!(terms.role, u64::from(kms.code()));
        assert_eq!(
            terms.device_decision.0, device_id,
            "bound to the device decision"
        );
        // ALLOW (card row 47 run 2): the decision's namespace scope is `Pool` (SEAM-13 §3.10 key 36), which a peer
        // expands to this node's assignments; an empty explicit list authorized nothing. It names no namespace itself
        // (OD-ID-17); the DENY half (`Pool` authorizes only the lb node's own assignments) is storage's
        // `a_pool_decision_authorizes_only_the_lb_nodes_assignments`.
        assert_eq!(terms.scope.namespaces, NamespaceScope::Pool);
        // the leaf certifies exactly the requested key, chains to the development root, and names the card and role
        assert!(leaf_spki(leaf.as_ref()).unwrap().ends_with(&svc.point()));
        let vl = VerifiedLeaf::verify(
            core::slice::from_ref(&leaf),
            &[root.certificate()],
            UnixTime::now(),
            LeafUsage::ServerAuth,
        )
        .expect("the issued chain verifies to the development root");
        assert_eq!(
            (vl.uri().node(), vl.uri().role(), vl.uri().trust_domain()),
            (card.node, kms, run.trust_domain.as_str())
        );

        // DENY: the role the development policy never admits through this call.
        let r = call(
            &mut a,
            2,
            &ask(
                &svc,
                ServiceRole::Verifier,
                ServiceRole::Verifier,
                &d.decision,
            ),
        )
        .await
        .unwrap();
        assert_eq!(refusal_code(&r), "ID_ROLE_MISMATCH");
        // DENY (the new DEV_ROOT_ROLES pair, XO): `agent` is never issued through this call, so a node's agent identity
        // comes only from the development root at mode entry; `kms` above is the allowed half.
        let r = call(
            &mut a,
            8,
            &ask(&svc, ServiceRole::Agent, ServiceRole::Agent, &d.decision),
        )
        .await
        .unwrap();
        assert_eq!(refusal_code(&r), "ID_ROLE_MISMATCH");
        // DENY: no device decision.
        let r = call(&mut a, 3, &ask(&svc, kms, kms, &[])).await.unwrap();
        assert_eq!(refusal_code(&r), "ID_ADMISSION_MISSING");
        // DENY: a proof the key made for another role (it did not sign this request), no leaf issued.
        let r = call(&mut a, 4, &ask(&svc, kms, ServiceRole::Lb, &d.decision))
            .await
            .unwrap();
        assert_eq!(refusal_code(&r), "ID_KEY_POSSESSION_FAILED");
        // DENY: the agent session may not open a challenge (INV-ID-44: those are the MK session's).
        let r = call(&mut a, 5, &open(card.node_bytes())).await.unwrap();
        assert_eq!(refusal_code(&r), "ID_ROLE_MISMATCH");
        // DENY: the MK session may not request a service admission (INV-ID-44, XO ruling (i)).
        let r = call(&mut s, 6, &ask(&svc, kms, kms, &d.decision))
            .await
            .unwrap();
        assert_eq!(refusal_code(&r), "ID_ROLE_MISMATCH");
        // PRESERVE: the agent session still serves after the refusals.
        let again = call(
            &mut a,
            7,
            &ask(
                &ServiceKey::new(),
                ServiceRole::Lb,
                ServiceRole::Lb,
                &d.decision,
            ),
        )
        .await
        .unwrap();
        assert!(matches!(again, Message::ServiceDecision(_)), "{again:?}");
        // DENY: an agent leaf of an unassociated node completes no call.
        let stranger_agent = agent_leaf(&root, &stranger.node);
        let refused = match connect_as(&run, &root, stranger_agent).await {
            Err(_) => true,
            Ok(mut x) => call(&mut x, 1, &ask(&svc, kms, kms, &d.decision))
                .await
                .is_err(),
        };
        assert!(
            refused,
            "an unassociated node's agent leaf must not be served"
        );
        // DENY (the new DEV_ROOT_ROLES pair, XO): a leaf of the associated card that is not its `agent` leaf (here the
        // development root's `kms` leaf) is no agent identity, so it gets no service admission.
        let kms_leaf = role_leaf(&root, &card.node, ServiceRole::Kms);
        let refused = match connect_as(&run, &root, kms_leaf).await {
            Err(_) => true,
            Ok(mut x) => {
                match call(&mut x, 1, &ask(&ServiceKey::new(), kms, kms, &d.decision)).await {
                    Err(_) => true,
                    Ok(m) => !matches!(m, Message::ServiceDecision(_)),
                }
            }
        };
        assert!(refused, "a kms leaf must not act as the card's agent");

        // ---- Slice (a): the revocation feed (SEAM-13 §3.16, WP-D3-17 task 2), read through the consumer product path
        // (`verify_feed`, `RevocationView::apply`, `RevocationView::verify_decision`).
        let feed_of = |m: Message| match m {
            Message::RevocationFeed(f) => f.feed,
            other => panic!("expected a feed message, got {other:?}"),
        };
        let snapshot = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
        // ALLOW: the agent session's snapshot verifies under the published member key and installs in a view.
        let first = feed_of(call(&mut a, 20, &snapshot).await.unwrap());
        let (f1, by) = verify_feed(&first, &members).unwrap();
        assert_eq!((f1.base_generation, by), (0, run.member_id));
        let mut view = RevocationView::new(&run.trust_domain, run.feed_cluster);
        let g1 = view
            .apply(&first, &members)
            .expect("a consumer installs the member-signed snapshot");
        // PRESERVE: the kms decision is not revoked by its own admission's entry.
        view.verify_decision(&sd.decision, &sctx)
            .expect("the current kms decision verifies through the view");

        // Watch from what the view holds: a heartbeat first (nothing new), then the next admission's delta.
        let mut w = connect_as(&run, &root, Arc::clone(&agent)).await.unwrap();
        let watch = Message::WatchRevocations(WatchRevocationsRequest {
            from_generation: g1,
        });
        w.write_all(&encode_frame(30, &watch).unwrap())
            .await
            .unwrap();
        w.flush().await.unwrap();
        let hb = next_feed(&mut w, 30).await;
        let (hf, _) = verify_feed(&hb, &members).unwrap();
        assert!(
            hf.heartbeat && hf.entries.is_empty() && hf.base_generation == g1,
            "{hf:?}"
        );
        assert_eq!(view.apply(&hb, &members).unwrap(), g1);

        // A second admission for the same (node, kms).
        let reply = call(&mut a, 21, &ask(&ServiceKey::new(), kms, kms, &d.decision))
            .await
            .unwrap();
        let Message::ServiceDecision(sd2) = reply else {
            panic!("expected a service decision, got {reply:?}");
        };
        let leaf2 = CertificateDer::from(sd2.chain[0].clone());
        let sctx2 = VerifyContext {
            presented_spki_sha256: Some(leaf_spki_sha256(leaf2.as_ref()).unwrap()),
            ..sctx
        };
        // The watch delivers the delta (any heartbeat before it applies as well).
        let deadline = Instant::now() + Duration::from_secs(5);
        let (delta, df) = loop {
            assert!(Instant::now() < deadline, "no delta within 5 s");
            let m = next_feed(&mut w, 30).await;
            let (f, _) = verify_feed(&m, &members).unwrap();
            view.apply(&m, &members)
                .expect("each watched message extends the view");
            if !f.heartbeat {
                break (m, f);
            }
        };
        assert_eq!(df.base_generation, g1);
        let g2 = view.generation().unwrap();
        assert!(g2 > g1 && df.generation == g2);

        // PRESERVE: the second decision verifies through the view, and its generation is the entry's bound.
        let sv2 = view
            .verify_decision(&sd2.decision, &sctx2)
            .expect("the re-admitted decision verifies");
        assert!(df.entries.iter().any(|e| matches!(
            e.subject,
            Subject::Service { node_id, role, below_generation, .. }
                if node_id == card.node_bytes()
                    && role == u64::from(kms.code())
                    && below_generation == sv2.decision.common.generation
        )));
        // DENY: the first decision is refused on the product path; without the view it still verifies, so the
        // refusal is the feed's.
        let e = view.verify_decision(&sd.decision, &sctx).unwrap_err();
        assert_eq!(
            (e, e.code().as_str()),
            (DecisionError::Revoked, "ID_ADMISSION_REVOKED")
        );
        assert!(verify_decision(&sd.decision, &sctx).is_ok());

        // A consumer that starts from the new snapshot reaches the same verdicts.
        let mut fresh = RevocationView::new(&run.trust_domain, run.feed_cluster);
        let latest = feed_of(call(&mut a, 22, &snapshot).await.unwrap());
        assert_eq!(fresh.apply(&latest, &members).unwrap(), g2);
        assert_eq!(
            fresh.verify_decision(&sd.decision, &sctx).unwrap_err(),
            DecisionError::Revoked
        );
        fresh.verify_decision(&sd2.decision, &sctx2).unwrap();
        // DENY: the delta again, to a view already at its generation (its base_generation is not the held one).
        let e = fresh.apply(&delta, &members).unwrap_err();
        assert_eq!(
            (e.clone(), e.code().as_str()),
            (FeedError::NotNext, "ID_REVOCATION_FEED_STALE")
        );
        assert_eq!(fresh.generation(), Some(g2));
        // DENY: a feed no current member key signed (the consumer's member set holds another key for this member).
        let impostor = ServiceKey::new().point();
        let others = [MemberKey {
            member_id: run.member_id,
            public_key: &impostor,
        }];
        let mut v3 = RevocationView::new(&run.trust_domain, run.feed_cluster);
        assert_eq!(
            v3.apply(&latest, &others).unwrap_err(),
            FeedError::UnknownSigner
        );
        assert_eq!(v3.generation(), None, "a refused feed installs nothing");
        // ---- S4.17 (XO rulings, 13 November 2026): an associated, unrevoked node's MK session reads the feed, and only
        // the feed beyond its challenge calls. ALLOW: the card gets the member-signed snapshot, which installs in a
        // consumer's view at the current generation, and a watch on a second MK session answers.
        let mk_snap = feed_of(call(&mut s, 9, &snapshot).await.unwrap());
        let mut mv = RevocationView::new(&run.trust_domain, run.feed_cluster);
        assert_eq!(mv.apply(&mk_snap, &members).unwrap(), g2);
        let mut mw = connect(&run, &root, &card).await.unwrap();
        mw.write_all(&encode_frame(10, &watch).unwrap())
            .await
            .unwrap();
        mw.flush().await.unwrap();
        let wf = next_feed(&mut mw, 10).await;
        verify_feed(&wf, &members).expect("the watch on an associated MK session is member-signed");
        // DENY: an associated MK calling a method off the allowlist (RequestServiceAdmission).
        let r = call(&mut s, 11, &ask(&ServiceKey::new(), kms, kms, &d.decision))
            .await
            .unwrap();
        assert_eq!(refusal_code(&r), "ID_ROLE_MISMATCH");
        // ALLOW: association alone opens the feed. The verifier's own node is associated but holds no device decision
        // (its own signer can never admit it, refused above), and its MK reads the member-signed snapshot and a watch.
        let mut h = connect(&run, &root, &host).await.unwrap();
        let hs = feed_of(call(&mut h, 1, &snapshot).await.unwrap());
        let mut hv = RevocationView::new(&run.trust_domain, run.feed_cluster);
        assert_eq!(hv.apply(&hs, &members).unwrap(), g2);
        h.write_all(&encode_frame(2, &watch).unwrap())
            .await
            .unwrap();
        h.flush().await.unwrap();
        let hw = next_feed(&mut h, 2).await;
        verify_feed(&hw, &members)
            .expect("the watch on a never-admitted associated MK is member-signed");

        // ---- S4.17 (a1), XO ruling (2): the lb's and storage's `svc` leaves read the feed, and only the feed; so does
        // the kms's (SEAM-13 §2 "nv-stx-kms", SEAM-12 E-19; WP-D3-14 task 6 slice 3c, the KmsAdmin signer check).
        for role in [ServiceRole::Lb, ServiceRole::Storage, ServiceRole::Kms] {
            let mut r = connect_as(&run, &root, role_leaf(&root, &card.node, role))
                .await
                .unwrap();
            // ALLOW: the snapshot, verified as any consumer does.
            let snap = feed_of(call(&mut r, 1, &snapshot).await.unwrap());
            let mut rv = RevocationView::new(&run.trust_domain, run.feed_cluster);
            assert_eq!(rv.apply(&snap, &members).unwrap(), g2, "{role:?}");
            // DENY: a feed reader is not the agent: no service admission, no challenge.
            let m = call(&mut r, 2, &ask(&ServiceKey::new(), kms, kms, &d.decision))
                .await
                .unwrap();
            assert_eq!(refusal_code(&m), "ID_ROLE_MISMATCH", "{role:?}");
            let m = call(&mut r, 3, &open(card.node_bytes())).await.unwrap();
            assert_eq!(refusal_code(&m), "ID_ROLE_MISMATCH", "{role:?}");
        }
        // DENY: any other `svc` role of the associated card (here `metadata-pd`) is no feed reader: the handshake
        // admits no such caller, so no feed message reaches it.
        let refused = match connect_as(
            &run,
            &root,
            role_leaf(&root, &card.node, ServiceRole::MetadataPd),
        )
        .await
        {
            Err(_) => true,
            Ok(mut x) => !matches!(
                call(&mut x, 1, &snapshot).await,
                Ok(Message::RevocationFeed(_))
            ),
        };
        assert!(refused, "a metadata-pd leaf must not read the feed");

        // ---- Review MED-4: a retry of RequestServiceAdmission (same node, role and service key) returns the stored
        // decision and appends no entry; a new key is a new admission.
        let k = ServiceKey::new();
        let st = ServiceRole::Storage;
        let first = call(&mut a, 40, &ask(&k, st, st, &d.decision))
            .await
            .unwrap();
        let Message::ServiceDecision(first) = first else {
            panic!("expected a service decision, got {first:?}");
        };
        let at = |m: Message| verify_feed(&feed_of(m), &members).unwrap().0.generation;
        let g_first = at(call(&mut a, 41, &snapshot).await.unwrap());
        let retry = call(&mut a, 42, &ask(&k, st, st, &d.decision))
            .await
            .unwrap();
        let Message::ServiceDecision(retry) = retry else {
            panic!("expected the stored decision, got {retry:?}");
        };
        assert_eq!(
            (&retry.decision, &retry.chain),
            (&first.decision, &first.chain),
            "the retry returns the same decision and leaf"
        );
        assert_eq!(
            at(call(&mut a, 43, &snapshot).await.unwrap()),
            g_first,
            "no new entry"
        );
        // PRESERVE: another key for the same (node, role) is a re-admission with its own entry.
        let other = call(&mut a, 44, &ask(&ServiceKey::new(), st, st, &d.decision))
            .await
            .unwrap();
        assert!(matches!(other, Message::ServiceDecision(ref o) if o.decision != first.decision));
        assert!(at(call(&mut a, 45, &snapshot).await.unwrap()) > g_first);

        // ---- Review MED-1: watches hold their own slots. More watches than the 32 request slots stay open, and a
        // new request session is still served beside them.
        let mut watches = Vec::new();
        for i in 0..33u64 {
            let mut x = connect_as(&run, &root, role_leaf(&root, &card.node, ServiceRole::Lb))
                .await
                .unwrap();
            let wm = Message::WatchRevocations(WatchRevocationsRequest { from_generation: 0 });
            x.write_all(&encode_frame(100 + i, &wm).unwrap())
                .await
                .unwrap();
            x.flush().await.unwrap();
            // its first message (the snapshot it needs) shows it became a watch
            next_feed(&mut x, 100 + i).await;
            watches.push(x);
        }
        let mut late = tokio::time::timeout(
            Duration::from_secs(5),
            connect_as(&run, &root, Arc::clone(&agent)),
        )
        .await
        .expect("a request session is accepted beside 33 watches")
        .unwrap();
        let m = tokio::time::timeout(Duration::from_secs(5), call(&mut late, 1, &snapshot))
            .await
            .expect("and served")
            .unwrap();
        assert!(matches!(m, Message::RevocationFeed(_)), "{m:?}");
        drop(watches);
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

/// The next feed message on a watched session, within 5 s.
async fn next_feed(w: &mut TlsStream<TcpStream>, id: u64) -> Vec<u8> {
    match tokio::time::timeout(Duration::from_secs(5), recv(w, id))
        .await
        .expect("a watched session sends within 5 s")
        .unwrap()
    {
        Message::RevocationFeed(f) => f.feed,
        other => panic!("expected a feed message, got {other:?}"),
    }
}

/// A service's key: an aws-lc-rs P-256 key, as a role's key store holds it.
struct ServiceKey(EcdsaKeyPair);

impl ServiceKey {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        Self(EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap())
    }

    fn point(&self) -> Vec<u8> {
        self.0.public_key().as_ref().to_vec()
    }

    fn pop(
        &self,
        td: &str,
        node: &NodeId,
        role: ServiceRole,
        device: &[u8; 16],
        cfg: u64,
    ) -> Vec<u8> {
        let msg = svc_pop_message(td, node, role, device, cfg);
        self.0
            .sign(&SystemRandom::new(), &msg)
            .unwrap()
            .as_ref()
            .to_vec()
    }
}

/// The card agent's `agent` identity as the agent makes it at mode entry (XO ruling (i)): through
/// `DevRoot::issue_agent_identity`, the one product path the agent's `DevMode` calls, never a test-minted leaf.
fn agent_leaf(root: &DevRoot, node: &NodeId) -> Arc<CertifiedKey> {
    let a = root.issue_agent_identity(node, IssueTime(now_s())).unwrap();
    let signing = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(a.private_key_pkcs8().to_vec()),
    ))
    .unwrap();
    Arc::new(CertifiedKey::new(vec![a.leaf().cert_der.clone()], signing))
}

/// A development-root leaf of `role` for `node`, with its key.
fn role_leaf(root: &DevRoot, node: &NodeId, role: ServiceRole) -> Arc<CertifiedKey> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
    let nonce = root.nonce().unwrap();
    let msg = pop_message(root.trust_domain(), node, role, &nonce);
    let pop = key.sign(&rng, &msg).unwrap();
    let leaf = root
        .issue(
            key.public_key().as_ref(),
            pop.as_ref(),
            node,
            role,
            &nonce,
            IssueTime(now_s()),
        )
        .unwrap();
    let signing = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(doc.as_ref().to_vec()),
    ))
    .unwrap();
    Arc::new(CertifiedKey::new(vec![leaf.cert_der], signing))
}

async fn connect_as(
    run: &Run,
    root: &DevRoot,
    identity: Arc<CertifiedKey>,
) -> std::io::Result<TlsStream<TcpStream>> {
    let check = VerifierServerCheck::from_root(&root.certificate(), &run.trust_domain).unwrap();
    let cfg = verifier_api_client_config(identity, check).unwrap();
    let tcp = TcpStream::connect(run.addr).await?;
    TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("verifier.invalid").unwrap(), tcp)
        .await
}

/// WP-D3-17 L2a, on the real binary with `--service-ttl-ms 6000` (operator ruling q122; the lead's ruling on the
/// supersede finding). ALLOW: a service decision lives exactly its TTL (the device decision and the leaf outlive it);
/// a renewal of the same key past the retry window (half the lifetime) is a new decision, and the feed then still
/// accepts the previous one (no supersede on renewal), both verifying through a consumer's view. DENY: a new key for the
/// same (node, role) supersedes both earlier decisions (`ID_ADMISSION_REVOKED` through the view), while the new one
/// verifies.
#[test]
fn l2a_a_renewal_of_the_same_key_supersedes_nothing_and_a_new_key_does() {
    const TTL_MS: u64 = 6_000;
    let base = std::env::temp_dir().join(format!("nvstx-verifier-l2a-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let _tmp = Tmp(base.clone());
    let root = DevRoot::create(&base.join("dev-root"), IssueTime(now_s())).unwrap();
    let card = Card::new(&base.join("card"), [0x21; 16]);
    let host = Card::new(&base.join("host"), [0x11; 16]);
    let assoc = base.join("associations");
    fs::write(
        &assoc,
        format!(
            "{} {} 1\n{} {} 1\n",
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
            .args(["--service-ttl-ms", &TTL_MS.to_string()])
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let run = read_run_file(&run_file, &mut server);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut s = connect(&run, &root, &card).await.unwrap();
        let challenge = call(&mut s, 1, &open(card.node_bytes())).await.unwrap();
        let Message::Decision(d) = call(&mut s, 2, &bundle(&card, &challenge)).await.unwrap()
        else {
            panic!("expected a device decision");
        };
        let members = [MemberKey {
            member_id: run.member_id,
            public_key: &run.member_public,
        }];
        let cluster = *dev_cluster(&card.node).unwrap().as_bytes();
        let device_ctx = VerifyContext {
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
        let device = verify_decision(&d.decision, &device_ctx).unwrap().decision;
        let device_id = device.common.admission_id;
        let mut a = connect_as(&run, &root, agent_leaf(&root, &card.node))
            .await
            .unwrap();
        let st = ServiceRole::Storage;
        let ask = |key: &ServiceKey| {
            Message::ServiceAdmission(ServiceAdmissionRequest {
                service_key: key.point(),
                pop: key.pop(&run.trust_domain, &card.node, st, &device_id, 1),
                role: u64::from(st.code()),
                qualifier: String::new(),
                device_decision: d.decision.clone(),
                config_generation: 1,
            })
        };
        let admitted = |m: Message| match m {
            Message::ServiceDecision(sd) => sd,
            other => panic!("expected a service decision, got {other:?}"),
        };
        let verify_in = |view: &RevocationView, sd: &ServiceAdmissionResponse| {
            let leaf = CertificateDer::from(sd.chain[0].clone());
            let ctx = VerifyContext {
                audience: "peers",
                expected_kind: DecisionKind::Service,
                now_ms: now_s() * 1000,
                presented_spki_sha256: Some(leaf_spki_sha256(leaf.as_ref()).unwrap()),
                ..device_ctx
            };
            view.verify_decision(&sd.decision, &ctx)
        };
        let snapshot = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
        let feed_of = |m: Message| match m {
            Message::RevocationFeed(f) => f.feed,
            other => panic!("expected a feed message, got {other:?}"),
        };
        let view_now = |m: Message| {
            let mut v = RevocationView::new(&run.trust_domain, run.feed_cluster);
            v.apply(&feed_of(m), &members).unwrap();
            v
        };
        let k = ServiceKey::new();
        let first = admitted(call(&mut a, 1, &ask(&k)).await.unwrap());
        let v1 = verify_in(&view_now(call(&mut a, 2, &snapshot).await.unwrap()), &first)
            .expect("the first decision verifies");
        // ALLOW: the TTL, never past the device decision (72 h) or the leaf (72 h)
        assert_eq!(
            v1.decision.common.not_after_ms - v1.decision.common.issued_at_ms,
            TTL_MS
        );
        assert!(device.common.not_after_ms > v1.decision.common.not_after_ms);
        // past the retry window (half the lifetime): a renewal of the same key
        tokio::time::sleep(Duration::from_millis(TTL_MS / 2 + 200)).await;
        let second = admitted(call(&mut a, 3, &ask(&k)).await.unwrap());
        assert_ne!(
            second.decision, first.decision,
            "a renewal is a new decision"
        );
        let view = view_now(call(&mut a, 4, &snapshot).await.unwrap());
        // ALLOW: no supersede on renewal: the previous decision still verifies through the feed, as the new one does
        verify_in(&view, &first).expect("the renewed key's previous decision is not superseded");
        let v2 = verify_in(&view, &second).expect("the renewal verifies");
        assert!(v2.decision.common.generation > v1.decision.common.generation);
        // DENY: a new key for the same (node, role) supersedes both earlier decisions
        let third = admitted(call(&mut a, 5, &ask(&ServiceKey::new())).await.unwrap());
        let view = view_now(call(&mut a, 6, &snapshot).await.unwrap());
        for (what, sd) in [("first", &first), ("second", &second)] {
            assert_eq!(
                verify_in(&view, sd).unwrap_err(),
                DecisionError::Revoked,
                "{what}"
            );
        }
        verify_in(&view, &third).expect("the new key's decision verifies");
    });
}

/// S5.4 slice 1 (WP-D4-04 task 0, OD-ID-03 (a)): `serve --journal` keeps the revocation feed across a restart. A new
/// service key supersedes the first decision (a feed entry); the verifier is stopped and started again on the same
/// `--journal` and `--member-key`. DENY: the restarted member's snapshot still revokes the superseded decision (before
/// the journal, a restart lost it). ALLOW: the decision that superseded it still verifies, and the feed's generation
/// did not fall.
#[test]
fn s54_the_journalled_feed_survives_a_verifier_restart() {
    journalled_feed_survives_a_restart("--journal", "verifier.journal");
}

/// S5.4 slice 2 (WP-D4-04 task 0, OD-ID-03 (a)): the same restart with `serve --journal-raft DIR`, the replicated
/// journal as a one-member group (initialized on the first start, restored on the second). DENY: the superseded
/// decision stays revoked across the restart. ALLOW: the newer decision verifies and the generation did not fall.
#[test]
fn s54_the_raft_journalled_feed_survives_a_verifier_restart() {
    journalled_feed_survives_a_restart("--journal-raft", "verifier.raft");
}

/// The restart case of the two journals: `flag` names the journal, `name` its file or directory under the case's
/// scratch directory (absent before the first start; the server creates it).
fn journalled_feed_survives_a_restart(flag: &str, name: &str) {
    let base = std::env::temp_dir().join(format!(
        "nvstx-verifier-s54-{}-{}",
        flag.trim_start_matches('-'),
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let _tmp = Tmp(base.clone());
    let root = DevRoot::create(&base.join("dev-root"), IssueTime(now_s())).unwrap();
    let card = Card::new(&base.join("card"), [0x21; 16]);
    let host = Card::new(&base.join("host"), [0x11; 16]);
    let assoc = base.join("associations");
    fs::write(
        &assoc,
        format!(
            "{} {} 1\n{} {} 1\n",
            card.node.to_text(),
            card.pin.fingerprint.display(),
            host.node.to_text(),
            host.pin.fingerprint.display(),
        ),
    )
    .unwrap();
    let start = |run_file: &Path| {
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
                .arg(&assoc)
                .arg("--run-file")
                .arg(run_file)
                .arg("--member-key")
                .arg(base.join("member.key"))
                .arg(flag)
                .arg(base.join(name))
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let run_file = base.join("serve-1.run");
    let mut server = start(&run_file);
    let run = read_run_file(&run_file, &mut server);
    let snapshot = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
    let feed_of = |m: Message| match m {
        Message::RevocationFeed(f) => f.feed,
        other => panic!("expected a feed message, got {other:?}"),
    };
    let (first, second, generation_before) = rt.block_on(async {
        let mut s = connect(&run, &root, &card).await.unwrap();
        let challenge = call(&mut s, 1, &open(card.node_bytes())).await.unwrap();
        let Message::Decision(d) = call(&mut s, 2, &bundle(&card, &challenge)).await.unwrap()
        else {
            panic!("expected a device decision");
        };
        let members = [MemberKey {
            member_id: run.member_id,
            public_key: &run.member_public,
        }];
        let cluster = *dev_cluster(&card.node).unwrap().as_bytes();
        let device_ctx = VerifyContext {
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
        let device_id = verify_decision(&d.decision, &device_ctx)
            .unwrap()
            .decision
            .common
            .admission_id;
        let mut a = connect_as(&run, &root, agent_leaf(&root, &card.node))
            .await
            .unwrap();
        let st = ServiceRole::Storage;
        let ask = |key: &ServiceKey| {
            Message::ServiceAdmission(ServiceAdmissionRequest {
                service_key: key.point(),
                pop: key.pop(&run.trust_domain, &card.node, st, &device_id, 1),
                role: u64::from(st.code()),
                qualifier: String::new(),
                device_decision: d.decision.clone(),
                config_generation: 1,
            })
        };
        let admitted = |m: Message| match m {
            Message::ServiceDecision(sd) => sd,
            other => panic!("expected a service decision, got {other:?}"),
        };
        let first = admitted(call(&mut a, 1, &ask(&ServiceKey::new())).await.unwrap());
        // a new key for the same (node, role): the first decision is superseded (one journalled feed entry)
        let second = admitted(call(&mut a, 2, &ask(&ServiceKey::new())).await.unwrap());
        let mut view = RevocationView::new(&run.trust_domain, run.feed_cluster);
        view.apply(
            &feed_of(call(&mut a, 3, &snapshot).await.unwrap()),
            &members,
        )
        .unwrap();
        assert_eq!(
            view.entries().len(),
            1,
            "the superseding entry is published"
        );
        (first, second, view.generation().unwrap())
    });
    drop(server);
    // the restart: same journal, same member key
    let run_file = base.join("serve-2.run");
    let mut server = start(&run_file);
    let run2 = read_run_file(&run_file, &mut server);
    assert_eq!(run2.member_id, run.member_id, "the same member");
    rt.block_on(async {
        let members = [MemberKey {
            member_id: run2.member_id,
            public_key: &run2.member_public,
        }];
        let mut a = connect_as(&run2, &root, agent_leaf(&root, &card.node))
            .await
            .unwrap();
        let mut view = RevocationView::new(&run2.trust_domain, run2.feed_cluster);
        view.apply(
            &feed_of(call(&mut a, 1, &snapshot).await.unwrap()),
            &members,
        )
        .unwrap();
        assert!(view.generation().unwrap() >= generation_before);
        let cluster = *dev_cluster(&card.node).unwrap().as_bytes();
        let verify_in = |sd: &ServiceAdmissionResponse| {
            let leaf = CertificateDer::from(sd.chain[0].clone());
            let ctx = VerifyContext {
                trust_domain: &run2.trust_domain,
                cluster_id: cluster,
                audience: "peers",
                expected_kind: DecisionKind::Service,
                now_ms: now_s() * 1000,
                member_keys: &members,
                require_production: false,
                is_revoked: &never_revoked,
                presented_spki_sha256: Some(leaf_spki_sha256(leaf.as_ref()).unwrap()),
            };
            view.verify_decision(&sd.decision, &ctx)
        };
        // DENY: the superseded decision stays revoked across the restart
        assert_eq!(verify_in(&first).unwrap_err(), DecisionError::Revoked);
        // ALLOW: the decision that superseded it still verifies
        verify_in(&second).expect("the newer decision verifies after the restart");
    });
}

/// S5.4 P4 (WP-D4-04 task 7; SEAM-13 INV-ID-47, the verifier half), on the real binary: only the node's latest device
/// decision admits a service, and a declared platform change supersedes it before the next one exists. ALLOW: the
/// card's agent is admitted for `storage` on device decision D1; a `Refresh` challenge alone declares no change, so D1
/// still admits a new key. DENY: once fresh evidence for that `Refresh` challenge gives D2 (the purpose the agent chose
/// does not matter), D1 admits no service (`ID_ADMISSION_EXPIRED`), a retry of the first request included; ALLOW: D2
/// does. DENY: once the card's `MK` opens a `PostUpdate` challenge (a planned update), D2 admits nothing; ALLOW: the
/// decision D3 on evidence for that challenge admits. The same for `Boot` (the agent's first challenge after every
/// start): D3 is then refused and D4 admitted.
#[test]
fn inv_id_47_a_platform_change_needs_a_fresh_device_admission() {
    let base = std::env::temp_dir().join(format!("nvstx-verifier-p4-47-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let _tmp = Tmp(base.clone());
    let root = DevRoot::create(&base.join("dev-root"), IssueTime(now_s())).unwrap();
    let card = Card::new(&base.join("card"), [0x21; 16]);
    let host = Card::new(&base.join("host"), [0x11; 16]);
    let assoc = base.join("associations");
    fs::write(
        &assoc,
        format!(
            "{} {} 1\n",
            card.node.to_text(),
            card.pin.fingerprint.display()
        ),
    )
    .unwrap();
    let run_file = base.join("serve.run");
    let mut server = spawn_serve(&base, &host, &assoc, &run_file, "host");
    let run = read_run_file(&run_file, &mut server);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let open_for = |purpose: u64| {
            Message::OpenChallenge(OpenChallengeRequest {
                node_id: card.node_bytes().to_vec(),
                purpose,
                formats_supported: vec![EvidenceFormat::DevelopmentNone.code()],
            })
        };
        let mut s = connect(&run, &root, &card).await.unwrap();
        let mut id = 0u64;
        let mut next = || {
            id += 1;
            id
        };
        // a device decision for a challenge of `purpose`
        let decision = |m: Message| match m {
            Message::Decision(d) => d.decision,
            other => panic!("expected a device decision, got {other:?}"),
        };
        let challenge = call(&mut s, next(), &open_for(1)).await.unwrap();
        let d1 = decision(
            call(&mut s, next(), &bundle(&card, &challenge))
                .await
                .unwrap(),
        );
        let members = [MemberKey {
            member_id: run.member_id,
            public_key: &run.member_public,
        }];
        let device_ctx = VerifyContext {
            trust_domain: &run.trust_domain,
            cluster_id: *dev_cluster(&card.node).unwrap().as_bytes(),
            audience: "svc-issuer",
            expected_kind: DecisionKind::Device,
            now_ms: now_s() * 1000,
            member_keys: &members,
            require_production: false,
            is_revoked: &never_revoked,
            presented_spki_sha256: None,
        };
        let device_id = verify_decision(&d1, &device_ctx)
            .unwrap()
            .decision
            .common
            .admission_id;
        let mut a = connect_as(&run, &root, agent_leaf(&root, &card.node))
            .await
            .unwrap();
        let st = ServiceRole::Storage;
        let ask = |key: &ServiceKey, device: &[u8]| {
            Message::ServiceAdmission(ServiceAdmissionRequest {
                service_key: key.point(),
                pop: key.pop(&run.trust_domain, &card.node, st, &device_id, 1),
                role: u64::from(st.code()),
                qualifier: String::new(),
                device_decision: device.to_vec(),
                config_generation: 1,
            })
        };
        let admitted = |m: &Message| matches!(m, Message::ServiceDecision(_));
        let k1 = ServiceKey::new();
        // ALLOW: D1 admits the service
        let r = call(&mut a, 1, &ask(&k1, &d1)).await.unwrap();
        assert!(admitted(&r), "D1: {r:?}");
        // ALLOW: a periodic refresh declares no platform change
        let refresh = call(&mut s, next(), &open_for(3)).await.unwrap();
        assert!(matches!(refresh, Message::Challenge(_)), "{refresh:?}");
        let r = call(&mut a, 2, &ask(&ServiceKey::new(), &d1))
            .await
            .unwrap();
        assert!(admitted(&r), "D1 after a refresh challenge: {r:?}");
        // DENY: fresh evidence for the Refresh challenge gives D2, which supersedes D1 whatever the purpose; a retry of
        // the first request included
        let d2 = decision(
            call(&mut s, next(), &bundle(&card, &refresh))
                .await
                .unwrap(),
        );
        let r = call(&mut a, 3, &ask(&ServiceKey::new(), &d1))
            .await
            .unwrap();
        assert_eq!(refusal_code(&r), "ID_ADMISSION_EXPIRED", "D1 after D2");
        let r = call(&mut a, 4, &ask(&k1, &d1)).await.unwrap();
        assert_eq!(refusal_code(&r), "ID_ADMISSION_EXPIRED", "the retry");
        // ALLOW: D2 admits
        let r = call(&mut a, 5, &ask(&ServiceKey::new(), &d2))
            .await
            .unwrap();
        assert!(admitted(&r), "D2: {r:?}");
        // DENY: a planned update (PostUpdate) is declared: D2 admits nothing before the next decision exists
        let update = call(&mut s, next(), &open_for(6)).await.unwrap();
        assert!(matches!(update, Message::Challenge(_)), "{update:?}");
        let r = call(&mut a, 6, &ask(&ServiceKey::new(), &d2))
            .await
            .unwrap();
        assert_eq!(
            refusal_code(&r),
            "ID_ADMISSION_EXPIRED",
            "D2 after an update"
        );
        // ALLOW: fresh evidence for that challenge, D3, admits
        let d3 = decision(call(&mut s, next(), &bundle(&card, &update)).await.unwrap());
        let r = call(&mut a, 7, &ask(&ServiceKey::new(), &d3))
            .await
            .unwrap();
        assert!(admitted(&r), "D3: {r:?}");
        // DENY then ALLOW: a boot (the agent's first challenge after a start)
        let boot = call(&mut s, next(), &open_for(2)).await.unwrap();
        let r = call(&mut a, 8, &ask(&ServiceKey::new(), &d3))
            .await
            .unwrap();
        assert_eq!(refusal_code(&r), "ID_ADMISSION_EXPIRED", "D3 after a boot");
        let d4 = decision(call(&mut s, next(), &bundle(&card, &boot)).await.unwrap());
        let r = call(&mut a, 9, &ask(&ServiceKey::new(), &d4))
            .await
            .unwrap();
        assert!(admitted(&r), "D4: {r:?}");
    });
}
