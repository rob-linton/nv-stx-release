//! WP-D3-17 B1: the device admission against an in-process development verifier double over real TLS on 127.0.0.1.
//!
//! The double serves `verifier.api` with nv-stx-identity's own server pieces: `verifier_api_server_config` with the
//! `MkPinnedClientVerifier` pinned to this card's `MK` certificate (so the agent must present `MK` alone, INV-ID-44), a
//! `verifier` leaf issued by the card's development root, the challenge wire codec, `open_bundle` and the forwarder
//! signature checked under the `MK` key the TLS session proved (§3.8 row 9), and a decision built as
//! `nv-stx-verifier serve` builds it and signed with the decision codec's test signer (`bed-files`, dev-dependency
//! only). The real verifier binary is not reachable from this crate; its own e2e covers the server half.
//!
//! The agent's clock is injected (an atomic the test sets): no sleeps. TLS checks certificates at the system clock, so
//! the card's development root is created at the system clock.
//!
//! B2 (`crate::service_admission`'s tests) reuses the bed and the double: [`Double::start_issuing`] also accepts the
//! card's `agent` leaf and answers `RequestServiceAdmission` as `nv-stx-verifier serve` does (the device decision
//! verified under the member key, the leaf issued by the card's development root through `issue_admitted`, which checks
//! the proof again), with [`SvcMode`] tampering for the relay's answer checks and [`Double::pause_svc`] holding an
//! answer while a test moves the agent's clock or replaces the held decision. It records every relayed request.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING,
    EcdsaKeyPair, KeyPair, UnparsedPublicKey,
};
use nv_stx_identity::cert::dev_root::{DevRootError, pop_message, svc_pop_message};
use nv_stx_identity::cert::{IssueTime, issue_mgmt_chain};
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionCommon, NamespaceScope, Separation, ServiceScope, ServiceTerms,
    sign_decision,
};
use nv_stx_identity::evidence::bundle::{BundleWire, forwarder_message, open_bundle};
use nv_stx_identity::evidence::wire::{ChallengeWire, encode_challenge};
use nv_stx_identity::floors::FloorStore;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::{leaf_spki, leaf_spki_sha256};
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_identity::tls::verifier_api::{
    MkPinnedClientVerifier, VerifierCaller, verifier_api_server_config,
};
use nv_stx_identity::verifier_rpc::{
    OpenChallengeResponse, ServiceAdmissionRequest, ServiceAdmissionResponse,
    SubmitEvidenceResponse,
};
use nv_stx_types::ServiceRole;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::devmode::tests::{DevCard, NODE, ROOT, TmpDir, dev_card_at, request, tmp};

/// The agent's injected time base: decisions are issued at it, the agent's clock is set relative to it.
const T0: u64 = 1_900_000_000_000;
/// A decision's lifetime in these tests (1 h).
pub(crate) const TTL: u64 = 3_600_000;
/// The verifier's own node (never this card's).
pub(crate) const HOST: [u8; 16] = [0x11; 16];

pub(crate) fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub(crate) fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// What the double answers.
#[derive(Clone, Copy)]
pub(crate) enum Mode {
    /// As `nv-stx-verifier serve`.
    Honest,
    /// A refusal at SubmitEvidence.
    Refuse,
    /// The honest decision with this change before it is signed.
    Tamper(fn(&mut AdmissionDecision)),
    /// The honest decision signed by a key that is not the configured member key.
    StrangerKey,
    /// Bytes that are not a decision.
    Garbage,
    /// A challenge for another node.
    ChallengeForAnotherNode,
}

/// How the double answers `RequestServiceAdmission` (B2).
#[derive(Clone, Copy)]
pub(crate) enum SvcMode {
    /// As `nv-stx-verifier serve`.
    Honest,
    /// A refusal with this code.
    Refuse(&'static str),
    /// The honest service decision with this change before it is signed.
    Tamper(fn(&mut AdmissionDecision)),
    /// A leaf (and a decision bound to it) for a key the double draws itself, not the requested one.
    LeafForAnotherKey,
}

pub(crate) struct DoubleState {
    mode: Mutex<Mode>,
    /// The decision's (issued_at, not_after).
    times: Mutex<(u64, u64)>,
    issued: Mutex<Vec<[u8; 16]>>,
    pub(crate) connections: AtomicUsize,
    trust_domain: String,
    pub(crate) member_id: [u8; 16],
    pub(crate) member: EcdsaKeyPair,
    stranger: EcdsaKeyPair,
    pin: MgmtPin,
    /// B2: the development root that issues service leaves, when the double answers `RequestServiceAdmission`.
    issuer: Option<Arc<DevRoot>>,
    callers: Arc<MkPinnedClientVerifier>,
    svc: Mutex<SvcMode>,
    /// Every `RequestServiceAdmission` received, with whether its session was the card's `agent` leaf.
    pub(crate) relayed: Mutex<Vec<(bool, ServiceAdmissionRequest)>>,
    /// B2: the next `RequestServiceAdmission` waits here before it is answered ([`Double::pause_svc`]).
    svc_pause: Mutex<Option<SvcPause>>,
}

/// One paused `RequestServiceAdmission`: the double makes its answer (the leaf issued), signals `arrived`, then sends
/// the answer only once `release` fires (or never, when its sender is dropped unfired).
struct SvcPause {
    arrived: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

/// The in-process development verifier (module doc).
pub(crate) struct Double {
    addr: SocketAddr,
    pub(crate) state: Arc<DoubleState>,
    task: tokio::task::JoinHandle<()>,
}

impl Double {
    /// Serves for `card`, with a `verifier` leaf issued by `root` (normally the card's own development root).
    async fn start(root: &DevRoot, card: &Card) -> Double {
        Self::start_with(root, card, None).await
    }

    /// As [`Double::start`] under the card's own `root`, also accepting the card's `agent` leaf (chained to `root`)
    /// and answering `RequestServiceAdmission` with leaves `root` issues (B2).
    pub(crate) async fn start_issuing(root: Arc<DevRoot>, card: &Card) -> Double {
        Self::start_with(&Arc::clone(&root), card, Some(root)).await
    }

    async fn start_with(root: &DevRoot, card: &Card, issuer: Option<Arc<DevRoot>>) -> Double {
        let member = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let stranger = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let pin = MgmtPin::from_mk_certificate(&card.mk_certificate).unwrap();
        let mut callers = MkPinnedClientVerifier::new(vec![pin]);
        if issuer.is_some() {
            callers = callers
                .with_agent_root(&root.certificate(), root.trust_domain())
                .unwrap();
        }
        let callers = Arc::new(callers);
        let state = Arc::new(DoubleState {
            mode: Mutex::new(Mode::Honest),
            times: Mutex::new((T0, T0 + TTL)),
            issued: Mutex::new(Vec::new()),
            connections: AtomicUsize::new(0),
            trust_domain: root.trust_domain().to_owned(),
            member_id: [0x4D; 16],
            member,
            stranger,
            pin,
            issuer,
            callers: Arc::clone(&callers),
            svc: Mutex::new(SvcMode::Honest),
            relayed: Mutex::new(Vec::new()),
            svc_pause: Mutex::new(None),
        });
        let leaf = Arc::new(verifier_leaf(root));
        let acceptor =
            TlsAcceptor::from(Arc::new(verifier_api_server_config(leaf, callers).unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                s.connections.fetch_add(1, Ordering::SeqCst);
                let (acceptor, s) = (acceptor.clone(), Arc::clone(&s));
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        serve(tls, &s).await;
                    }
                });
            }
        });
        Double { addr, state, task }
    }

    pub(crate) fn set(&self, mode: Mode) {
        *self.state.mode.lock().unwrap() = mode;
    }

    /// Pauses the next `RequestServiceAdmission` (B2): the first receiver fires when the answer has been made (the
    /// leaf issued), and the double sends it only after the returned sender fires. Dropping the sender unfired holds
    /// the answer forever.
    pub(crate) fn pause_svc(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (arrived, arrived_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release) = tokio::sync::oneshot::channel();
        *self.state.svc_pause.lock().unwrap() = Some(SvcPause { arrived, release });
        (arrived_rx, release_tx)
    }

    pub(crate) fn times(&self, issued_at: u64, not_after: u64) {
        *self.state.times.lock().unwrap() = (issued_at, not_after);
    }

    /// How `RequestServiceAdmission` is answered from now on (B2).
    pub(crate) fn set_svc(&self, mode: SvcMode) {
        *self.state.svc.lock().unwrap() = mode;
    }

    /// How many `RequestServiceAdmission` requests reached the double.
    pub(crate) fn relayed_count(&self) -> usize {
        self.state.relayed.lock().unwrap().len()
    }

    /// The configuration the agent is given for this double.
    pub(crate) fn config(&self) -> DevVerifier {
        DevVerifier {
            endpoint: self.addr,
            member_id: self.state.member_id,
            member_public_key: self.state.member.public_key().as_ref().try_into().unwrap(),
        }
    }

    /// Stops listening: the endpoint refuses connections from now on.
    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

/// A `verifier` leaf of `root` for [`HOST`], as `nv-stx-verifier serve` issues its own.
fn verifier_leaf(root: &DevRoot) -> CertifiedKey {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
    let host = NodeId::from_bytes(HOST).unwrap();
    let nonce = root.nonce().unwrap();
    let msg = pop_message(root.trust_domain(), &host, ServiceRole::Verifier, &nonce);
    let pop = key.sign(&rng, &msg).unwrap();
    let leaf = root
        .issue(
            key.public_key().as_ref(),
            pop.as_ref(),
            &host,
            ServiceRole::Verifier,
            &nonce,
            IssueTime(now_s()),
        )
        .unwrap();
    let signing = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(doc.as_ref().to_vec()),
    ))
    .unwrap();
    CertifiedKey::new(vec![leaf.cert_der], signing)
}

async fn serve(mut tls: tokio_rustls::server::TlsStream<TcpStream>, s: &DoubleState) {
    let (mk_point, agent_session) = {
        let certs = tls.get_ref().1.peer_certificates().unwrap();
        let spki = leaf_spki(certs[0].as_ref()).unwrap();
        // B2: whether the session is the card's `agent` leaf (RequestServiceAdmission only, XO ruling (i))
        let agent = matches!(
            s.callers.caller(certs, UnixTime::now()),
            Some(VerifierCaller::Agent(n)) if n == s.pin.node_id
        );
        (spki[spki.len() - 65..].to_vec(), agent)
    };
    loop {
        let mut head = [0u8; HEADER_LEN];
        if tls.read_exact(&mut head).await.is_err() {
            return;
        }
        let h = FrameHeader::decode(&head).unwrap();
        let mut body = vec![0u8; h.body_len as usize];
        tls.read_exact(&mut body).await.unwrap();
        let reply = match decode_body(&h, &body).unwrap() {
            Message::OpenChallenge(r) => open_challenge(s, &r),
            Message::SubmitEvidence(r) => submit(s, &mk_point, r),
            Message::ServiceAdmission(r) => {
                // the answer (leaf issued) is made first; a pause holds it in flight
                let reply = service(s, agent_session, r);
                let pause = s.svc_pause.lock().unwrap().take();
                if let Some(p) = pause {
                    let _ = p.arrived.send(());
                    if p.release.await.is_err() {
                        // held forever: the agent's deadline is what ends this session
                        std::future::pending::<()>().await;
                    }
                }
                reply
            }
            other => panic!("the agent sent {other:?}"),
        };
        tls.write_all(&encode_frame(h.request_id, &reply).unwrap())
            .await
            .unwrap();
        tls.flush().await.unwrap();
    }
}

fn open_challenge(s: &DoubleState, r: &OpenChallengeRequest) -> Message {
    let node: [u8; 16] = r.node_id.as_slice().try_into().unwrap();
    // INV-ID-44 on the double's side: only the session's own node
    if node != *s.pin.node_id.as_bytes() {
        return Message::refusal("ID_DEVICE_ASSOCIATION_MISMATCH");
    }
    assert_eq!(
        r.formats_supported,
        vec![EvidenceFormat::DevelopmentNone.code()]
    );
    let id = [
        0xC0,
        u8::try_from(s.issued.lock().unwrap().len() + 1).unwrap(),
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        9,
        10,
        11,
        12,
        13,
        14,
    ];
    s.issued.lock().unwrap().push(id);
    let node_id = match *s.mode.lock().unwrap() {
        Mode::ChallengeForAnotherNode => [0x31; 16],
        _ => node,
    };
    let issued_at = s.times.lock().unwrap().0;
    let w = ChallengeWire {
        challenge_id: id,
        nonce: [7; 32],
        node_id,
        purpose: ChallengePurpose::from_code(r.purpose).unwrap(),
        format: EvidenceFormat::DevelopmentNone,
        request: EvidenceRequest::None,
        issued_at_ms: issued_at,
        expires_at_ms: issued_at + 120_000,
        verifier: s.member_id,
        policy_generation: 1,
        extensions: Vec::new(),
    };
    Message::Challenge(OpenChallengeResponse {
        challenge: encode_challenge(&w).unwrap(),
    })
}

fn submit(
    s: &DoubleState,
    mk_point: &[u8],
    r: nv_stx_identity::verifier_rpc::SubmitEvidenceRequest,
) -> Message {
    let wire = BundleWire::from(r);
    let opened = open_bundle(&wire).unwrap();
    // §3.8 row 9: MK's fixed signature over the forwarder message, under the key the TLS session proved
    if UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, mk_point)
        .verify(&forwarder_message(&opened.digest), &wire.forwarder_sig)
        .is_err()
    {
        return Message::refusal("ID_EVIDENCE_SIGNATURE_INVALID");
    }
    let m = opened.manifest;
    // single use, as MemChallengeStore::take
    {
        let mut issued = s.issued.lock().unwrap();
        let Some(i) = issued.iter().position(|c| *c == m.challenge_id) else {
            return Message::refusal("ID_EVIDENCE_REPLAY");
        };
        issued.remove(i);
    }
    assert_eq!(m.node_id, *s.pin.node_id.as_bytes());
    assert_eq!(m.format, EvidenceFormat::DevelopmentNone);
    let mode = *s.mode.lock().unwrap();
    match mode {
        Mode::Refuse => return Message::refusal("ID_VERIFIER_OVERLOADED"),
        Mode::Garbage => {
            return Message::Decision(SubmitEvidenceResponse {
                decision: vec![0xA5; 64],
            });
        }
        _ => {}
    }
    let (issued_at, not_after) = *s.times.lock().unwrap();
    let mut d = AdmissionDecision {
        common: DecisionCommon {
            admission_id: [0xA1; 16],
            generation: 1,
            trust_domain: s.trust_domain.clone(),
            cluster_id: *dev_cluster(&s.pin.node_id).unwrap().as_bytes(),
            node_id: m.node_id,
            key_epoch: m.key_epoch,
            hardware_class: "dev-bf3".to_owned(),
            evidence_digest: opened.digest,
            challenge_id: m.challenge_id,
            claims: Vec::new(),
            policy: ([0; 16], 1),
            reference_set: ([0; 16], 1),
            collateral_generation: 0,
            verifier: (s.member_id, "double".to_owned()),
            issued_at_ms: issued_at,
            not_after_ms: not_after,
            audience: vec![DEVICE_AUDIENCE.to_owned()],
            mode: DecisionMode::Development,
            extensions: Vec::new(),
            separation: Separation::Dpu,
            trust_root: None,
        },
        service: None,
    };
    if let Mode::Tamper(f) = mode {
        f(&mut d);
    }
    let key = match mode {
        Mode::StrangerKey => &s.stranger,
        _ => &s.member,
    };
    let rng = SystemRandom::new();
    let decision = sign_decision(&d, |tbs| {
        key.sign(&rng, tbs).ok().map(|sig| sig.as_ref().to_vec())
    })
    .unwrap();
    Message::Decision(SubmitEvidenceResponse { decision })
}

/// B2: `RequestServiceAdmission` as `nv-stx-verifier serve` answers it (its `request_service_admission`): the card's
/// `agent` session only, a current device decision of this member for the card, the leaf issued by the card's root
/// through `issue_admitted` (which checks the proof), the decision bound to the leaf's key, signed by the member key.
fn service(s: &DoubleState, agent_session: bool, r: ServiceAdmissionRequest) -> Message {
    s.relayed.lock().unwrap().push((agent_session, r.clone()));
    let Some(root) = &s.issuer else {
        return Message::refusal("ID_ROLE_MISMATCH");
    };
    if !agent_session {
        return Message::refusal("ID_ROLE_MISMATCH");
    }
    let node = s.pin.node_id;
    let cluster = *dev_cluster(&node).unwrap().as_bytes();
    let (issued_at, not_after) = *s.times.lock().unwrap();
    let members = [MemberKey {
        member_id: s.member_id,
        public_key: s.member.public_key().as_ref(),
    }];
    let never = |_: &[u8; 16], _: u64| false;
    let Ok(device) = verify_decision(
        &r.device_decision,
        &VerifyContext {
            trust_domain: &s.trust_domain,
            cluster_id: cluster,
            audience: DEVICE_AUDIENCE,
            expected_kind: DecisionKind::Device,
            now_ms: issued_at,
            member_keys: &members,
            require_production: false,
            is_revoked: &never,
            presented_spki_sha256: None,
        },
    ) else {
        return Message::refusal("ID_ADMISSION_MISSING");
    };
    let device = device.decision.common;
    if device.node_id != *node.as_bytes() {
        return Message::refusal("ID_DEVICE_ASSOCIATION_MISMATCH");
    }
    let Some(role) = u16::try_from(r.role)
        .ok()
        .and_then(|c| ServiceRole::from_code(c).ok())
    else {
        return Message::refusal("ID_ROLE_MISMATCH");
    };
    let mode = *s.svc.lock().unwrap();
    if let SvcMode::Refuse(code) = mode {
        return Message::refusal(code);
    }
    // LeafForAnotherKey: the double's own key and proof, so the issuer accepts it but it is not the requested key
    let rng = SystemRandom::new();
    let other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let (key, pop) = match mode {
        SvcMode::LeafForAnotherKey => {
            let msg = svc_pop_message(
                &s.trust_domain,
                &node,
                role,
                &device.admission_id,
                r.config_generation,
            );
            (
                other.public_key().as_ref().to_vec(),
                other.sign(&rng, &msg).unwrap().as_ref().to_vec(),
            )
        }
        _ => (r.service_key.clone(), r.pop.clone()),
    };
    let leaf = match root.issue_admitted(
        &key,
        &pop,
        &node,
        role,
        &device.admission_id,
        r.config_generation,
        IssueTime(now_s()),
    ) {
        Ok(l) => l,
        Err(DevRootError::PopInvalid | DevRootError::KeyFormat | DevRootError::KeyNotOnCurve) => {
            return Message::refusal("ID_KEY_POSSESSION_FAILED");
        }
        Err(DevRootError::RoleNotAllowed(_)) => return Message::refusal("ID_ROLE_MISMATCH"),
        Err(e) => panic!("double: issue_admitted: {e}"),
    };
    let mut d = AdmissionDecision {
        common: DecisionCommon {
            admission_id: [0xB2; 16],
            generation: 1,
            trust_domain: s.trust_domain.clone(),
            cluster_id: cluster,
            node_id: device.node_id,
            key_epoch: device.key_epoch,
            hardware_class: "dev-bf3".to_owned(),
            evidence_digest: device.evidence_digest,
            challenge_id: device.challenge_id,
            claims: Vec::new(),
            policy: device.policy,
            reference_set: device.reference_set,
            collateral_generation: 0,
            verifier: (s.member_id, "double".to_owned()),
            issued_at_ms: issued_at,
            not_after_ms: not_after,
            audience: vec!["peers".to_owned(), "kms".to_owned()],
            mode: DecisionMode::Development,
            extensions: Vec::new(),
            separation: Separation::Dpu,
            trust_root: None,
        },
        service: Some(ServiceTerms {
            device_decision: (device.admission_id, device.generation),
            role: u64::from(role.code()),
            qualifier: None,
            service_key_spki_sha256: leaf_spki_sha256(leaf.cert_der.as_ref()).unwrap(),
            cert_serial: leaf.serial.clone(),
            software: Vec::new(),
            scope: ServiceScope {
                pools: Vec::new(),
                namespaces: NamespaceScope::Explicit(Vec::new()),
                scope_generation: 1,
            },
            config_generation: r.config_generation,
            development_epoch: 1,
        }),
    };
    if let SvcMode::Tamper(f) = mode {
        f(&mut d);
    }
    let decision = sign_decision(&d, |tbs| {
        s.member
            .sign(&rng, tbs)
            .ok()
            .map(|sig| sig.as_ref().to_vec())
    })
    .unwrap();
    Message::ServiceDecision(ServiceAdmissionResponse {
        decision,
        chain: vec![leaf.cert_der.to_vec()],
    })
}

/// A card in `Development` (its root created at the system clock), its `MK` certificate and key store.
pub(crate) struct Bed {
    dir: TmpDir,
    pub(crate) card: DevCard,
    clock: Arc<AtomicU64>,
}

impl Bed {
    pub(crate) fn new(tag: &str, enter: bool) -> Bed {
        let dir = tmp(&format!("devadm-{tag}"));
        let card = dev_card_at(&dir.0, true, now_s() * 1000);
        if enter {
            card.dev.enable(ROOT, &request(Some("area"))).unwrap();
        }
        Bed {
            dir,
            card,
            clock: Arc::new(AtomicU64::new(T0 + 1_000)),
        }
    }

    fn keys_dir(&self) -> std::path::PathBuf {
        self.dir.0.join("keys")
    }

    /// The card's state directory (its development root is `dev-identity/` below it).
    pub(crate) fn dir(&self) -> &std::path::Path {
        &self.dir.0
    }

    /// This card as the agent presents it.
    pub(crate) fn card(&self) -> Card {
        let keys: Keys = Arc::new(FileKeyStore::open(self.keys_dir()).unwrap());
        let node = NodeId::from_bytes(NODE).unwrap();
        static N: AtomicUsize = AtomicUsize::new(0);
        let mtk = format!("mtk-devadm-{}", N.fetch_add(1, Ordering::Relaxed));
        let chain = issue_mgmt_chain(
            keys.as_ref(),
            MK_KEY_NAME,
            &mtk,
            &node,
            &[],
            IssueTime(now_s()),
        )
        .unwrap();
        Card {
            node,
            key_epoch: self.card.floors.load().unwrap().key_epoch.get(),
            mk_certificate: chain.chain[1].clone(),
            keys,
        }
    }

    pub(crate) fn root(&self) -> Arc<DevRoot> {
        self.card.dev.dev_root().unwrap()
    }

    pub(crate) fn set_now(&self, ms: u64) {
        self.clock.store(ms, Ordering::SeqCst);
    }

    pub(crate) fn admission(&self, verifier: DevVerifier) -> DeviceAdmission {
        let c = Arc::clone(&self.clock);
        DeviceAdmission::new(
            Arc::clone(&self.card.dev),
            self.card(),
            verifier,
            Arc::new(move || c.load(Ordering::SeqCst)),
        )
    }
}

/// The window the agent computes for a decision issued at `issued_at` and asked for at `sent_at`.
fn window(issued_at: u64, not_after: u64, sent_at: u64) -> u64 {
    not_after.min(sent_at + (not_after - issued_at)) - SKEW_MARGIN_MS
}

/// ALLOW: against the development verifier the agent obtains its card's device decision, and `current` returns it
/// until its usable window ends. The bytes are the verifier's, and an independent `verify_decision` under the member key
/// accepts them for this node; the double accepted the agent's `MK` TLS identity and its forwarder signature. The
/// runner's plan waits until 2/3 of the window, then refreshes, and the refresh replaces the decision.
#[test]
fn allow_the_agent_obtains_and_holds_its_device_decision() {
    let bed = Bed::new("allow", true);
    rt().block_on(async {
        let double = Double::start(&bed.root(), &bed.card()).await;
        let a = bed.admission(double.config());
        assert_eq!(a.plan(a.now_ms()), Plan::Attempt, "nothing held yet");
        let got = a.refresh().await.unwrap();
        let now = T0 + 1_000;
        let until = window(T0, T0 + TTL, now);
        assert_eq!(got.usable_until_ms, until);
        let held = a.current(now).expect("held");
        assert_eq!(held, got);
        assert_eq!(held.admission_id, [0xA1; 16]);
        // the bytes verify independently for this node, under the member key the double signed with
        let root = bed.root();
        let members = [MemberKey {
            member_id: double.state.member_id,
            public_key: double.state.member.public_key().as_ref(),
        }];
        let never = |_: &[u8; 16], _: u64| false;
        let v = verify_decision(
            &held.bytes,
            &VerifyContext {
                trust_domain: root.trust_domain(),
                cluster_id: *dev_cluster(&NodeId::from_bytes(NODE).unwrap())
                    .unwrap()
                    .as_bytes(),
                audience: "svc-issuer",
                expected_kind: DecisionKind::Device,
                now_ms: now,
                member_keys: &members,
                require_production: false,
                is_revoked: &never,
                presented_spki_sha256: None,
            },
        )
        .unwrap();
        assert_eq!(v.decision.common.node_id, NODE);
        assert_eq!(v.decision.common.mode, DecisionMode::Development);
        // usable up to its window's last millisecond
        assert!(a.current(until - 1).is_some());
        // the runner waits until 2/3 of the window, then refreshes
        let refresh_at = now + (until - now) / 3 * 2;
        assert_eq!(a.plan(now), Plan::WaitUntil(refresh_at));
        assert_eq!(a.plan(refresh_at - 1), Plan::WaitUntil(refresh_at));
        assert_eq!(a.plan(refresh_at), Plan::Attempt);
        // a successful refresh replaces it with the new decision's window
        bed.set_now(refresh_at);
        double.times(refresh_at, refresh_at + TTL);
        let next = a.refresh().await.unwrap();
        assert_eq!(
            next.usable_until_ms,
            window(refresh_at, refresh_at + TTL, refresh_at)
        );
        assert_eq!(a.current(refresh_at), Some(next));
        assert_eq!(double.state.connections.load(Ordering::SeqCst), 2);
    });
}

/// DENY (INV-ID-09): at or past its usable window (`not_after` less the margin) the agent holds nothing, and a
/// dropped decision does not come back at an earlier time. A card clock behind the verifier's does not stretch it:
/// the window is the lifetime counted from the agent's ask, never more than `not_after`.
#[test]
fn deny_past_its_end_the_agent_holds_no_decision() {
    let bed = Bed::new("expiry", true);
    rt().block_on(async {
        let double = Double::start(&bed.root(), &bed.card()).await;
        let a = bed.admission(double.config());
        let got = a.refresh().await.unwrap();
        let until = got.usable_until_ms;
        assert!(
            until <= T0 + TTL - SKEW_MARGIN_MS,
            "never past not_after less the margin"
        );
        assert!(a.current(until - 1).is_some());
        assert_eq!(a.current(until), None, "at its end");
        assert_eq!(a.current(T0 + 1_000), None, "dropped, never revived");
        assert_eq!(a.plan(T0 + 1_000), Plan::Attempt);
        assert_eq!(a.current(T0 + TTL), None);

        // a card clock a day behind the verifier's: the decision lasts its lifetime from the ask, not a day longer
        let behind = T0 - 86_400_000;
        bed.set_now(behind);
        let got = a.refresh().await.unwrap();
        assert_eq!(got.usable_until_ms, behind + TTL - SKEW_MARGIN_MS);
        assert_eq!(a.current(behind + TTL - SKEW_MARGIN_MS), None);
    });
}

/// DENY: a failed refresh (the verifier refuses, then is unreachable) never extends the held decision: it is returned
/// unchanged until its own end, then none is held; and a later bad answer never replaces it.
#[test]
fn deny_a_failed_refresh_never_extends_the_decision() {
    let bed = Bed::new("refresh-fail", true);
    rt().block_on(async {
        let double = Double::start(&bed.root(), &bed.card()).await;
        let a = bed.admission(double.config());
        let held = a.refresh().await.unwrap();
        let until = held.usable_until_ms;
        let refresh_at = T0 + 1_000 + (until - T0 - 1_000) / 3 * 2;

        // the verifier refuses the refresh (with later times on offer, which must not leak in)
        bed.set_now(refresh_at);
        double.times(refresh_at, refresh_at + TTL);
        double.set(Mode::Refuse);
        assert_eq!(
            a.refresh().await,
            Err(Failure::Refused("ID_VERIFIER_OVERLOADED".to_owned()))
        );
        assert_eq!(a.current(refresh_at).as_ref(), Some(&held));
        assert_eq!(
            a.plan(refresh_at),
            Plan::Attempt,
            "retried, not rescheduled"
        );

        // a bad answer (another key) is not held either, and does not displace the held one
        double.set(Mode::StrangerKey);
        assert!(matches!(a.refresh().await, Err(Failure::Rejected(_))));
        assert_eq!(a.current(refresh_at).as_ref(), Some(&held));

        // the verifier goes away
        let endpoint = double.addr;
        double.stop().await;
        assert!(
            TcpStream::connect(endpoint).await.is_err(),
            "harness: still listening"
        );
        bed.set_now(until - 1);
        assert!(matches!(a.refresh().await, Err(Failure::Unreachable(_))));
        assert_eq!(
            a.current(until - 1).as_ref(),
            Some(&held),
            "unchanged, not extended"
        );
        assert_eq!(a.current(until), None, "dropped at its own end");
        assert_eq!(a.plan(until), Plan::Attempt);
    });
}

/// The failure a bad answer must produce.
type Want = fn(&Failure) -> bool;

fn other_node(d: &mut AdmissionDecision) {
    // the cluster stays this node's, so only the agent's own node check can refuse it
    d.common.node_id = [0x31; 16];
}
fn other_trust_domain(d: &mut AdmissionDecision) {
    d.common.trust_domain = "dev-ffffffffffffffff".to_owned();
}
fn other_key_epoch(d: &mut AdmissionDecision) {
    d.common.key_epoch += 1;
}
fn other_challenge(d: &mut AdmissionDecision) {
    d.common.challenge_id = [0x77; 16];
}
fn other_audience(d: &mut AdmissionDecision) {
    d.common.audience = vec!["peers".to_owned()];
}
fn expired(d: &mut AdmissionDecision) {
    d.common.issued_at_ms = T0 - TTL;
    d.common.not_after_ms = T0;
}
fn too_short(d: &mut AdmissionDecision) {
    d.common.not_after_ms = T0 + 1_000 + SKEW_MARGIN_MS + 10_000;
}

/// DENY: a decision for another node, under another key, of another trust domain, audience, key epoch or challenge, an
/// expired or too-short one, a malformed response and a challenge for another node are never held: from nothing held,
/// nothing is held after; with a decision held, it stays unchanged. (A production-mode decision in a development
/// trust domain cannot be built or decoded at all: the decision codec refuses it, so the agent's own mode check has no
/// signed input to test here.)
#[test]
fn deny_a_bad_decision_is_never_held() {
    let bed = Bed::new("bad", true);
    rt().block_on(async {
        let double = Double::start(&bed.root(), &bed.card()).await;
        let cases: [(Mode, Want); 10] = [
            (Mode::Tamper(other_node), |f| {
                *f == Failure::Rejected(Reject::OtherNode)
            }),
            (Mode::StrangerKey, |f| {
                *f == Failure::Rejected(Reject::Decision(DecisionError::UnknownSigner))
            }),
            (Mode::Tamper(other_trust_domain), |f| {
                *f == Failure::Rejected(Reject::Decision(DecisionError::TrustDomainMismatch))
            }),
            (Mode::Tamper(other_audience), |f| {
                *f == Failure::Rejected(Reject::Decision(DecisionError::AudienceMismatch))
            }),
            (Mode::Tamper(other_key_epoch), |f| {
                *f == Failure::Rejected(Reject::OtherKeyEpoch)
            }),
            (Mode::Tamper(other_challenge), |f| {
                *f == Failure::Rejected(Reject::NotThisExchange)
            }),
            (Mode::Tamper(expired), |f| {
                *f == Failure::Rejected(Reject::Decision(DecisionError::Expired))
            }),
            (Mode::Tamper(too_short), |f| {
                *f == Failure::Rejected(Reject::NoWindow)
            }),
            (Mode::Garbage, |f| {
                matches!(
                    f,
                    Failure::Rejected(Reject::Decision(DecisionError::Malformed(_)))
                )
            }),
            (Mode::ChallengeForAnotherNode, |f| {
                matches!(f, Failure::Protocol(_))
            }),
        ];
        // nothing held before: nothing held after
        let a = bed.admission(double.config());
        for (i, (mode, want)) in cases.iter().enumerate() {
            double.set(*mode);
            let e = a.refresh().await.expect_err("must not be held");
            assert!(want(&e), "case {i}: {e:?}");
            assert_eq!(a.current(T0 + 1_000), None, "case {i}");
        }
        // PRESERVE: the same double, honest, is held
        double.set(Mode::Honest);
        let held = a.refresh().await.unwrap();
        // a decision held: each bad answer leaves it unchanged
        for (i, (mode, want)) in cases.iter().enumerate() {
            double.set(*mode);
            let e = a.refresh().await.expect_err("must not be held");
            assert!(want(&e), "held, case {i}: {e:?}");
            assert_eq!(
                a.current(T0 + 1_000).as_ref(),
                Some(&held),
                "held, case {i}"
            );
        }
    });
}

/// DENY: a verifier whose TLS identity does not chain to the card's own development root completes no exchange
/// (nothing held), whatever its member key; PRESERVE: the same configuration with the root's own verifier is held.
#[test]
fn deny_a_verifier_of_another_root_is_not_trusted() {
    let bed = Bed::new("other-root", true);
    let other_dir = tmp("devadm-other-root-store");
    let other = DevRoot::create(&other_dir.0.join("root"), IssueTime(now_s())).unwrap();
    rt().block_on(async {
        let stranger = Double::start(&other, &bed.card()).await;
        let a = bed.admission(stranger.config());
        assert_eq!(
            a.refresh().await,
            Err(Failure::Unreachable("TLS handshake"))
        );
        assert_eq!(a.current(T0 + 1_000), None);
        let own = Double::start(&bed.root(), &bed.card()).await;
        let b = bed.admission(own.config());
        assert!(b.refresh().await.is_ok());
    });
}

/// DENY: leaving Development drops the decision with the root (current is None at once, the plan is idle, a refresh
/// is refused before any connection), the root change wakes the runner, and a re-entry under a new root does not
/// revive the old decision. Outside Development no verifier is contacted at all.
#[test]
fn deny_leaving_development_drops_the_decision() {
    // never entered: idle, no connection
    let cold = Bed::new("cold", false);
    rt().block_on(async {
        let dir = tmp("devadm-cold-root");
        let root = DevRoot::create(&dir.0.join("root"), IssueTime(now_s())).unwrap();
        let double = Double::start(&root, &cold.card()).await;
        let a = cold.admission(double.config());
        assert_eq!(a.plan(T0 + 1_000), Plan::Idle);
        assert_eq!(a.refresh().await, Err(Failure::NotInDevelopment));
        assert_eq!(double.state.connections.load(Ordering::SeqCst), 0);
    });

    let bed = Bed::new("leave", true);
    rt().block_on(async {
        let double = Double::start(&bed.root(), &bed.card()).await;
        let a = bed.admission(double.config());
        let changes = bed.card.dev.root_changes();
        a.refresh().await.unwrap();
        assert!(a.current(T0 + 1_000).is_some());
        bed.card.dev.disable(ROOT, "done").unwrap();
        assert!(changes.has_changed().unwrap(), "the runner is woken");
        assert_eq!(a.current(T0 + 1_000), None);
        assert_eq!(a.plan(T0 + 1_000), Plan::Idle);
        let before = double.state.connections.load(Ordering::SeqCst);
        assert_eq!(a.refresh().await, Err(Failure::NotInDevelopment));
        assert_eq!(double.state.connections.load(Ordering::SeqCst), before);
    });

    // held, then disable and re-enter without any read in between: the new root does not carry the old decision
    let bed = Bed::new("reenter", true);
    rt().block_on(async {
        let double = Double::start(&bed.root(), &bed.card()).await;
        let a = bed.admission(double.config());
        a.refresh().await.unwrap();
        bed.card.dev.disable(ROOT, "done").unwrap();
        bed.card.dev.enable(ROOT, &request(Some("area"))).unwrap();
        assert!(bed.card.dev.dev_root().is_ok());
        assert_eq!(
            a.current(T0 + 1_000),
            None,
            "bound to the root it was obtained under"
        );
    });
}

/// SEAM-13 §3.25: the retry backoff starts at 1 s, doubles and stops at 60 s.
#[test]
fn the_retry_backoff_doubles_to_sixty_seconds() {
    let mut b = 0;
    let mut seen = Vec::new();
    for _ in 0..9 {
        b = next_backoff(b);
        seen.push(b);
    }
    assert_eq!(
        seen,
        [
            1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000
        ]
    );
}

/// The forwarder signature's DER to `r || s` conversion: a key-store signature converts and verifies in fixed form;
/// a truncated or trailing-byte DER is refused.
#[test]
fn der_signatures_convert_to_the_fixed_form() {
    let dir = tmp("devadm-der");
    let store = FileKeyStore::create(dir.0.join("k")).unwrap();
    let spki = store.generate("k").unwrap();
    let point = &spki[spki.len() - 65..];
    for i in 0..16u8 {
        let msg = [i; 40];
        let der = store.sign("k", &msg).unwrap();
        let fixed = der_to_fixed(&der).unwrap();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(&msg, &fixed)
            .unwrap();
        assert_eq!(der_to_fixed(&der[..der.len() - 1]), None);
        let mut long = der.clone();
        long.push(0);
        assert_eq!(der_to_fixed(&long), None);
    }
}
