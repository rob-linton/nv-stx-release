//! WP-D3-17 B2: the service admission relay, against the B1 in-process development verifier double
//! ([`crate::device_admission::tests::Double::start_issuing`]) over real TLS, and on the real `agent.svcadmit.local`
//! socket (`bind_unix`, the kernel's `SO_PEERCRED`) where the peer matters.
//!
//! Fail-closed rules (XO), each a DENY with its PRESERVE: an unsupervised uid is refused before anything is read; the
//! role is always the unit's (a request naming another role is refused, and a uid whose unit is another role gets that
//! role's leaf only); a bad proof of possession is refused by the agent itself (nothing relayed); no current device
//! decision and outside `Development` are refused (nothing relayed); an answer that fails the agent's checks never
//! reaches the service; a device decision that ends, or is dropped or replaced, while the verifier is answering never
//! lets the answer through (the double holds its answer while the test moves the agent's clock or the held decision).
//! ALLOW: a supervised uid gets its leaf over the socket.
//!
//! The decisions are issued at the system clock (the bed's clock is set to it), because the leaves are.
//! `real_verifier_e2e` runs the relay against the real `nv-stx-verifier` binary.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::dev_svc_uri;
use nv_stx_identity::decision::AdmissionDecision;
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_types::id::NodeId;

use super::*;
use crate::device_admission::tests::{Bed, Double, Mode, SvcMode, TTL, now_s, rt};
use crate::devmode::tests::{NODE, ROOT, TmpDir, tmp};

mod real_verifier_e2e;

/// The development KMS unit (production table row).
const KMS: SupervisedUnit = SUPERVISED_UNITS[0];
/// A second unit of another role, for the "the unit's role only" cases (not in the production table).
const LB: SupervisedUnit = SupervisedUnit {
    unit: "nv-stx-lb.service",
    account: "nvstx-lb",
    role: ServiceRole::Lb,
};

/// A service's fresh key (the service holds it; the agent sees only the point and the proof).
pub(super) struct Svc(EcdsaKeyPair);

impl Svc {
    pub(super) fn new() -> Svc {
        Svc(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap())
    }

    pub(super) fn point(&self) -> Vec<u8> {
        self.0.public_key().as_ref().to_vec()
    }

    /// ECDSA P-256 SHA-256 (ASN.1) over `svc_pop_message`.
    pub(super) fn pop(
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

    /// The request a service of `role` sends, its proof made for `sign_role`.
    pub(super) fn ask(
        &self,
        td: &str,
        role: ServiceRole,
        sign_role: ServiceRole,
        device: &[u8; 16],
    ) -> ServiceAdmissionRequest {
        ServiceAdmissionRequest {
            service_key: self.point(),
            pop: self.pop(td, &node(), sign_role, device, 1),
            role: u64::from(role.code()),
            qualifier: String::new(),
            device_decision: Vec::new(),
            config_generation: 1,
        }
    }
}

pub(super) fn node() -> NodeId {
    NodeId::from_bytes(NODE).unwrap()
}

/// A card in `Development` holding its device decision from an issuing double, decisions at the system clock.
struct Setup {
    bed: Bed,
    double: Double,
    admission: Arc<DeviceAdmission>,
    td: String,
    device: [u8; 16],
}

async fn setup(tag: &str, refresh: bool) -> Setup {
    let bed = Bed::new(tag, true);
    let now = now_s() * 1000;
    bed.set_now(now);
    let double = Double::start_issuing(bed.root(), &bed.card()).await;
    double.times(now, now + TTL);
    let admission = Arc::new(bed.admission(double.config()));
    let device = if refresh {
        admission.refresh().await.unwrap().admission_id
    } else {
        [0; 16]
    };
    let td = bed.root().trust_domain().to_owned();
    Setup {
        bed,
        double,
        admission,
        td,
        device,
    }
}

impl Setup {
    fn relay(&self, map: Vec<(u32, SupervisedUnit)>) -> ServiceAdmissionRelay {
        ServiceAdmissionRelay::new(Arc::clone(&self.admission), UnitSource::Fixed(map)).unwrap()
    }
}

fn my_uid() -> u32 {
    nv_stx_net::proc_ids::current().unwrap().euid
}

/// The verifier connections `d` has accepted.
fn connections(d: &Double) -> usize {
    d.state
        .connections
        .load(std::sync::atomic::Ordering::SeqCst)
}

/// The SPKI and its SHA-256 of a point.
fn spki_hash(point: &[u8]) -> [u8; 32] {
    spki_sha256(&p256_spki(point).unwrap())
}

/// The relay's answer, checked independently: the decision under the member key for `role` and `point`, the leaf
/// chaining to `root` and naming this node and `role`.
fn assert_admitted(s: &Setup, sd: &ServiceAdmissionResponse, point: &[u8], role: ServiceRole) {
    let root = s.bed.root();
    let members = [MemberKey {
        member_id: s.double.state.member_id,
        public_key: s.double.state.member.public_key().as_ref(),
    }];
    let v = verify_decision(
        &sd.decision,
        &VerifyContext {
            trust_domain: root.trust_domain(),
            cluster_id: *dev_cluster(&node()).unwrap().as_bytes(),
            audience: "peers",
            expected_kind: DecisionKind::Service,
            now_ms: now_s() * 1000,
            member_keys: &members,
            require_production: false,
            is_revoked: &never_revoked,
            presented_spki_sha256: Some(spki_hash(point)),
        },
    )
    .expect("a peer verifies the relayed service decision");
    assert_eq!(
        v.decision.service.as_ref().unwrap().role,
        u64::from(role.code())
    );
    let leaf = CertificateDer::from(sd.chain[0].clone());
    assert_eq!(
        leaf_spki_sha256(leaf.as_ref()),
        Some(spki_hash(point)),
        "the leaf certifies exactly the requested key"
    );
    let vl = VerifiedLeaf::verify(
        core::slice::from_ref(&leaf),
        &[root.certificate()],
        UnixTime::now(),
        LeafUsage::ClientAuth,
    )
    .expect("the leaf chains to the card's development root");
    assert_eq!(
        vl.uri().to_string(),
        dev_svc_uri(root.trust_domain(), &node(), role).unwrap()
    );
}

/// A runtime directory with `agent/` as the binder wants it (0755, 0700, whatever the builder's umask), and the
/// group the test process can give the socket (its own primary group).
fn runtime_dir(tag: &str) -> (TmpDir, PathBuf, u32) {
    let d = tmp(&format!("svcadmit-{tag}"));
    let run = d.0.join("run");
    std::fs::create_dir_all(run.join("agent")).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(run.join("agent"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let gid = std::fs::metadata(&run).unwrap().gid();
    (d, run, gid)
}

/// One frame from `c`.
pub(super) fn read_frame(c: &mut StdUnixStream) -> (u64, Message) {
    let mut head = [0u8; HEADER_LEN];
    c.read_exact(&mut head).unwrap();
    let h = FrameHeader::decode(&head).unwrap();
    let mut body = vec![0u8; h.body_len as usize];
    c.read_exact(&mut body).unwrap();
    (h.request_id, decode_body(&h, &body).unwrap())
}

/// Accepts one connection on `l` and dispatches it as `serve` does.
fn accept_one(
    l: UnixListenerHandle,
    relay: Arc<ServiceAdmissionRelay>,
    handle: tokio::runtime::Handle,
) -> std::thread::JoinHandle<u32> {
    std::thread::spawn(move || {
        let (stream, cred) = l.accept().unwrap();
        let uid = cred.uid();
        dispatch(
            stream,
            &cred,
            &relay,
            &handle,
            &Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        );
        uid
    })
}

/// The `/etc/passwd` lines of a card with the service accounts.
const PASSWD_TEXT: &str = "root:x:0:0:root:/root:/bin/bash\n\
nvstx-agent:x:990:990::/var/lib/nv-stx/agent:/usr/sbin/nologin\n\
nvstx-kms:x:991:991::/nonexistent:/usr/sbin/nologin\n\
nvstx-lb:x:992:992::/nonexistent:/usr/sbin/nologin\n\
nvstx-tikv:x:993:993::/nonexistent:/usr/sbin/nologin\n\
operator:x:1000:1000::/home/operator:/bin/bash\n";

/// DENY: the peer → unit map refuses every uid that is not exactly one supervised unit's: an unknown uid, the agent's,
/// root's, a uid two units share (TiKV and PD run as one account), an account listed twice, a uid another account
/// shares, and a unit whose account is not installed. PRESERVE: `nvstx-kms`'s uid is the KMS unit, and with a second
/// unit in the table `nvstx-lb`'s uid is that unit, never the KMS's.
#[test]
fn deny_the_peer_map_refuses_every_uid_that_is_not_exactly_one_unit() {
    let entries = crate::accounts::parse_passwd(PASSWD_TEXT).unwrap();
    let tikv = SupervisedUnit {
        unit: "nv-stx-tikv.service",
        account: "nvstx-tikv",
        role: ServiceRole::MetadataTikv,
    };
    let pd = SupervisedUnit {
        unit: "nv-stx-pd.service",
        account: "nvstx-tikv",
        role: ServiceRole::MetadataPd,
    };
    let table = [KMS, LB, tikv, pd];
    assert_eq!(unit_of_uid(&entries, &table, 991), Some(KMS));
    assert_eq!(unit_of_uid(&entries, &table, 992), Some(LB));
    for uid in [0, 990, 993, 1000, 4242] {
        assert_eq!(unit_of_uid(&entries, &table, uid), None, "uid {uid}");
    }
    // the production table: the KMS only
    assert_eq!(unit_of_uid(&entries, &SUPERVISED_UNITS, 991), Some(KMS));
    assert_eq!(unit_of_uid(&entries, &SUPERVISED_UNITS, 992), None);
    // an account listed twice maps neither uid
    let twice = format!("{PASSWD_TEXT}nvstx-kms:x:995:995::/nonexistent:/usr/sbin/nologin\n");
    let entries = crate::accounts::parse_passwd(&twice).unwrap();
    assert_eq!(unit_of_uid(&entries, &table, 991), None);
    assert_eq!(unit_of_uid(&entries, &table, 995), None);
    // a uid another account shares is not the unit's alone
    let shared = format!("{PASSWD_TEXT}evil:x:991:991::/tmp:/bin/sh\n");
    let entries = crate::accounts::parse_passwd(&shared).unwrap();
    assert_eq!(unit_of_uid(&entries, &table, 991), None);
    // no nvstx-kms account: the unit maps no uid
    let absent = PASSWD_TEXT.replace("nvstx-kms:", "nvstx-kmx:");
    let entries = crate::accounts::parse_passwd(&absent).unwrap();
    assert_eq!(unit_of_uid(&entries, &table, 991), None);

    // the relay over a passwd file: root and the overflow (unmapped) uid before the file is read
    let d = tmp("svcadmit-passwd");
    let file = d.0.join("passwd");
    std::fs::write(&file, PASSWD_TEXT).unwrap();
    rt().block_on(async {
        let s = setup("passwd", false).await;
        let relay =
            ServiceAdmissionRelay::new(Arc::clone(&s.admission), UnitSource::Passwd(file.clone()))
                .unwrap();
        assert_eq!(relay.unit_for(991), Ok(KMS));
        assert_eq!(relay.unit_for(992), Err(Refusal::Unsupervised));
        assert_eq!(relay.unit_for(0), Err(Refusal::Unsupervised));
        let overflow = nv_stx_net::proc_ids::current().unwrap().overflow;
        assert_eq!(relay.unit_for(overflow), Err(Refusal::Unsupervised));
        let missing = ServiceAdmissionRelay::new(
            Arc::clone(&s.admission),
            UnitSource::Passwd(d.0.join("absent")),
        )
        .unwrap();
        assert_eq!(missing.unit_for(991), Err(Refusal::Unsupervised));
    });
}

/// DENY on the real socket: the test process's uid is no supervised unit, so its connection is refused at accept
/// with `ID_ROLE_MISMATCH` before it sends anything (the refusal arrives with request id 0 while the client has written
/// nothing), and nothing reaches the verifier; a later request on that connection is never read. PRESERVE: the same
/// uid mapped to the KMS unit is relayed (the ALLOW below).
#[test]
fn deny_an_unsupervised_uid_is_refused_before_anything_else() {
    let rt = rt();
    let s = rt.block_on(setup("unsupervised", true));
    let (_d, run, gid) = runtime_dir("unsupervised");
    let l = bind(&run, gid).unwrap();
    let meta = std::fs::metadata(l.path()).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o660, "the registry row's mode");
    assert_eq!(meta.gid(), gid, "the socket's group");
    let relay = Arc::new(s.relay(vec![(my_uid().wrapping_add(1), KMS)]));
    let before = connections(&s.double);
    let server = accept_one(l, relay, rt.handle().clone());
    let mut c = StdUnixStream::connect(run.join(SOCKET)).unwrap();
    let (id, m) = read_frame(&mut c);
    assert_eq!(id, 0, "refused before any request was read");
    assert_eq!(m, Message::refusal("ID_ROLE_MISMATCH"));
    let req = Svc::new().ask(&s.td, ServiceRole::Kms, ServiceRole::Kms, &s.device);
    let _ = c.write_all(&encode_frame(1, &Message::ServiceAdmission(req)).unwrap());
    let mut rest = Vec::new();
    let _ = c.read_to_end(&mut rest);
    assert!(rest.is_empty(), "nothing more is answered");
    assert_eq!(server.join().unwrap(), my_uid());
    assert_eq!(s.double.relayed_count(), 0, "nothing relayed");
    assert_eq!(
        connections(&s.double),
        before,
        "the verifier was never contacted"
    );
}

/// ALLOW on the real socket: the test process's uid mapped to the KMS unit sends its key and proof and gets the
/// verifier's service decision and a leaf for exactly its key, chaining to the card's development root with the URI
/// `nvstx://dev-…/cl_…/node/<card>/role/kms`. The relayed request was made on the card's `agent` session, with the
/// unit's role and the device decision the agent holds; the service's request carried neither.
#[test]
fn allow_a_supervised_uid_gets_its_leaf() {
    let rt = rt();
    let s = rt.block_on(setup("allow", true));
    let (_d, run, gid) = runtime_dir("allow");
    let l = bind(&run, gid).unwrap();
    let relay = Arc::new(s.relay(vec![(my_uid(), KMS)]));
    let server = accept_one(l, relay, rt.handle().clone());
    let svc = Svc::new();
    let req = svc.ask(&s.td, ServiceRole::Kms, ServiceRole::Kms, &s.device);
    let path = run.join(SOCKET);
    let (id, m) = rt.block_on(async move {
        // the relay runs on this runtime while the client blocks on its own thread
        tokio::task::spawn_blocking(move || {
            let mut c = StdUnixStream::connect(path).unwrap();
            c.write_all(&encode_frame(7, &Message::ServiceAdmission(req)).unwrap())
                .unwrap();
            read_frame(&mut c)
        })
        .await
        .unwrap()
    });
    server.join().unwrap();
    assert_eq!(id, 7, "the answer repeats the request id");
    let Message::ServiceDecision(sd) = m else {
        panic!("expected a service decision, got {m:?}");
    };
    assert_admitted(&s, &sd, &svc.point(), ServiceRole::Kms);
    let relayed = s.double.state.relayed.lock().unwrap().clone();
    assert_eq!(relayed.len(), 1);
    let (agent_session, r) = &relayed[0];
    assert!(*agent_session, "relayed on the card's agent identity");
    assert_eq!(r.role, u64::from(ServiceRole::Kms.code()));
    assert_eq!(r.service_key, svc.point());
    let held = s.admission.current(s.admission.now_ms()).unwrap();
    assert_eq!(
        r.device_decision,
        held.bytes.to_vec(),
        "the held device decision"
    );

    // DENY on the same socket: a supervised peer's frame that is not a request is refused, nothing relayed
    let (_d2, run2, gid2) = runtime_dir("malformed");
    let l = bind(&run2, gid2).unwrap();
    let relay = Arc::new(s.relay(vec![(my_uid(), KMS)]));
    let server = accept_one(l, relay, rt.handle().clone());
    let path = run2.join(SOCKET);
    let (_, m) = rt.block_on(async move {
        tokio::task::spawn_blocking(move || {
            let mut c = StdUnixStream::connect(path).unwrap();
            c.write_all(&encode_frame(3, &Message::refusal("ID_ROLE_MISMATCH")).unwrap())
                .unwrap();
            read_frame(&mut c)
        })
        .await
        .unwrap()
    });
    server.join().unwrap();
    assert_eq!(m, Message::refusal("ID_EVIDENCE_MALFORMED"));
    assert_eq!(s.double.relayed_count(), 1, "nothing more relayed");
}

/// DENY (the role is always the unit's): a KMS unit's request naming `lb` is refused, not overridden; a qualifier or
/// a device decision in the request is refused; an `lb` unit asking for `kms` is refused, and an `lb` unit's proof made
/// for `kms` fails the agent's own check (the message is built from the unit's role). Nothing of these is relayed.
/// PRESERVE: the `lb` unit asking for `lb` gets a leaf naming `lb`, never `kms`.
#[test]
fn deny_a_wrong_role() {
    rt().block_on(async {
        let s = setup("role", true).await;
        let relay = s.relay(Vec::new());
        let svc = Svc::new();
        let (kms, lb) = (ServiceRole::Kms, ServiceRole::Lb);
        assert_eq!(
            relay.relay(KMS, &svc.ask(&s.td, lb, lb, &s.device)).await,
            Err(Refusal::RoleMismatch)
        );
        let mut q = svc.ask(&s.td, kms, kms, &s.device);
        q.qualifier = "cp-019".to_owned();
        assert_eq!(relay.relay(KMS, &q).await, Err(Refusal::Qualified));
        let mut d = svc.ask(&s.td, kms, kms, &s.device);
        d.device_decision = vec![0xA5; 32];
        assert_eq!(
            relay.relay(KMS, &d).await,
            Err(Refusal::DeviceDecisionPresented)
        );
        assert_eq!(
            relay.relay(LB, &svc.ask(&s.td, kms, kms, &s.device)).await,
            Err(Refusal::RoleMismatch),
            "a uid whose unit is lb never gets a kms leaf"
        );
        assert_eq!(
            relay.relay(LB, &svc.ask(&s.td, lb, kms, &s.device)).await,
            Err(Refusal::KeyPossession),
            "a proof for another role than the unit's"
        );
        assert_eq!(s.double.relayed_count(), 0, "nothing relayed");
        assert_eq!(Refusal::RoleMismatch.code(), "ID_ROLE_MISMATCH");

        let sd = relay
            .relay(LB, &svc.ask(&s.td, lb, lb, &s.device))
            .await
            .unwrap();
        assert_admitted(&s, &sd, &svc.point(), lb);
        assert_eq!(
            s.double.state.relayed.lock().unwrap()[0].1.role,
            u64::from(lb.code())
        );
    });
}

/// DENY (INV-ID-08, the agent checks the proof before relaying): a proof by another key, over another configuration
/// generation, over another device decision, an empty proof, a key that is not an uncompressed P-256 point and a point
/// off the curve are each `ID_KEY_POSSESSION_FAILED`, and none is relayed. PRESERVE: the honest proof is relayed.
#[test]
fn deny_a_bad_proof_of_possession() {
    rt().block_on(async {
        let s = setup("pop", true).await;
        let relay = s.relay(Vec::new());
        let (svc, other) = (Svc::new(), Svc::new());
        let kms = ServiceRole::Kms;
        let good = svc.ask(&s.td, kms, kms, &s.device);
        let mut cases = Vec::new();
        let mut by_other = good.clone();
        by_other.pop = other.pop(&s.td, &node(), kms, &s.device, 1);
        cases.push(("another key", by_other));
        let mut cfg = good.clone();
        cfg.config_generation = 2;
        cases.push(("another configuration generation", cfg));
        let mut dev = good.clone();
        dev.pop = svc.pop(&s.td, &node(), kms, &[0x77; 16], 1);
        cases.push(("another device decision", dev));
        let mut empty = good.clone();
        empty.pop = Vec::new();
        cases.push(("an empty proof", empty));
        let mut short = good.clone();
        short.service_key.truncate(64);
        cases.push(("a 64-byte key", short));
        let mut compressed = good.clone();
        compressed.service_key[0] = 0x02;
        cases.push(("not an uncompressed point", compressed));
        let mut off = good.clone();
        off.service_key[64] ^= 1;
        cases.push(("a point off the curve", off));
        for (what, r) in cases {
            let got = relay.relay(KMS, &r).await;
            assert_eq!(got, Err(Refusal::KeyPossession), "{what}");
            assert_eq!(got.unwrap_err().code(), "ID_KEY_POSSESSION_FAILED");
        }
        assert_eq!(s.double.relayed_count(), 0, "nothing relayed");
        let sd = relay.relay(KMS, &good).await.unwrap();
        assert_admitted(&s, &sd, &svc.point(), kms);
    });
}

/// DENY (INV-ID-01): with no device decision held (none obtained yet, then one past its usable window) the request is
/// `ID_ADMISSION_MISSING` and the verifier is never contacted. PRESERVE: once the decision is held, it is relayed.
#[test]
fn deny_no_device_decision_held() {
    rt().block_on(async {
        let s = setup("no-device", false).await;
        let relay = s.relay(Vec::new());
        let svc = Svc::new();
        let kms = ServiceRole::Kms;
        let r = relay.relay(KMS, &svc.ask(&s.td, kms, kms, &[0; 16])).await;
        assert_eq!(r, Err(Refusal::NoDeviceDecision));
        assert_eq!(r.unwrap_err().code(), "ID_ADMISSION_MISSING");
        assert_eq!(connections(&s.double), 0);
        let held = s.admission.refresh().await.unwrap();
        let ok = svc.ask(&s.td, kms, kms, &held.admission_id);
        let sd = relay.relay(KMS, &ok).await.unwrap();
        assert_admitted(&s, &sd, &svc.point(), kms);
        // past its usable window: none is held, nothing relayed
        s.bed.set_now(held.usable_until_ms);
        assert_eq!(relay.relay(KMS, &ok).await, Err(Refusal::NoDeviceDecision));
        assert_eq!(s.double.relayed_count(), 1);
    });
}

/// The reason of a [`Refusal::DecisionEnded`] the relay gave, or a panic naming what it gave instead.
fn ended(r: Result<ServiceAdmissionResponse, Refusal>, what: &str) -> &'static str {
    match r {
        Err(e @ Refusal::DecisionEnded(why)) => {
            assert_eq!(e.code(), "ID_ADMISSION_MISSING", "{what}");
            why
        }
        other => panic!("{what}: expected the decision to have ended, got {other:?}"),
    }
}

const AFTER_END: &str = "the answer arrived after the relayed decision's usable end";
const DROPPED_OR_REPLACED: &str = "it was dropped or replaced during the relay";

/// DENY (INV-ID-09 in the agent itself, never left to the verifier), each against the double holding its answer: with
/// less than `MIN_RELAY_WINDOW_MS` of the decision's usable window left nothing is relayed (the verifier is never
/// contacted); a verifier that does not answer before the window's end is abandoned at it (the relay deadline is the
/// window's remainder, here under `RELAY_DEADLINE`); a verifier that answers after the decision's usable end on the
/// agent's clock gets its answer dropped, so the service on the real socket reads `ID_ADMISSION_MISSING` and no leaf,
/// although the verifier issued one; and a refresh during the relay that holds a decision with the same `admission_id`
/// but a later window does not rescue an answer that came back after the relayed decision's own end. PRESERVE: at
/// exactly the minimum remainder, and after the refresh, the relay returns the leaf.
#[test]
fn deny_a_decision_that_expires_mid_relay() {
    const { assert!(RELAY_DEADLINE_MS < SKEW_MARGIN_MS) };
    let rt = rt();
    let s = rt.block_on(setup("expire", true));
    let kms = ServiceRole::Kms;
    let held = s.admission.current(s.admission.now_ms()).unwrap();
    let end = held.usable_until_ms;
    let relay = Arc::new(s.relay(vec![(my_uid(), KMS)]));
    let svc = Svc::new();
    let req = svc.ask(&s.td, kms, kms, &held.admission_id);
    rt.block_on(async {
        // too little left: refused before the verifier is contacted
        let before = connections(&s.double);
        s.bed.set_now(end - MIN_RELAY_WINDOW_MS + 1);
        assert_eq!(
            ended(relay.relay(KMS, &req).await, "below the minimum"),
            "too little of its usable window is left to relay"
        );
        assert_eq!(connections(&s.double), before, "never contacted");
        assert_eq!(s.double.relayed_count(), 0);
        // PRESERVE: exactly the minimum left, the verifier answers at once
        s.bed.set_now(end - MIN_RELAY_WINDOW_MS);
        let sd = relay.relay(KMS, &req).await.unwrap();
        assert_admitted(&s, &sd, &svc.point(), kms);
        assert_eq!(s.double.relayed_count(), 1);

        // a verifier that never answers: the relay ends at the window's end (300 ms after the minimum), not at
        // RELAY_DEADLINE or the inner 30 s call bound
        s.bed.set_now(end - MIN_RELAY_WINDOW_MS - 300);
        let (arrived, release) = s.double.pause_svc();
        let started = std::time::Instant::now();
        let ctl = async {
            arrived.await.unwrap();
            drop(release);
        };
        let (r, ()) = tokio::join!(relay.relay(KMS, &req), ctl);
        assert_eq!(
            ended(r, "a verifier held past the window"),
            "its usable window ended during the relay"
        );
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(MIN_RELAY_WINDOW_MS) && took < RELAY_DEADLINE,
            "cut at the window's end: {took:?}"
        );
        assert_eq!(
            s.double.relayed_count(),
            2,
            "the verifier issued a leaf whose answer never arrived"
        );
    });

    // the verifier answers after the decision's usable end on the agent's clock: on the real socket, the service reads
    // a refusal and no leaf, while the verifier did issue one
    s.bed.set_now(end - 60_000);
    let (_d, run, gid) = runtime_dir("expire");
    let l = bind(&run, gid).unwrap();
    let server = accept_one(l, Arc::clone(&relay), rt.handle().clone());
    let path = run.join(SOCKET);
    let wire = encode_frame(9, &Message::ServiceAdmission(req.clone())).unwrap();
    let (arrived, release) = s.double.pause_svc();
    let (id, m) = rt.block_on(async {
        let client = tokio::task::spawn_blocking(move || {
            let mut c = StdUnixStream::connect(path).unwrap();
            c.write_all(&wire).unwrap();
            read_frame(&mut c)
        });
        arrived.await.unwrap();
        s.bed.set_now(end);
        release.send(()).unwrap();
        client.await.unwrap()
    });
    server.join().unwrap();
    assert_eq!(id, 9);
    assert_eq!(
        m,
        Message::refusal("ID_ADMISSION_MISSING"),
        "no leaf reaches the service"
    );
    assert_eq!(s.double.relayed_count(), 3, "the verifier answered");

    rt.block_on(async {
        // a refresh during the relay holds a decision with the same admission_id and a later window; the answer came
        // back after the relayed decision's own end, so it is still dropped
        s.bed.set_now(end - 10_000);
        let (arrived, release) = s.double.pause_svc();
        let ctl = async {
            arrived.await.unwrap();
            s.double.times(end, end + TTL);
            s.bed.set_now(end);
            let renewed = s.admission.refresh().await.unwrap();
            assert_eq!(renewed.admission_id, held.admission_id);
            assert!(renewed.usable_until_ms > end);
            release.send(()).unwrap();
        };
        let (r, ()) = tokio::join!(relay.relay(KMS, &req), ctl);
        assert_eq!(ended(r, "answered after the relayed end"), AFTER_END);
        assert_eq!(s.double.relayed_count(), 4);
        // PRESERVE: the renewed decision is relayed
        let sd = relay.relay(KMS, &req).await.unwrap();
        assert_admitted(&s, &sd, &svc.point(), kms);
    });
}

/// DENY (INV-ID-01: the decision relayed is still the card's current one when the answer is back), each against the
/// double holding its answer: a refresh during the relay replaces the held decision with another `admission_id`, and
/// a development disable during the relay drops it; in both the verifier issued a leaf and the relay returns
/// `ID_ADMISSION_MISSING` without it. Without the re-check the first answer would pass every answer check (it is bound
/// to the device decision the agent presented). PRESERVE: the replacement decision is relayed.
#[test]
fn deny_a_decision_replaced_or_dropped_mid_relay() {
    rt().block_on(async {
        let s = setup("replace", true).await;
        let relay = s.relay(Vec::new());
        let kms = ServiceRole::Kms;
        let svc = Svc::new();
        let first = svc.ask(&s.td, kms, kms, &s.device);
        let (arrived, release) = s.double.pause_svc();
        let ctl = async {
            arrived.await.unwrap();
            s.double
                .set(Mode::Tamper(|d| d.common.admission_id = [0xA2; 16]));
            let replaced = s.admission.refresh().await.unwrap();
            assert_eq!(replaced.admission_id, [0xA2; 16]);
            release.send(()).unwrap();
        };
        let (r, ()) = tokio::join!(relay.relay(KMS, &first), ctl);
        assert_eq!(ended(r, "replaced mid-relay"), DROPPED_OR_REPLACED);
        assert_eq!(s.double.relayed_count(), 1, "the verifier answered");
        assert_eq!(
            s.admission
                .current(s.admission.now_ms())
                .unwrap()
                .admission_id,
            [0xA2; 16],
            "the replacement is held"
        );

        // PRESERVE: the replacement decision is relayed
        s.double.set(Mode::Honest);
        let second = svc.ask(&s.td, kms, kms, &[0xA2; 16]);
        let sd = relay.relay(KMS, &second).await.unwrap();
        assert_admitted(&s, &sd, &svc.point(), kms);

        // a disable during the relay drops the held decision
        let (arrived, release) = s.double.pause_svc();
        let ctl = async {
            arrived.await.unwrap();
            s.bed.card.dev.disable(ROOT, "done").unwrap();
            release.send(()).unwrap();
        };
        let (r, ()) = tokio::join!(relay.relay(KMS, &second), ctl);
        assert_eq!(ended(r, "dropped mid-relay"), DROPPED_OR_REPLACED);
        assert_eq!(s.double.relayed_count(), 3, "the verifier answered");
        assert!(s.admission.current(s.admission.now_ms()).is_none());
    });
}

/// DENY (INV-ID-17): outside `Development` (never entered; then entered, admitted and disabled) the request is refused
/// and nothing is relayed: there is no root, no agent identity and no device decision.
#[test]
fn deny_outside_development() {
    rt().block_on(async {
        let cold = Bed::new("svcadmit-cold", false);
        let dir = tmp("svcadmit-cold-root");
        let root = Arc::new(DevRoot::create(&dir.0.join("root"), IssueTime(now_s())).unwrap());
        let double = Double::start_issuing(Arc::clone(&root), &cold.card()).await;
        let admission = Arc::new(cold.admission(double.config()));
        let relay =
            ServiceAdmissionRelay::new(Arc::clone(&admission), UnitSource::Fixed(Vec::new()))
                .unwrap();
        let svc = Svc::new();
        let kms = ServiceRole::Kms;
        let r = relay
            .relay(KMS, &svc.ask(root.trust_domain(), kms, kms, &[0; 16]))
            .await;
        assert_eq!(r, Err(Refusal::NotInDevelopment));
        assert_eq!(connections(&double), 0);

        let s = setup("leave", true).await;
        let relay = s.relay(Vec::new());
        let ok = svc.ask(&s.td, kms, kms, &s.device);
        assert!(relay.relay(KMS, &ok).await.is_ok(), "PRESERVE");
        s.bed.card.dev.disable(ROOT, "done").unwrap();
        assert_eq!(relay.relay(KMS, &ok).await, Err(Refusal::NotInDevelopment));
        assert_eq!(s.double.relayed_count(), 1, "nothing more relayed");
    });
}

/// DENY: an answer that fails the agent's checks never reaches the service: a leaf (and decision) for another key, a
/// decision for another role, node, configuration generation or device decision, a decision under another trust
/// domain, the verifier's own refusal (passed through), and a leaf outside its validity at the agent's clock (an empty
/// chain is refused by the `nvid/1` codec itself). PRESERVE: the honest answer is returned.
#[test]
fn deny_a_bad_answer_is_never_returned() {
    rt().block_on(async {
        let s = setup("answer", true).await;
        let relay = s.relay(Vec::new());
        let kms = ServiceRole::Kms;
        type T = fn(&mut AdmissionDecision);
        let tampers: [(&str, T, &str); 5] = [
            (
                "another role",
                |d| d.service.as_mut().unwrap().role = u64::from(ServiceRole::Lb.code()),
                "a decision for another role",
            ),
            (
                "another node",
                |d| d.common.node_id = [0x31; 16],
                "a decision for another node",
            ),
            (
                "another configuration generation",
                |d| d.service.as_mut().unwrap().config_generation = 9,
                "a decision for another configuration generation",
            ),
            (
                "another device decision",
                |d| d.service.as_mut().unwrap().device_decision.0 = [0x77; 16],
                "a decision bound to another device decision",
            ),
            (
                "another trust domain",
                |d| d.common.trust_domain = "dev-0000000000000000".to_owned(),
                "the service decision",
            ),
        ];
        for (what, f, why) in tampers {
            s.double.set_svc(SvcMode::Tamper(f));
            let r = relay
                .relay(KMS, &Svc::new().ask(&s.td, kms, kms, &s.device))
                .await;
            match r {
                Err(Refusal::Rejected(_, w)) => assert_eq!(w, why, "{what}"),
                other => panic!("{what}: {other:?}"),
            }
        }
        s.double.set_svc(SvcMode::LeafForAnotherKey);
        let r = relay
            .relay(KMS, &Svc::new().ask(&s.td, kms, kms, &s.device))
            .await;
        assert!(
            matches!(r, Err(Refusal::Rejected(_, "the service decision"))),
            "a decision bound to another key: {r:?}"
        );
        s.double.set_svc(SvcMode::Refuse("ID_VERIFIER_OVERLOADED"));
        let r = relay
            .relay(KMS, &Svc::new().ask(&s.td, kms, kms, &s.device))
            .await;
        assert_eq!(
            r,
            Err(Refusal::Refused("ID_VERIFIER_OVERLOADED".to_owned()))
        );
        s.double.set_svc(SvcMode::Honest);
        let svc = Svc::new();
        let sd = relay
            .relay(KMS, &svc.ask(&s.td, kms, kms, &s.device))
            .await
            .unwrap();
        assert_admitted(&s, &sd, &svc.point(), kms);

        // a leaf outside its validity at the agent's clock (two days ahead of the system clock the leaf was issued
        // at; the decisions are issued at the agent's clock, so only the leaf is out of time) is never returned
        let ahead = now_s() * 1000 + 2 * 86_400_000;
        s.bed.set_now(ahead);
        s.double.times(ahead, ahead + TTL);
        let held = s.admission.refresh().await.unwrap();
        let r = relay
            .relay(KMS, &Svc::new().ask(&s.td, kms, kms, &held.admission_id))
            .await;
        assert_eq!(
            r,
            Err(Refusal::Rejected(IdCode::CertExpired, "the leaf's chain"))
        );
    });
}

/// The owed SEAM-12 row: `agent.svcadmit.local` 0x0008, a local unix-stream socket, mode 0660 with a group, never an
/// "other" bit; the binder refuses it without a group.
#[test]
fn the_listener_row_is_a_local_0660_socket() {
    let s = spec();
    assert_eq!(s.id, ListenerId(0x0008));
    assert_eq!(s.name, "agent.svcadmit.local");
    assert_eq!(s.plane, NetworkPlane::Local);
    assert_eq!(s.transport, ListenerTransport::UnixStream);
    assert_eq!(s.default_socket, Some(SOCKET));
    assert_eq!(s.socket_mode, Some(0o660));
    let (_d, run, _) = runtime_dir("nogroup");
    assert!(matches!(
        bind_unix(&s, &BindPlan::Unix { path: SOCKET }, &run, None),
        Err(NetError::SocketModeInvalid)
    ));
}
