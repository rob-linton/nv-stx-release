//! WP-D3-15 slice 1: the `nvkms/1` lease client against an in-test stub KMS on a real Unix socket.
//!
//! The stub runs the production server TLS profile (`kms_server_config`) with a leaf from a real development root
//! (`DevRoot`, the issuer of the colocated development KMS), reads frames with the proto codec, answers `HELLO` with
//! the golden `hello-ack` frame and `AcquireLease` with the golden `response-grant-object-record` grant
//! (`schemas/rpc/kms/v1/fixtures/nvkm.v1/cases.tsv`, written by the independent `tools/fixture-ref/nvkm_ref.py`),
//! patched to answer the request. Time is a manual `MonotonicClock` the stub advances while it "works", so every
//! deadline below is exact.
//!
//! There is no end-to-end case against kms-feasibility's lease (#1429): that tool uses private framing, not `nvkm/1`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DevLeaf, DevRoot, dev_svc_uri, pop_message};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::kms_server_config;
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_kms_client::filter::FilterError;
use nv_stx_kms_client::lease::{Lease, LeaseRequest, MonoInstant};
use nv_stx_kms_client::provider::{KmsProvider, ProviderHello};
use nv_stx_kms_client::session::{ClientError, ClientKey, HelloParams, KmsSession, LocalKmsConfig};
use nv_stx_kms_client::{DataKmsStatus, KeyError, KeyProviderHandle, Unavailable};
use nv_stx_kms_proto::frame::{
    DEFAULT_MAX_BODY, FrameHeader, HEADER_LEN, decode_body, decode_frame, encode_frame,
};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef};
use nv_stx_kms_proto::lease_types::{
    KeySelector, KeyTransportReport, KeyTransportReportParts, Separation,
};
use nv_stx_kms_proto::messages::{self as wire, Message, NODE_MODE_DEVELOPMENT};
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode};
use nv_stx_locks::MonotonicClock;
use nv_stx_types::ServiceRole;
use nv_stx_types::canon::Cbe;
use nv_stx_types::id::{InstanceId, KeyAuthorityId, LeaseId, NodeId};
use nv_stx_types::profile::{KeyAuthorityRef, ProfileRef as DmProfileRef};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{CertificateError, RootCertStore, ServerConfig, ServerConnection, StreamOwned};

const CASES: &str = include_str!("../../../schemas/rpc/kms/v1/fixtures/nvkm.v1/cases.tsv");
const NS_PER_MS: u64 = 1_000_000;
/// The clock's start: an arbitrary boot-time reading.
const T0: u64 = 7_000 * NS_PER_MS;

// ---------------------------------------------------------------------------------------------------------------
// clock

/// A manual `CLOCK_BOOTTIME`: the test and the stub move it.
struct ManualClock(AtomicU64);

impl ManualClock {
    fn advance_ms(&self, ms: u64) {
        self.0.fetch_add(ms * NS_PER_MS, Ordering::SeqCst);
    }
    fn now(&self) -> MonoInstant {
        MonoInstant::now(self)
    }
}

impl MonotonicClock for ManualClock {
    fn boottime_ns(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn at_ms(ms: u64) -> MonoInstant {
    MonoInstant::from_nanos(T0 + ms * NS_PER_MS)
}

// ---------------------------------------------------------------------------------------------------------------
// golden frames

fn golden(name: &str) -> Message {
    let hex = CASES
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| {
            let mut it = l.split('\t');
            (it.next() == Some(name)).then(|| it.next().unwrap().to_owned())
        })
        .unwrap();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    decode_frame(&bytes, DEFAULT_MAX_BODY).unwrap().1
}

fn golden_ack() -> wire::HelloAck {
    match golden("hello-ack") {
        Message::HelloAck(a) => a,
        other => panic!("{other:?}"),
    }
}

/// The authority [`other_authority_ack`] names: not the golden ack's (`0x0A01`).
fn other_authority() -> KeyAuthorityId {
    KeyAuthorityId::from_bytes(0x0B02u128.to_be_bytes()).unwrap()
}

/// What a reconnect to another key authority answers: the golden ack from [`other_authority`] with dedicated host
/// custody (and its `Host` separation, SEAM-15 §3.19 rule 8) in both the report and `custody_profile`; the rest is the
/// golden ack's.
fn other_authority_ack() -> wire::HelloAck {
    let golden = golden_ack();
    let r = golden.transport_report().unwrap();
    let custody = DmProfileRef {
        id: "kms-custody-dedicated-host".parse().unwrap(),
        version: 1,
    };
    let report = KeyTransportReport::new(KeyTransportReportParts {
        authority: other_authority(),
        profile: r.profile().clone(),
        transport: r.transport(),
        tls_version: r.tls_version(),
        cipher_suite: r.cipher_suite(),
        kx_group: r.kx_group(),
        kx_class: r.kx_class(),
        server_auth_alg: r.server_auth_alg(),
        client_auth_alg: r.client_auth_alg(),
        auth_class: r.auth_class(),
        resumed: r.resumed(),
        fresh_kx_on_resumption: r.fresh_kx_on_resumption(),
        custody: custody.clone(),
        downstream_hops: r.downstream_hops().to_vec(),
        development_boundary: false,
        separation: Some(Separation::Host),
    })
    .unwrap();
    wire::HelloAck {
        authority_id: other_authority().as_bytes().to_vec(),
        transport: Some(wire::TransportReport {
            report: report.to_cbe_vec(),
        }),
        custody_profile: Some(wire::ProfileRef::from_typed(&custody)),
        ..golden
    }
}

fn golden_grant() -> wire::LeaseGrant {
    match golden("response-grant-object-record") {
        Message::Response(r) => match r.body {
            Some(wire::response::Body::LeaseGrant(g)) => g,
            _ => panic!("no grant"),
        },
        other => panic!("{other:?}"),
    }
}

/// The key the stub grants: the golden grant's domain, key and version under the golden ack's authority.
fn granted_key() -> KeyRef {
    granted_key_in(*golden_grant().key_ref().unwrap().domain())
}

/// The golden grant's key and version in `domain`, under the golden ack's authority.
fn granted_key_in(domain: KeyDomain) -> KeyRef {
    let k = golden_grant().key_ref().unwrap();
    let authority = golden_ack().transport_report().unwrap().authority();
    KeyRef::new(authority, domain, *k.key_id(), k.version())
}

// ---------------------------------------------------------------------------------------------------------------
// PKI: a real development root

struct Bed {
    dir: PathBuf,
    root: DevRoot,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The leaves are valid on the clock rustls verifies them with (test code; no trusted-time decision here).
#[allow(
    clippy::disallowed_methods,
    reason = "the leaves must be valid on the clock rustls verifies them with"
)]
fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn node(last: u8) -> NodeId {
    NodeId::from_bytes([
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x08, 9, 10, 11, 12, 13, 14, 15, last,
    ])
    .unwrap()
}

fn node_a() -> NodeId {
    node(16)
}

fn random16() -> [u8; 16] {
    let mut b = [0u8; 16];
    SystemRandom::new().fill(&mut b).unwrap();
    b[0] |= 1;
    b
}

fn dev_leaf(root: &DevRoot, node: &NodeId, role: ServiceRole) -> (DevLeaf, PrivateKeyDer<'static>) {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
    let nonce = root.nonce().unwrap();
    let pop = key
        .sign(&rng, &pop_message(root.trust_domain(), node, role, &nonce))
        .unwrap();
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
    let pkcs8 = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(doc.as_ref().to_vec()));
    (leaf, pkcs8)
}

impl Bed {
    fn new(tag: &str) -> Bed {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "nvstx-kms-client-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let root = DevRoot::create(&dir.join("dev-identity"), IssueTime(now_s())).unwrap();
        let (client, client_key) = dev_leaf(&root, &node_a(), ServiceRole::Storage);
        Bed {
            dir,
            root,
            client_chain: vec![client.cert_der],
            client_key,
        }
    }

    /// A KMS server presenting a leaf for (`node`, `role`) from this root, trusting this root's client leaves.
    fn server(&self, node: &NodeId, role: ServiceRole) -> Arc<ServerConfig> {
        let (leaf, key) = dev_leaf(&self.root, node, role);
        let mut roots = RootCertStore::empty();
        roots.add(self.root.certificate()).unwrap();
        Arc::new(kms_server_config(vec![leaf.cert_der], key, Arc::new(roots)).unwrap())
    }

    fn socket(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// The client: pins this root and expects `role/kms` on node A.
    fn client(&self, socket: PathBuf) -> LocalKmsConfig {
        LocalKmsConfig {
            socket,
            pinned_root: self.root.certificate(),
            expected_kms_uri: dev_svc_uri(self.root.trust_domain(), &node_a(), ServiceRole::Kms)
                .unwrap(),
            chain: self.client_chain.clone(),
            key: self.client_key.clone_key().into(),
            io_timeout: Duration::from_secs(10),
            call_deadline_ms: 5_000,
        }
    }
}

fn domain() -> KeyDomain {
    *granted_key().domain()
}

fn hello() -> HelloParams {
    HelloParams {
        scope: *domain().scope(),
        role: KmsClientRole::Storage,
        node_id: node_a(),
        instance_id: InstanceId::from_bytes(random16()).unwrap(),
        instance_generation: 1,
        admission_result: b"development-admission".to_vec(),
        node_mode: NODE_MODE_DEVELOPMENT,
        development_epoch: 1,
        software_digest: [7u8; 32],
        purposes: vec![domain().purpose()],
        last_revocation_seq: 0,
        lb_ingress: vec![],
    }
}

/// An lb session configured with `ingress` (OD-KEY-04 (a): empty by default), declaring exactly those purposes.
fn lb_hello(ingress: &[KeyPurpose]) -> HelloParams {
    HelloParams {
        role: KmsClientRole::Lb,
        purposes: ingress.to_vec(),
        lb_ingress: ingress.to_vec(),
        ..hello()
    }
}

/// A pool-mode request for `ops` on a namespace-wide `purpose` in the golden grant's namespace.
fn ns_request(purpose: KeyPurpose, ops: KeyOps) -> LeaseRequest {
    LeaseRequest::new(
        KeyDomain::new(*domain().scope(), None, purpose).unwrap(),
        KeySelector::CurrentForWrite,
        ops,
        ReleaseMode::PrewrappedPool,
        600_000,
    )
    .unwrap()
}

/// The refusal the role filter returns: the KMS's `DENIED_ROLE`, with no `ErrorStatus` because nothing was sent.
fn is_denied_role(r: &Result<Lease, ClientError>) -> bool {
    matches!(
        r,
        Err(ClientError::Refused {
            status: KeyStatus::DeniedRole,
            error_code: 0,
            retry: 0
        })
    )
}

fn request(requested_ttl_ms: u32) -> LeaseRequest {
    LeaseRequest::new(
        domain(),
        KeySelector::CurrentForWrite,
        KeyOps::WRAP.union(KeyOps::UNWRAP),
        ReleaseMode::PrewrappedPool,
        requested_ttl_ms,
    )
    .unwrap()
}

// ---------------------------------------------------------------------------------------------------------------
// the stub KMS

/// What the stub does with one `AcquireLease`.
#[derive(Clone, Copy)]
enum Answer {
    /// Advance the clock by `delay_ms`, then grant `lease_id` for `ttl_ms`.
    Grant {
        lease_id: [u8; 16],
        ttl_ms: u32,
        delay_ms: u64,
    },
    /// Advance the clock by `delay_ms`, then drop the connection without an answer (a lost reply).
    Drop { delay_ms: u64 },
    /// Grant `lease_id` for `ttl_ms` as [`Answer::Grant`] does, but keep the golden grant's `leased-working-key` mode
    /// and its working key, whatever was asked: a `SECRET_BODY` answer.
    GrantWorkingKey { lease_id: [u8; 16], ttl_ms: u32 },
}

/// What the stub saw on one connection.
#[derive(Debug, Default)]
struct Seen {
    handshake_ok: bool,
    frames_read: u32,
    request_ids: Vec<Vec<u8>>,
    /// The purpose of every `AcquireLease` the stub decoded, in order: the server side's record of what reached the
    /// wire, independent of what the client reports.
    acquire_purposes: Vec<KeyPurpose>,
}

impl Seen {
    /// Records one frame the stub read.
    fn record(&mut self, msg: &Message) {
        self.frames_read += 1;
        if let Message::Request(req) = msg {
            self.request_ids.push(req.request_id.clone());
            if let Some(wire::request::Body::AcquireLease(acq)) = &req.body {
                self.acquire_purposes.push(acq.domain().unwrap().purpose());
            }
        }
    }
}

type ServerTls = StreamOwned<ServerConnection, UnixStream>;

fn read_frame(tls: &mut ServerTls) -> Option<(FrameHeader, Message)> {
    let mut head = [0u8; HEADER_LEN];
    tls.read_exact(&mut head).ok()?;
    let h = FrameHeader::decode(&head, DEFAULT_MAX_BODY).unwrap();
    let mut body = vec![0u8; h.body_len as usize];
    tls.read_exact(&mut body).unwrap();
    Some((h, decode_body(&h, &body).unwrap()))
}

fn write_frame(tls: &mut ServerTls, stream: u64, msg: &Message) {
    let f = encode_frame(stream, msg, DEFAULT_MAX_BODY).unwrap();
    tls.write_all(f.wire()).unwrap();
    tls.flush().unwrap();
}

/// Serves one connection: the handshake, `HELLO` answered with `ack`, then one `AcquireLease` per `answers` entry.
fn serve_one(
    listener: &UnixListener,
    cfg: Arc<ServerConfig>,
    answers: &[Answer],
    clock: &ManualClock,
    ack: wire::HelloAck,
) -> Seen {
    let mut seen = Seen::default();
    let (sock, _) = listener.accept().unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), sock);
    while tls.conn.is_handshaking() {
        if tls.conn.complete_io(&mut tls.sock).is_err() {
            return seen;
        }
    }
    seen.handshake_ok = true;
    let client_spki = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|leaf| leaf_spki_sha256(leaf.as_ref()))
        .unwrap();
    let Some((_, Message::Hello(h))) = read_frame(&mut tls) else {
        return seen;
    };
    seen.frames_read += 1;
    let ack_stamp = ack.stamp.clone();
    let ack_seq = ack.revocation_seq;
    write_frame(&mut tls, 0, &Message::HelloAck(ack));
    for answer in answers {
        let Some((rh, msg)) = read_frame(&mut tls) else {
            return seen;
        };
        seen.record(&msg);
        let Message::Request(req) = msg else {
            return seen;
        };
        let Some(wire::request::Body::AcquireLease(acq)) = &req.body else {
            panic!("not an AcquireLease");
        };
        let (lease_id, ttl_ms, delay_ms, working_key) = match *answer {
            Answer::Drop { delay_ms } => {
                clock.advance_ms(delay_ms);
                return seen;
            }
            Answer::Grant {
                lease_id,
                ttl_ms,
                delay_ms,
            } => (lease_id, ttl_ms, delay_ms, false),
            Answer::GrantWorkingKey { lease_id, ttl_ms } => (lease_id, ttl_ms, 0, true),
        };
        {
            {
                clock.advance_ms(delay_ms);
                let mut g = golden_grant();
                g.lease_id = lease_id.to_vec();
                // the golden key under the requested domain (for object-record, exactly `granted_key()`)
                g.key = granted_key_in(acq.domain().unwrap()).to_bytes().to_vec();
                g.ops = acq.ops;
                if !working_key {
                    g.mode = acq.mode;
                    // the golden grant is leased-working-key; a pool-mode grant carries no material
                    g.material = None;
                }
                g.ttl_ms = ttl_ms;
                g.renew_after_ms = (ttl_ms / 2).max(1);
                g.confirm_within_ms = 0;
                g.stamp = ack_stamp.clone();
                g.revocation_seq = ack_seq;
                g.recipient = Some(wire::Recipient {
                    node_id: h.node_id.clone(),
                    role: h.role,
                    instance_id: h.instance_id.clone(),
                    instance_generation: h.instance_generation,
                    admission_id: random16().to_vec(),
                    client_spki_sha256: client_spki.to_vec(),
                });
                let resp = wire::Response {
                    status: 0,
                    error: None,
                    body: Some(wire::response::Body::LeaseGrant(g)),
                };
                let frame =
                    encode_frame(rh.stream_id, &Message::Response(resp), DEFAULT_MAX_BODY).unwrap();
                assert_eq!(
                    decode_frame(frame.wire(), DEFAULT_MAX_BODY)
                        .unwrap()
                        .0
                        .flags
                        .contains(nv_stx_kms_proto::frame::Flags::SECRET_BODY),
                    working_key,
                    "the stub's frame carries SECRET_BODY exactly with material"
                );
                tls.write_all(frame.wire()).unwrap();
                tls.flush().unwrap();
            }
        }
    }
    // the client closes; a frame instead (one the client should not have sent) is recorded, not dropped
    if let Some((_, msg)) = read_frame(&mut tls) {
        seen.record(&msg);
    }
    seen
}

/// Runs `client` against a stub serving one connection with `answers`, its `HELLO` answered with the golden ack.
fn with_stub<T: Send>(
    bed: &Bed,
    server: Arc<ServerConfig>,
    answers: &[Answer],
    clock: &ManualClock,
    client: impl FnOnce(LocalKmsConfig) -> T + Send,
) -> (Seen, T) {
    with_stub_acked(bed, server, answers, clock, golden_ack(), client)
}

/// [`with_stub`] with the stub answering `HELLO` with `ack`.
fn with_stub_acked<T: Send>(
    bed: &Bed,
    server: Arc<ServerConfig>,
    answers: &[Answer],
    clock: &ManualClock,
    ack: wire::HelloAck,
    client: impl FnOnce(LocalKmsConfig) -> T + Send,
) -> (Seen, T) {
    static N: AtomicU32 = AtomicU32::new(0);
    let path = bed.socket(&format!("kms-{}.sock", N.fetch_add(1, Ordering::Relaxed)));
    let listener = UnixListener::bind(&path).unwrap();
    let cfg = bed.client(path.clone());
    let r = std::thread::scope(|s| {
        let stub = s.spawn(|| serve_one(&listener, server, answers, clock, ack));
        let got = client(cfg);
        (stub.join().unwrap(), got)
    });
    let _ = fs::remove_file(&path);
    r
}

fn acquire_on(
    cfg: &LocalKmsConfig,
    req: &mut LeaseRequest,
    clock: &ManualClock,
) -> Result<Lease, ClientError> {
    let mut s = KmsSession::connect(cfg, hello())?;
    s.acquire(req, [1u8; 32], clock)
}

fn clock() -> ManualClock {
    ManualClock(AtomicU64::new(T0))
}

// ---------------------------------------------------------------------------------------------------------------
// tests

/// DENY: a KMS leaf from the pinned root naming another node (`node/<B>/role/kms`), or the right node with another
/// role (`role/storage`), is refused by the client during the handshake with `NotValidForName`, before any frame: the
/// stub reads none. PRESERVE: the same bed with the `node/<A>/role/kms` leaf connects and gets a lease.
#[test]
fn deny_wrong_kms_uri_san_is_refused_before_any_frame() {
    let bed = Bed::new("deny-uri");
    let c = clock();
    for (n, role) in [
        (node(17), ServiceRole::Kms),
        (node_a(), ServiceRole::Storage),
    ] {
        let (seen, got) = with_stub(&bed, bed.server(&n, role), &[], &c, |cfg| {
            KmsSession::connect(&cfg, hello()).map(|_| ())
        });
        match got {
            Err(ClientError::Handshake(rustls::Error::InvalidCertificate(e))) => {
                assert_eq!(e, CertificateError::NotValidForName, "{role:?}");
            }
            other => panic!("{role:?}: expected the client to refuse the leaf, got {other:?}"),
        }
        assert!(
            !seen.handshake_ok,
            "{role:?}: the handshake did not complete"
        );
        assert_eq!(seen.frames_read, 0, "{role:?}: no frame was sent");
    }
    // PRESERVE
    let answers = [Answer::Grant {
        lease_id: random16(),
        ttl_ms: 600_000,
        delay_ms: 0,
    }];
    let (seen, got) = with_stub(
        &bed,
        bed.server(&node_a(), ServiceRole::Kms),
        &answers,
        &c,
        |cfg| acquire_on(&cfg, &mut request(600_000), &c),
    );
    assert!(got.is_ok(), "{got:?}");
    assert_eq!(seen.frames_read, 2);
}

/// DENY: a lease is refused for use at and after its deadline (`LeaseExpired`), and live one nanosecond before it;
/// a grant whose TTL is within the drift margin is expired at once. PRESERVE: the same lease is usable before.
#[test]
fn deny_lease_past_its_deadline_is_refused_for_use() {
    let bed = Bed::new("deny-expired");
    let c = clock();
    let answers = [
        Answer::Grant {
            lease_id: random16(),
            ttl_ms: 600_000,
            delay_ms: 0,
        },
        Answer::Grant {
            lease_id: random16(),
            ttl_ms: 1_000,
            delay_ms: 0,
        },
    ];
    let (_, (long, short)) = with_stub(
        &bed,
        bed.server(&node_a(), ServiceRole::Kms),
        &answers,
        &c,
        |cfg| {
            let mut s = KmsSession::connect(&cfg, hello()).unwrap();
            let long = s.acquire(&mut request(600_000), [1u8; 32], &c).unwrap();
            let short = s.acquire(&mut request(600_000), [1u8; 32], &c).unwrap();
            (long, short)
        },
    );
    // 600 s granted, margin 1 s
    let deadline = at_ms(599_000);
    assert_eq!(long.deadline(), deadline);
    assert_eq!(long.check_live(at_ms(0)), Ok(()));
    let just_before = MonoInstant::from_nanos(deadline.as_nanos() - 1);
    assert_eq!(long.check_live(just_before), Ok(()));
    assert_eq!(long.remaining(just_before), Duration::from_nanos(1));
    assert_eq!(long.check_live(deadline), Err(KeyError::LeaseExpired));
    assert!(!long.is_live(at_ms(700_000)));
    assert_eq!(long.remaining(at_ms(700_000)), Duration::ZERO);
    // through the clock: a pause (the clock jumps on CLOCK_BOOTTIME) past the deadline expires it
    c.advance_ms(599_000);
    assert_eq!(long.check_live_on(&c), Err(KeyError::LeaseExpired));
    // 1 s granted: within the 1 s margin, expired at its own send instant
    assert_eq!(short.deadline(), short.anchor());
    assert_eq!(
        short.check_live(short.anchor()),
        Err(KeyError::LeaseExpired)
    );
}

/// DENY: neither a slow answer nor a retry moves a deadline later. (1) The stub takes 5 s to answer: the deadline is
/// still `t_send + ttl - margin`, and 5 s of it are gone at receipt. (2) The first attempt's answer is lost (the stub
/// drops the connection after 30 s); the retry on a new session repeats the request ID, gets the same lease, and its
/// deadline is anchored at the first send, not the retry's. (3) A smaller requested TTL bounds the granted one. A
/// renewal is a new request and a new `Lease`; the old lease keeps its own deadline and expires on it.
#[test]
fn deny_retry_or_slow_answer_never_extends_the_deadline() {
    let bed = Bed::new("deny-extend");
    let server = || bed.server(&node_a(), ServiceRole::Kms);
    let c = clock();

    // (1) slow answer
    let slow = [Answer::Grant {
        lease_id: random16(),
        ttl_ms: 600_000,
        delay_ms: 5_000,
    }];
    let (_, lease) = with_stub(&bed, server(), &slow, &c, |cfg| {
        acquire_on(&cfg, &mut request(600_000), &c).unwrap()
    });
    assert_eq!(lease.anchor(), at_ms(0), "anchored at the send");
    assert_eq!(lease.deadline(), at_ms(599_000));
    assert!(lease.deadline() <= MonoInstant::from_nanos(T0 + 600_000 * NS_PER_MS));
    assert_eq!(lease.remaining(c.now()), Duration::from_secs(594));

    // (2) lost answer, then a retry of the same request
    let start = c.now();
    let mut req = request(600_000);
    let (lost, first) = with_stub(
        &bed,
        server(),
        &[Answer::Drop { delay_ms: 30_000 }],
        &c,
        |cfg| acquire_on(&cfg, &mut req, &c),
    );
    assert!(first.is_err(), "the lost answer fails the call");
    assert_eq!(req.first_sent(), Some(start));
    let same = random16();
    let retry = [Answer::Grant {
        lease_id: same,
        ttl_ms: 600_000,
        delay_ms: 0,
    }];
    let (seen, retried) = with_stub(&bed, server(), &retry, &c, |cfg| {
        acquire_on(&cfg, &mut req, &c).unwrap()
    });
    assert_eq!(
        seen.request_ids, lost.request_ids,
        "the retry repeats the request ID"
    );
    assert_eq!(retried.lease_id(), LeaseId::from_bytes(same).unwrap());
    assert_eq!(
        retried.anchor(),
        start,
        "anchored at the first send, 30 s before the retry"
    );
    assert_eq!(
        retried.deadline(),
        MonoInstant::from_nanos(start.as_nanos() + 599_000 * NS_PER_MS)
    );
    // a second retry, later still, returns the same lease with the same deadline
    c.advance_ms(60_000);
    let (_, again) = with_stub(&bed, server(), &retry, &c, |cfg| {
        acquire_on(&cfg, &mut req, &c).unwrap()
    });
    assert_eq!(again.deadline(), retried.deadline());

    // (3) the requested TTL bounds the granted one; a renewal is a new lease, the old one keeps its deadline
    let renew = [Answer::Grant {
        lease_id: random16(),
        ttl_ms: 900_000,
        delay_ms: 0,
    }];
    let old_deadline = retried.deadline();
    let renewal_sent = c.now();
    let (_, renewed) = with_stub(&bed, server(), &renew, &c, |cfg| {
        acquire_on(&cfg, &mut request(120_000), &c).unwrap()
    });
    assert_eq!(renewed.ttl_ms(), 120_000);
    assert_eq!(
        renewed.deadline(),
        MonoInstant::from_nanos(renewal_sent.as_nanos() + 119_000 * NS_PER_MS)
    );
    assert_eq!(retried.deadline(), old_deadline);
    assert_eq!(
        retried.check_live(old_deadline),
        Err(KeyError::LeaseExpired)
    );
}

/// ALLOW: within its deadline, an acquired lease is live and carries the grant's identifiers (lease ID, key reference,
/// ops, mode, stamp, policy generation, revocation sequence) over a session that negotiated exactly
/// `X25519MLKEM768` and `TLS_AES_256_GCM_SHA384` on TLS 1.3.
#[test]
fn allow_acquire_within_the_deadline_gives_a_live_lease() {
    let bed = Bed::new("allow");
    let c = clock();
    let lease_id = random16();
    let answers = [Answer::Grant {
        lease_id,
        ttl_ms: 600_000,
        delay_ms: 0,
    }];
    let (seen, (lease, negotiated)) = with_stub(
        &bed,
        bed.server(&node_a(), ServiceRole::Kms),
        &answers,
        &c,
        |cfg| {
            let mut s = KmsSession::connect(&cfg, hello()).unwrap();
            let lease = s.acquire(&mut request(600_000), [1u8; 32], &c).unwrap();
            (lease, s.negotiated().clone())
        },
    );
    assert!(seen.handshake_ok);
    assert_eq!(seen.frames_read, 2);
    assert_eq!(
        (
            negotiated.tls_version,
            negotiated.kx_group,
            negotiated.cipher_suite
        ),
        (0x0304, 0x11EC, 0x1302)
    );
    let g = golden_grant();
    assert_eq!(lease.lease_id(), LeaseId::from_bytes(lease_id).unwrap());
    assert_eq!(lease.key(), &granted_key());
    assert_eq!(lease.ops(), KeyOps::WRAP.union(KeyOps::UNWRAP));
    assert_eq!(lease.mode(), ReleaseMode::PrewrappedPool);
    assert_eq!(
        lease.stamp(),
        golden_ack().stamp.unwrap().to_typed().unwrap()
    );
    assert_eq!(lease.policy_generation(), g.policy_generation);
    assert_eq!(lease.revocation_seq(), golden_ack().revocation_seq);
    assert!(lease.is_live(c.now()));
    assert_eq!(lease.check_live_on(&c), Ok(()));
    assert_eq!(lease.remaining(c.now()), Duration::from_secs(599));
}

/// S4.12b C2b-1: a mode-1 request is built for a purpose that leases a working key (ALLOW), and refused before any
/// request for one that leases none, `key-record-verify` (DENY): public only, so no working key exists to land.
/// ALLOW (S4.15 MV-a): the namespace-wide `metadata-value` request for `SEAL` builds too.
#[test]
fn leased_working_key_needs_a_purpose_with_a_working_key() {
    let mode1 = |purpose| {
        let d = domain();
        let security_domain = (!KeyPurpose::is_namespace_wide(purpose))
            .then(|| d.security_domain())
            .flatten();
        LeaseRequest::new(
            KeyDomain::new(*d.scope(), security_domain, purpose).unwrap(),
            KeySelector::CurrentForWrite,
            KeyOps::WRAP,
            ReleaseMode::LeasedWorkingKey,
            600_000,
        )
    };
    assert!(mode1(KeyPurpose::ManifestAuth).is_ok());
    assert_eq!(
        mode1(KeyPurpose::KeyRecordVerify).err(),
        Some(KeyError::ModeNotSupported)
    );
    let mv = KeyDomain::new(*domain().scope(), None, KeyPurpose::MetadataValue).unwrap();
    let r = LeaseRequest::new(
        mv,
        KeySelector::CurrentForWrite,
        KeyOps::SEAL,
        ReleaseMode::LeasedWorkingKey,
        600_000,
    );
    assert!(r.is_ok());
}

/// DENY (S4.15 MV-a; SEAM-15 INV-KEY-12): a `prewrapped-pool` `AcquireLease` answered with a working-key grant in a
/// `SECRET_BODY` frame (the stub's encoder sets the flag, checked on its own frame) is refused by the client before
/// the body is read (`SecretBody`), and the session is then unusable; `acquire` never sends a `leased-working-key`
/// request itself (`ModeNotSupported`, no frame). PRESERVE: the same stub answering with a pool grant without material
/// gives a lease.
#[test]
fn deny_secret_body_answer_to_a_non_working_key_request() {
    let bed = Bed::new("deny-secret-body");
    let c = clock();
    let server = || bed.server(&node_a(), ServiceRole::Kms);
    let answers = [Answer::GrantWorkingKey {
        lease_id: random16(),
        ttl_ms: 600_000,
    }];
    let (seen, (got, after, local)) = with_stub(&bed, server(), &answers, &c, |cfg| {
        let mut s = KmsSession::connect(&cfg, hello()).unwrap();
        let mv = KeyDomain::new(*domain().scope(), None, KeyPurpose::MetadataValue).unwrap();
        let mut lwk = LeaseRequest::new(
            mv,
            KeySelector::CurrentForWrite,
            KeyOps::SEAL,
            ReleaseMode::LeasedWorkingKey,
            600_000,
        )
        .unwrap();
        let local = s.acquire(&mut lwk, [1u8; 32], &c);
        let got = s.acquire(&mut request(600_000), [1u8; 32], &c);
        let after = s.acquire(&mut request(600_000), [1u8; 32], &c);
        (got, after, local)
    });
    assert!(
        matches!(local, Err(ClientError::Key(KeyError::ModeNotSupported))),
        "{local:?}"
    );
    assert!(matches!(got, Err(ClientError::SecretBody)), "{got:?}");
    assert!(matches!(after, Err(ClientError::Unusable)), "{after:?}");
    assert_eq!(
        seen.acquire_purposes,
        vec![KeyPurpose::ObjectRecord],
        "only the pool request reached the wire"
    );
    // PRESERVE
    let lease_id = random16();
    let ok = [Answer::Grant {
        lease_id,
        ttl_ms: 600_000,
        delay_ms: 0,
    }];
    let (_, lease) = with_stub(&bed, server(), &ok, &c, |cfg| {
        acquire_on(&cfg, &mut request(600_000), &c)
    });
    assert_eq!(
        lease.unwrap().lease_id(),
        LeaseId::from_bytes(lease_id).unwrap()
    );
}

/// The client mints every request ID (no caller-supplied ID exists), so two requests never share one: the only way
/// to repeat an ID is a retry of the same request, which keeps its first send's anchor
/// (`deny_retry_or_slow_answer_never_extends_the_deadline`).
#[test]
fn request_ids_are_minted_per_request_never_supplied() {
    let a = request(600_000);
    let b = request(600_000);
    assert_ne!(a.request_id(), b.request_id());
    assert_eq!(a.first_sent(), None);
}

/// DENY (SEAM-15 INV-KEY-09, the client role filter on the session's `acquire`): a request outside the session's
/// role row is refused with the KMS's `DENIED_ROLE` (no `ErrorStatus`), never marked sent, and the stub reads no
/// `AcquireLease` (its own record of the wire is the oracle). (1) An lb with no ingress purpose opens no session at all
/// (SEAM-15 §3.20, OD-KEY-04 (a)): `connect` fails with `RoleConfig(LbWithoutIngress)` and the listener has no pending
/// connection. (2) An lb configured with `audit-seal` asks `object-record`, and `audit-seal` `OPEN` (its row is `SEAL`).
/// (3) A storage session asks `audit-seal` `OPEN` and `backup-wrap` `WRAP` (`DENIED_ROLE`) and `audit-seal` `WRAP`, an
/// op the purpose lacks (`PROTOCOL_VIOLATION`, the KMS's order). PRESERVE: the same storage session, still usable, then
/// gets an `object-record` lease, the one `AcquireLease` the stub reads.
#[test]
fn deny_role_filter_refuses_on_the_session_with_no_frame_written() {
    let bed = Bed::new("deny-role");
    let c = clock();
    let server = || bed.server(&node_a(), ServiceRole::Kms);

    // (1) lb, no ingress (OD-KEY-04 (a)): KeyProviderHandle::Absent, no session
    let path = bed.socket("kms-lb-absent.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let e = KmsSession::connect(&bed.client(path), lb_hello(&[])).err();
    assert!(
        matches!(
            e,
            Some(ClientError::RoleConfig(FilterError::LbWithoutIngress))
        ),
        "{e:?}"
    );
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("an lb with no ingress opened the socket: {other:?}"),
    }

    // (2) lb configured with audit-seal
    let (seen, (got, first_sent)) = with_stub(&bed, server(), &[], &c, |cfg| {
        let mut s = KmsSession::connect(&cfg, lb_hello(&[KeyPurpose::AuditSeal])).unwrap();
        let mut req = request(600_000);
        let got = [
            s.acquire(&mut req, [1u8; 32], &c),
            s.acquire(
                &mut ns_request(KeyPurpose::AuditSeal, KeyOps::OPEN),
                [1u8; 32],
                &c,
            ),
        ];
        (got, req.first_sent())
    });
    for r in &got {
        assert!(is_denied_role(r), "{r:?}");
    }
    assert_eq!(first_sent, None, "the refused request was never sent");
    assert!(seen.handshake_ok);
    assert_eq!(seen.frames_read, 1, "HELLO only");
    assert!(seen.acquire_purposes.is_empty(), "{seen:?}");

    // (3) storage outside its row, then inside it
    let lease_id = random16();
    let answers = [Answer::Grant {
        lease_id,
        ttl_ms: 600_000,
        delay_ms: 0,
    }];
    let (seen, (refused, malformed, lease)) = with_stub(&bed, server(), &answers, &c, |cfg| {
        let mut s = KmsSession::connect(&cfg, hello()).unwrap();
        let refused = [
            s.acquire(
                &mut ns_request(KeyPurpose::AuditSeal, KeyOps::OPEN),
                [1u8; 32],
                &c,
            ),
            s.acquire(
                &mut ns_request(KeyPurpose::BackupWrap, KeyOps::WRAP),
                [1u8; 32],
                &c,
            ),
        ];
        let malformed = s.acquire(
            &mut ns_request(KeyPurpose::AuditSeal, KeyOps::WRAP),
            [1u8; 32],
            &c,
        );
        let lease = s.acquire(&mut request(600_000), [1u8; 32], &c);
        (refused, malformed, lease)
    });
    for r in &refused {
        assert!(is_denied_role(r), "{r:?}");
    }
    assert!(
        matches!(
            malformed,
            Err(ClientError::Refused {
                status: KeyStatus::ProtocolViolation,
                error_code: 0,
                retry: 0
            })
        ),
        "{malformed:?}"
    );
    assert_eq!(
        lease.unwrap().lease_id(),
        LeaseId::from_bytes(lease_id).unwrap()
    );
    assert_eq!(
        seen.frames_read, 2,
        "HELLO and the one permitted AcquireLease"
    );
    assert_eq!(seen.acquire_purposes, vec![KeyPurpose::ObjectRecord]);
}

/// DENY (SEAM-15 INV-KEY-09, `connect`): a role configuration outside the table fails `connect` before the socket is
/// opened: the listener has no pending connection afterwards. (1) An lb configured with `object-record`, which it may
/// never receive (`RoleConfig(NotIngressPurpose)`). (2) An lb configured with `audit-seal` also declaring
/// `object-record` in `HELLO` (`DENIED_ROLE`). (An lb with no ingress is `LbWithoutIngress`, in
/// `deny_role_filter_refuses_on_the_session_with_no_frame_written`.) (3) A storage session given an lb ingress list (`RoleConfig(IngressForNonLb)`). The PRESERVE side
/// (a configured lb connects and is served) is `allow_lb_with_audit_seal_configured_reaches_the_kms`.
#[test]
fn deny_role_configuration_outside_the_table_fails_connect_before_the_socket() {
    let bed = Bed::new("deny-role-cfg");
    let path = bed.socket("kms-cfg.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let cfg = bed.client(path);
    let no_connection = |what: &str| match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("{what}: the client opened the socket: {other:?}"),
    };

    let e = KmsSession::connect(&cfg, lb_hello(&[KeyPurpose::ObjectRecord])).err();
    assert!(
        matches!(
            e,
            Some(ClientError::RoleConfig(FilterError::NotIngressPurpose {
                purpose: KeyPurpose::ObjectRecord
            }))
        ),
        "{e:?}"
    );
    no_connection("lb ingress object-record");

    let declared = HelloParams {
        purposes: vec![KeyPurpose::ObjectRecord, KeyPurpose::AuditSeal],
        ..lb_hello(&[KeyPurpose::AuditSeal])
    };
    let e = KmsSession::connect(&cfg, declared).err();
    assert!(
        matches!(
            e,
            Some(ClientError::Refused {
                status: KeyStatus::DeniedRole,
                error_code: 0,
                retry: 0
            })
        ),
        "{e:?}"
    );
    no_connection("lb HELLO purpose object-record");

    let storage = HelloParams {
        lb_ingress: vec![KeyPurpose::AuditSeal],
        ..hello()
    };
    let e = KmsSession::connect(&cfg, storage).err();
    assert!(
        matches!(
            e,
            Some(ClientError::RoleConfig(FilterError::IngressForNonLb {
                role: KmsClientRole::Storage
            }))
        ),
        "{e:?}"
    );
    no_connection("storage with an ingress list");
}

/// ALLOW (SEAM-15 §3.20, INV-KEY-09 PRESERVE): an lb configured with `audit-seal` connects, and its `audit-seal`
/// `SEAL` request reaches the KMS (the stub reads exactly that `AcquireLease`) and is granted; the same session's
/// `object-record` request before it was refused locally and is not among the frames the stub read.
#[test]
fn allow_lb_with_audit_seal_configured_reaches_the_kms() {
    let bed = Bed::new("allow-lb");
    let c = clock();
    let lease_id = random16();
    let answers = [Answer::Grant {
        lease_id,
        ttl_ms: 600_000,
        delay_ms: 0,
    }];
    let (seen, (denied, lease)) = with_stub(
        &bed,
        bed.server(&node_a(), ServiceRole::Kms),
        &answers,
        &c,
        |cfg| {
            let mut s = KmsSession::connect(&cfg, lb_hello(&[KeyPurpose::AuditSeal])).unwrap();
            let denied = s.acquire(&mut request(600_000), [1u8; 32], &c);
            let lease = s.acquire(
                &mut ns_request(KeyPurpose::AuditSeal, KeyOps::SEAL),
                [1u8; 32],
                &c,
            );
            (denied, lease)
        },
    );
    assert!(is_denied_role(&denied), "{denied:?}");
    let lease = lease.unwrap();
    assert!(seen.handshake_ok);
    assert_eq!(seen.frames_read, 2, "HELLO and one AcquireLease");
    assert_eq!(seen.acquire_purposes, vec![KeyPurpose::AuditSeal]);
    assert_eq!(lease.lease_id(), LeaseId::from_bytes(lease_id).unwrap());
    assert_eq!(lease.ops(), KeyOps::SEAL);
    assert_eq!(lease.key().domain().purpose(), KeyPurpose::AuditSeal);
    assert!(lease.is_live(c.now()));
}

// ---------------------------------------------------------------------------------------------------------------
// KeyProviderHandle::Present (WP-M0-20 task 4c slice 1)

/// The provider's service-wide HELLO inputs: [`hello`]'s, without the scope.
fn provider_hello() -> ProviderHello {
    let h = hello();
    ProviderHello {
        role: h.role,
        node_id: h.node_id,
        instance_id: h.instance_id,
        instance_generation: h.instance_generation,
        admission_result: h.admission_result,
        node_mode: h.node_mode,
        development_epoch: h.development_epoch,
        software_digest: h.software_digest,
        purposes: h.purposes,
    }
}

/// A storage leaf of `bed`'s root whose key lives in a fresh `FileKeyStore` (the product's role key store): the leaf and
/// the store-backed signer. The proof of possession is signed by the store, so the key never leaves it.
fn store_leaf(bed: &Bed) -> (CertificateDer<'static>, ClientKey) {
    static N: AtomicU32 = AtomicU32::new(0);
    let store = FileKeyStore::create(
        bed.dir
            .join(format!("keystore-{}", N.fetch_add(1, Ordering::Relaxed))),
    )
    .unwrap();
    let spki = store.generate("svc").unwrap();
    let node = node_a();
    let nonce = bed.root.nonce().unwrap();
    let pop = store
        .sign(
            "svc",
            &pop_message(bed.root.trust_domain(), &node, ServiceRole::Storage, &nonce),
        )
        .unwrap();
    // the store returns the DER SubjectPublicKeyInfo; the root takes the SEC1 point, its last 65 bytes for P-256
    let point = &spki[spki.len() - 65..];
    let leaf = bed
        .root
        .issue(
            point,
            &pop,
            &node,
            ServiceRole::Storage,
            &nonce,
            IssueTime(now_s()),
        )
        .unwrap();
    let store: Arc<dyn ServiceKeyStore + Send + Sync> = Arc::new(store);
    let signer = KeyStoreTlsKey::new(store, "svc").unwrap();
    (leaf.cert_der, ClientKey::Signer(Arc::new(signer)))
}

/// SEAM-15 §3.9 `Present`, INV-KEY-03. DENY: a provider whose socket nothing listens on reports `acquiring` before its
/// probe, then `unavailable`/`unreachable`; the probe and a lease fail closed with `AuthorityUnavailable`, and so does a
/// selected (encrypted) request, while an unselected one still proceeds with no key call (INV-KEY-01). ALLOW: the same
/// provider configuration, its leaf's key in a role key store, against the stub KMS probes `ready` (the stub completed
/// the handshake and read the HELLO), acquires a lease on the probed scope's one session (no second HELLO), and still
/// refuses a selected request with `PurposeNotImplemented` for a caller with no record sealer, while
/// `admit_sealing` (storage's CP-011 path, slice 2b) admits it; unreachable, both refuse.
#[test]
fn provider_fails_closed_when_unreachable_and_is_ready_against_a_kms() {
    let bed = Bed::new("provider");
    let c = clock();
    let scope = *domain().scope();
    // DENY
    let p = Arc::new(KmsProvider::new(
        bed.client(bed.socket("nobody-listens.sock")),
        provider_hello(),
    ));
    let handle = KeyProviderHandle::Present(Arc::clone(&p));
    assert_eq!(handle.status(), DataKmsStatus::Acquiring);
    assert_eq!(p.probe(&scope), Err(KeyError::AuthorityUnavailable));
    let status = handle.status();
    assert_eq!(status, DataKmsStatus::Unavailable(Unavailable::Unreachable));
    assert_eq!(
        (status.as_str(), status.reason()),
        ("unavailable", Some("unreachable"))
    );
    assert!(matches!(
        p.acquire(&scope, &mut request(600_000), [1u8; 32], &c),
        Err(ClientError::Key(KeyError::AuthorityUnavailable))
    ));
    assert_eq!(handle.admit(true), Err(KeyError::AuthorityUnavailable));
    assert_eq!(handle.admit(false), Ok(()));
    // slice 2b: a record-sealing caller is refused the same way once the KMS is known unreachable
    assert_eq!(
        handle.admit_sealing(true),
        Err(KeyError::AuthorityUnavailable)
    );
    assert_eq!(handle.admit_sealing(false), Ok(()));
    // ALLOW
    let lease_id = random16();
    let answers = [Answer::Grant {
        lease_id,
        ttl_ms: 600_000,
        delay_ms: 0,
    }];
    let (leaf, key) = store_leaf(&bed);
    let (seen, (probed, status, lease, admitted)) = with_stub(
        &bed,
        bed.server(&node_a(), ServiceRole::Kms),
        &answers,
        &c,
        |mut cfg| {
            cfg.chain = vec![leaf];
            cfg.key = key;
            let handle =
                KeyProviderHandle::Present(Arc::new(KmsProvider::new(cfg, provider_hello())));
            let KeyProviderHandle::Present(p) = &handle else {
                unreachable!()
            };
            let probed = p.probe(&scope);
            let status = handle.status();
            let lease = p.acquire(&scope, &mut request(600_000), [1u8; 32], &c);
            (
                probed,
                status,
                lease,
                (handle.admit(true), handle.admit_sealing(true)),
            )
        },
    );
    assert_eq!(probed, Ok(()));
    assert_eq!(status, DataKmsStatus::Ready);
    assert_eq!(status.as_str(), "ready");
    assert!(seen.handshake_ok);
    assert_eq!(
        seen.frames_read, 2,
        "one HELLO, then one AcquireLease on the same session"
    );
    assert_eq!(
        lease.unwrap().lease_id(),
        LeaseId::from_bytes(lease_id).unwrap()
    );
    // a caller without a record sealer is still refused; storage's CP-011 sealer (slice 2b) is admitted
    assert_eq!(admitted, (Err(KeyError::PurposeNotImplemented), Ok(())));
}

// ---------------------------------------------------------------------------------------------------------------
// KeyAuthorityRef (nv-stx7's SEAM-15 ruling Q4, 22 November 2026)

/// The transport profile written out (the independent oracle: not derived from the client's `REQUIRED_PROFILE`).
fn hybrid_kms_1() -> DmProfileRef {
    DmProfileRef {
        id: "hybrid-kms".parse().unwrap(),
        version: 1,
    }
}

/// ALLOW: after `HELLO_ACK` the session exposes the SEAM-02 `KeyAuthorityRef` of that ack: its authority, its
/// `custody_profile` (the golden `kms-custody-dedicated-dpu@1`) and the `hybrid-kms@1` transport the server's report
/// met, with the stamp's deciding member, consistent with `key_authority()`. Reconnect: a new session to another
/// authority (`0x0B02`, `kms-custody-dedicated-host@1`) yields that session's authority and custody, never the first.
#[test]
fn allow_key_authority_ref_carries_the_hello_ack_custody_and_a_reconnect_yields_the_new_one() {
    let bed = Bed::new("authref");
    let c = clock();
    let golden = golden_ack();
    let golden_authority =
        KeyAuthorityId::from_bytes(<[u8; 16]>::try_from(golden.authority_id.as_slice()).unwrap())
            .unwrap();
    let member = golden
        .stamp
        .clone()
        .unwrap()
        .to_typed()
        .unwrap()
        .member_id();
    let dpu = DmProfileRef {
        id: "kms-custody-dedicated-dpu".parse().unwrap(),
        version: 1,
    };
    assert_eq!(
        golden
            .custody_profile
            .as_ref()
            .unwrap()
            .to_typed("custody_profile")
            .unwrap(),
        dpu,
        "the golden ack's custody"
    );
    let (seen, (first, plain)) = with_stub(
        &bed,
        bed.server(&node_a(), ServiceRole::Kms),
        &[],
        &c,
        |cfg| {
            let s = KmsSession::connect(&cfg, hello()).unwrap();
            (s.key_authority_ref(), s.key_authority())
        },
    );
    assert!(seen.handshake_ok);
    assert_eq!(seen.frames_read, 1, "HELLO only: the getters send nothing");
    assert_eq!(
        first,
        Some((
            KeyAuthorityRef {
                authority: golden_authority,
                custody: dpu.clone(),
                transport: hybrid_kms_1(),
            },
            member
        ))
    );
    assert_eq!(plain, Some((golden_authority, member)));

    // a reconnect: a new session, a new HELLO, another authority
    let (seen, second) = with_stub_acked(
        &bed,
        bed.server(&node_a(), ServiceRole::Kms),
        &[],
        &c,
        other_authority_ack(),
        |cfg| {
            KmsSession::connect(&cfg, hello())
                .unwrap()
                .key_authority_ref()
        },
    );
    assert!(seen.handshake_ok);
    let (second, second_member) = second.unwrap();
    assert_ne!(other_authority(), golden_authority);
    assert_eq!(
        second,
        KeyAuthorityRef {
            authority: other_authority(),
            custody: DmProfileRef {
                id: "kms-custody-dedicated-host".parse().unwrap(),
                version: 1,
            },
            transport: hybrid_kms_1(),
        }
    );
    assert_ne!(
        second.custody, dpu,
        "the first session's custody is not carried over"
    );
    assert_eq!(second_member, member);
}

/// DENY: a session the last call left unusable (the KMS dropped the connection before answering `AcquireLease`) names
/// no `KeyAuthorityRef`; the same session answered one before the failed call (PRESERVE).
#[test]
fn deny_key_authority_ref_is_none_once_the_session_is_unusable() {
    let bed = Bed::new("authref-unusable");
    let c = clock();
    let (_, (before, failed, after)) = with_stub(
        &bed,
        bed.server(&node_a(), ServiceRole::Kms),
        &[Answer::Drop { delay_ms: 0 }],
        &c,
        |cfg| {
            let mut s = KmsSession::connect(&cfg, hello()).unwrap();
            let before = s.key_authority_ref();
            let failed = s.acquire(&mut request(600_000), [1u8; 32], &c).is_err();
            (before, failed, s.key_authority_ref())
        },
    );
    assert!(
        before.is_some(),
        "PRESERVE: the usable session names its authority"
    );
    assert!(failed, "the dropped answer fails the call");
    assert_eq!(after, None, "an unusable session names no authority");
}

/// DENY: a provider with no session for the scope (nothing listens) answers `AuthorityUnavailable`, never a default
/// authority or custody (storage maps it to 503 `ERR_DEPENDENCY_UNAVAILABLE`). ALLOW: the same call against the stub
/// KMS opens the scope's session and answers the `HELLO_ACK`'s `KeyAuthorityRef`.
#[test]
fn provider_key_authority_ref_fails_closed_without_a_session_and_reads_the_hello_ack() {
    let bed = Bed::new("provider-authref");
    let c = clock();
    let scope = *domain().scope();
    // DENY
    let p = KmsProvider::new(
        bed.client(bed.socket("nobody-listens.sock")),
        provider_hello(),
    );
    assert_eq!(
        p.key_authority_ref(&scope),
        Err(KeyError::AuthorityUnavailable)
    );
    // ALLOW
    let (seen, got) = with_stub(
        &bed,
        bed.server(&node_a(), ServiceRole::Kms),
        &[],
        &c,
        |cfg| KmsProvider::new(cfg, provider_hello()).key_authority_ref(&scope),
    );
    assert!(seen.handshake_ok);
    assert_eq!(seen.frames_read, 1, "one HELLO and nothing else");
    let (r, _) = got.unwrap();
    assert_eq!(
        r.authority,
        golden_ack().transport_report().unwrap().authority()
    );
    assert_eq!(
        r.custody,
        DmProfileRef {
            id: "kms-custody-dedicated-dpu".parse().unwrap(),
            version: 1,
        }
    );
    assert_eq!(r.transport, hybrid_kms_1());
}
