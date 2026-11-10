//! WP-D3-21 slice 4: the `cp020.telemetry.checkpoint` intake over loopback TLS 1.3, with rcgen certificates under a
//! test CA, a WebPki client verifier and a fake admitter (rulings K1-K8).
//!
//! - ALLOW: an admitted cp-020 collector's NVTC frames are acknowledged with NVTA and reach the baseline (read back
//!   through the provider's `resume`, an oracle built from the frames' contents); a 16 KiB decision is the bound.
//! - DENY: each refused connection is closed, the baseline's counters stay at their defaults and the NVTC frame sent
//!   after the refused part was never parsed (`nvtc_fed` = 0, the baseline counts no input at all).
//! - Bounds: the 65th concurrent connection is closed at the accept and a freed slot serves again; deadlines close a
//!   silent peer; the start refuses a TLS config with another ALPN list or early data.
//!
//! Synchronisation is by what the peer sees (acks, the close) and by waiting on the intake's counts under a condition
//! variable, each wait bounded by [`WAIT`]; no sleep orders anything.

use super::*;

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;

use nv_stx_telemetry::live::frames::{
    ClockState, Coverage, Entry, EntryKind, NVTC_FLAG_LAST_SUBSET, NvtaFrame, NvtbFrame, NvtcFrame,
    ProducerBlock, Section, Unit,
};
use nv_stx_telemetry::live::traffic::{
    ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
};
use nv_stx_types::id::{NamespaceId, TenantId};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde_json::{Value, json};

use crate::baseline::{Baseline, BaselineConfig, Counters, Scope};
use crate::provider::{METHOD_RESUME, ProviderState};

/// Every bounded wait: generous, so a loaded builder never turns a pass red.
const WAIT: Duration = Duration::from_secs(30);
const COLLECTOR: [u8; 16] = [0xc1; 16];
const NODE: [u8; 16] = [0x0d; 16];
const DECISION: &[u8] = b"test admission decision bytes";

// ---------------------------------------------------------------------------------------------------------------
// PKI and TLS configurations
// ---------------------------------------------------------------------------------------------------------------

struct Leaf {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

struct Pki {
    ca: CertificateDer<'static>,
    server: Leaf,
    client: Leaf,
}

fn pki() -> Pki {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "nv-stx cp-020 intake test CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf = |names: Vec<String>, eku: rcgen::ExtendedKeyUsagePurpose| {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = rcgen::CertificateParams::new(names).unwrap();
        p.is_ca = rcgen::IsCa::ExplicitNoCa;
        p.extended_key_usages = vec![eku];
        let cert = p.signed_by(&key, &issuer).unwrap();
        Leaf {
            cert: cert.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()),
        }
    };
    Pki {
        ca: ca.der().clone(),
        server: leaf(
            vec!["localhost".to_owned()],
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        ),
        client: leaf(Vec::new(), rcgen::ExtendedKeyUsagePurpose::ClientAuth),
    }
}

fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn roots(pki: &Pki) -> Arc<RootCertStore> {
    let mut r = RootCertStore::empty();
    r.add(pki.ca.clone()).unwrap();
    Arc::new(r)
}

/// The listener's config as K3 states it: TLS 1.3, a mandatory WebPki client verifier, ALPN `nvtel-ckpt/1`, no
/// early data. `client_cert_optional` builds the verifier with `allow_unauthenticated` (a caller's mistake the
/// intake must still refuse).
fn server_cfg(pki: &Pki, client_cert_optional: bool) -> ServerConfig {
    let mut v = WebPkiClientVerifier::builder_with_provider(roots(pki), crypto());
    if client_cert_optional {
        v = v.allow_unauthenticated();
    }
    let mut c = ServerConfig::builder_with_provider(crypto())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(v.build().unwrap())
        .with_single_cert(
            vec![pki.server.cert.clone()],
            PrivateKeyDer::Pkcs8(pki.server.key.clone_key()),
        )
        .unwrap();
    c.max_early_data_size = 0;
    c.alpn_protocols = vec![ALPN.to_vec()];
    c
}

/// A client: with or without the client leaf, offering `alpn`.
fn client_cfg(pki: &Pki, with_cert: bool, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let b = ClientConfig::builder_with_provider(crypto())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots(pki));
    let mut c = if with_cert {
        b.with_client_auth_cert(
            vec![pki.client.cert.clone()],
            PrivateKeyDer::Pkcs8(pki.client.key.clone_key()),
        )
        .unwrap()
    } else {
        b.with_no_client_auth()
    };
    c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(c)
}

fn collector_cfg(pki: &Pki) -> Arc<ClientConfig> {
    client_cfg(pki, true, &[ALPN])
}

// ---------------------------------------------------------------------------------------------------------------
// The fake admitter and the harness
// ---------------------------------------------------------------------------------------------------------------

/// One admission call as the admitter saw it: the peer chain's DER certificates and the decision bytes.
type Seen = (Vec<Vec<u8>>, Vec<u8>);

/// Answers every admission with one fixed outcome and records what it was given.
struct Fake {
    answer: Result<AdmittedPeer, AdmitRefusal>,
    seen: Mutex<Vec<Seen>>,
}

impl Fake {
    fn admits(qualifier: &str) -> Self {
        Self {
            answer: Ok(AdmittedPeer {
                node_id: NodeId::from_bytes(NODE).unwrap(),
                qualifier: qualifier.to_owned(),
            }),
            seen: Mutex::default(),
        }
    }

    fn refuses(code: &'static str) -> Self {
        Self {
            answer: Err(AdmitRefusal { code }),
            seen: Mutex::default(),
        }
    }
}

impl PeerAdmitter for Fake {
    fn admit(
        &self,
        conn: &ServerConnection,
        decision: &[u8],
        _now_ms: u64,
    ) -> Result<AdmittedPeer, AdmitRefusal> {
        // the fake reads the verified chain from the connection itself, as S4.17's admit_service_peer does
        let chain = conn
            .peer_certificates()
            .unwrap_or(&[])
            .iter()
            .map(|c| c.to_vec())
            .collect();
        lock(&self.seen).push((chain, decision.to_vec()));
        self.answer.clone()
    }
}

struct Harness {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    stats: Arc<IntakeStats>,
    state: SharedState,
    fake: Arc<Fake>,
    server: Option<thread::JoinHandle<Result<(), StartRefused>>>,
}

impl Harness {
    fn start(tls: ServerConfig, fake: Fake, limits: Limits) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(IntakeStats::default());
        let state: SharedState = Arc::new(Mutex::new(ProviderState::with_baseline(Baseline::new(
            &[0x42; 32],
            7,
            BaselineConfig::default(),
        ))));
        let fake = Arc::new(fake);
        let admitter: Arc<dyn PeerAdmitter> = Arc::clone(&fake) as Arc<dyn PeerAdmitter>;
        let (s, st, sts) = (Arc::clone(&stop), Arc::clone(&state), Arc::clone(&stats));
        let tls = Arc::new(tls);
        let server = thread::spawn(move || {
            serve_checkpoint_with(listener, tls, admitter, st, s, limits, sts)
        });
        Self {
            addr,
            stop,
            stats,
            state,
            fake,
            server: Some(server),
        }
    }

    fn counts(&self) -> IntakeCounts {
        self.stats.counts()
    }

    /// Waits (bounded by [`WAIT`]) until `pred` holds.
    fn wait(&self, what: &str, pred: impl Fn(&IntakeCounts) -> bool) -> IntakeCounts {
        self.stats
            .wait_for(WAIT, pred)
            .unwrap_or_else(|| panic!("timed out waiting for {what}: {:?}", self.counts()))
    }

    fn baseline(&self) -> Counters {
        lock(&self.state).baseline().counters()
    }

    fn admit_calls(&self) -> usize {
        lock(&self.fake.seen).len()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.server.take() {
            let r = h.join();
            if !thread::panicking() {
                assert!(matches!(r, Ok(Ok(()))), "the intake ended badly: {r:?}");
            }
        }
    }
}

fn start(pki: &Pki, fake: Fake) -> Harness {
    Harness::start(server_cfg(pki, false), fake, Limits::default())
}

// ---------------------------------------------------------------------------------------------------------------
// Records, frames and the client side
// ---------------------------------------------------------------------------------------------------------------

type Client = StreamOwned<ClientConnection, TcpStream>;

fn connect(addr: SocketAddr, cfg: &Arc<ClientConfig>) -> Client {
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(WAIT)).unwrap();
    tcp.set_write_timeout(Some(WAIT)).unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    StreamOwned::new(ClientConnection::new(Arc::clone(cfg), name).unwrap(), tcp)
}

fn record(body: &[u8]) -> Vec<u8> {
    let mut r = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    r.extend_from_slice(body);
    r
}

fn preamble(decision: &[u8]) -> Vec<u8> {
    let mut body = PREAMBLE_MAGIC.to_vec();
    body.extend_from_slice(decision);
    record(&body)
}

/// Writes `bytes`. The server may already have closed (a TLS alert, a refused record), so an error is ignored: the
/// close itself is what the test asserts.
fn send(c: &mut Client, bytes: &[u8]) {
    let _ = c.write_all(bytes).and_then(|()| c.flush());
}

fn read_ack(c: &mut Client) -> NvtaFrame {
    let mut len = [0u8; 4];
    c.read_exact(&mut len).unwrap();
    let mut body = vec![0u8; usize::try_from(u32::from_be_bytes(len)).unwrap()];
    c.read_exact(&mut body).unwrap();
    NvtaFrame::decode(&body).unwrap()
}

/// Reads until the server ends the connection: true when it did (EOF, close_notify, an alert, a reset) before the
/// read timeout, false on the timeout.
fn closed_by_server<R: Read>(c: &mut R) -> bool {
    let mut buf = [0u8; 512];
    loop {
        match c.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e) if is_timeout(&e) => return false,
            Err(_) => return true,
        }
    }
}

fn scope_a() -> Scope {
    Scope {
        tenant: [0x01; 16],
        namespace: [0x0a; 16],
    }
}

fn sections(k: u64) -> Vec<Section> {
    let s = scope_a();
    let mut producer = [0u8; 16];
    producer[0] = 0x01;
    producer[15] = 0x01;
    vec![Section {
        tenant_id: s.tenant,
        namespace_id: s.namespace,
        blocks: vec![ProducerBlock {
            producer_id: producer,
            boot_seq: 1,
            boot_nonce: 0x5eed,
            sample_seq: k,
            interval_start_wall_ns: 0,
            interval_end_wall_ns: 1_000_000_000,
            interval_len_us: 1_000_000,
            clock_uncert_us: 0,
            coverage: Coverage::Complete,
            clock_state: ClockState::Unqualified,
            flags: 0,
            missed_ticks: 0,
            entries: vec![Entry {
                key: CounterKey {
                    src_ix: 0,
                    dst_ix: 1,
                    class: TrafficClass::EncodedChunkFetch,
                    purpose: TransferPurpose::Foreground,
                    transport: 0,
                    basis: ByteBasis::Payload,
                    level: KeyLevel::NodeEdge,
                },
                kind: EntryKind::CounterPair,
                unit: Unit::Bytes,
                aux: 0,
                v1: (k + 1) * 1_000,
                v2: k * 1_000,
            }],
        }],
    }]
}

/// NVTC checkpoint `k` of [`COLLECTOR`] for scope A.
fn checkpoint(k: u64) -> Vec<u8> {
    NvtcFrame {
        flags: NVTC_FLAG_LAST_SUBSET,
        collector_id: COLLECTOR,
        boot_seq: 1,
        boot_nonce: 0x0c01,
        checkpoint_seq: k,
        topology_revision: 1,
        interval_start_wall_ns: 0,
        interval_end_wall_ns: 1_000_000_000,
        interval_len_us: 1_000_000,
        clock_uncert_us: 0,
        tick_wall_ns: 1_000_000_000,
        subset_index: 0,
        subset_count: 1,
        sections: sections(k),
    }
    .encode()
    .unwrap()
}

fn nvtb(k: u64) -> Vec<u8> {
    NvtbFrame {
        flags: 0,
        collector_id: COLLECTOR,
        boot_seq: 1,
        boot_nonce: 0x0c01,
        batch_seq: k,
        shard_id: [0x5d; 16],
        assignment_generation: 1,
        topology_revision: 1,
        tick_wall_ns: 1_000_000_000,
        subset_index: 0,
        subset_count: 1,
        sections: sections(k),
    }
    .encode()
    .unwrap()
}

/// The provider's `resume` for scope A with no cursor, at `now`.
fn resume(h: &Harness, now: Instant) -> Value {
    let s = scope_a();
    let body = serde_json::to_vec(&json!({
        "tenant": TenantId::from_bytes(s.tenant).unwrap().to_text(),
        "namespace": NamespaceId::from_bytes(s.namespace).unwrap().to_text(),
        "cursor": null,
    }))
    .unwrap();
    let out = lock(&h.state).handle(0, METHOD_RESUME, &body, now).unwrap();
    serde_json::from_slice(&out).unwrap()
}

/// The DENY postcondition: no peer admitted, no NVTC record handed to the baseline, and the baseline counted no input
/// of any kind (its counters are still the defaults).
fn assert_nothing_fed(h: &Harness) {
    let c = h.counts();
    assert_eq!(c.admitted, 0, "{c:?}");
    assert_eq!(c.nvtc_fed, 0, "an NVTC record was parsed: {c:?}");
    assert_eq!(h.baseline(), Counters::default());
}

/// One refused connection: `bytes` (and, when `then_nvtc`, a valid NVTC record after them) are sent, the server
/// closes, the close is counted under `want` and nothing reached the baseline.
fn deny(h: &Harness, cfg: &Arc<ClientConfig>, bytes: &[u8], then_nvtc: bool, want: Close) {
    let before = h.counts().ended;
    let mut c = connect(h.addr, cfg);
    let mut out = bytes.to_vec();
    if then_nvtc {
        out.extend_from_slice(&record(&checkpoint(1)));
    }
    send(&mut c, &out);
    assert!(
        closed_by_server(&mut c),
        "the intake must close the connection ({want:?})"
    );
    let n = h.wait("the connection's end", |c| c.ended > before);
    assert_eq!(n.closed(want), 1, "{want:?}: {n:?}");
    assert_nothing_fed(h);
}

// ---------------------------------------------------------------------------------------------------------------
// ALLOW
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn allow_an_admitted_collector_s_checkpoints_are_acknowledged_and_reach_the_baseline() {
    let pki = pki();
    let h = start(&pki, Fake::admits(QUALIFIER));
    let mut c = connect(h.addr, &collector_cfg(&pki));
    let mut out = preamble(DECISION);
    for k in 1..=3 {
        out.extend_from_slice(&record(&checkpoint(k)));
    }
    send(&mut c, &out);
    for k in 1..=3 {
        let a = read_ack(&mut c);
        assert_eq!(
            (
                a.collector_id,
                a.boot_seq,
                a.boot_nonce,
                a.acked_checkpoint_seq
            ),
            (COLLECTOR, 1, 0x0c01, k),
            "NVTA {k}"
        );
    }
    c.conn.send_close_notify();
    c.flush().unwrap();
    let n = h.wait("the collector's end", |c| c.ended == 1);
    assert_eq!(n.closed(Close::PeerEnd), 1, "{n:?}");
    assert_eq!(
        (n.admit_calls, n.admitted, n.nvtc_fed, n.nvtc_accepted),
        (1, 1, 3, 3)
    );
    // the admitter got the handshake's chain (the client leaf first) and record 1's bytes after the magic
    let seen = lock(&h.fake.seen).clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].0.first().map(Vec::as_slice),
        Some(pki.client.cert.as_ref())
    );
    assert_eq!(seen[0].1, DECISION);
    let b = h.baseline();
    assert_eq!(
        (b.accepted, b.refused_not_nvtc, b.refused_limits),
        (3, 0, 0)
    );
    // read back through method 2: intervals 1-3 hold the frames' counters (interval 3's edge: 1000 B/s, complete)
    let v = resume(&h, Instant::now() + Duration::from_secs(10));
    assert_eq!(v["outcome"], "resumed", "{v}");
    let entries = v["entries"].as_array().unwrap();
    let seqs: Vec<&str> = entries.iter().filter_map(|e| e["seq"].as_str()).collect();
    assert_eq!(seqs.get(..3), Some(&["1", "2", "3"][..]), "{v}");
    let edge = &entries[2]["edges"][0];
    assert_eq!(
        (edge["r"].as_str(), edge["v"].as_str(), edge["q"].as_str()),
        (Some("1000"), Some("4000"), Some("complete")),
        "{v}"
    );
}

#[test]
fn allow_a_decision_of_exactly_16_kib_is_admitted() {
    let pki = pki();
    let h = start(&pki, Fake::admits(QUALIFIER));
    let mut c = connect(h.addr, &collector_cfg(&pki));
    let decision = vec![0xa5; MAX_DECISION];
    let mut out = preamble(&decision);
    out.extend_from_slice(&record(&checkpoint(1)));
    send(&mut c, &out);
    assert_eq!(read_ack(&mut c).acked_checkpoint_seq, 1);
    assert_eq!(lock(&h.fake.seen)[0].1.len(), MAX_DECISION);
    assert_eq!(h.baseline().accepted, 1);
}

// ---------------------------------------------------------------------------------------------------------------
// DENY
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn deny_the_admitter_refuses() {
    let pki = pki();
    let h = start(&pki, Fake::refuses("ID_ADMISSION_REVOKED"));
    deny(
        &h,
        &collector_cfg(&pki),
        &preamble(DECISION),
        true,
        Close::AdmissionRefused,
    );
    assert_eq!(h.admit_calls(), 1);
}

#[test]
fn deny_an_nvtc_frame_first_without_a_preamble_is_never_parsed() {
    let pki = pki();
    let h = start(&pki, Fake::admits(QUALIFIER));
    deny(
        &h,
        &collector_cfg(&pki),
        &record(&checkpoint(1)),
        true,
        Close::PreambleMagic,
    );
    assert_eq!(h.admit_calls(), 0);
}

#[test]
fn deny_a_bad_preamble_magic() {
    let pki = pki();
    let h = start(&pki, Fake::admits(QUALIFIER));
    let mut body = b"NVPX".to_vec();
    body.extend_from_slice(DECISION);
    deny(
        &h,
        &collector_cfg(&pki),
        &record(&body),
        true,
        Close::PreambleMagic,
    );
    assert_eq!(h.admit_calls(), 0);
}

#[test]
fn deny_an_oversized_or_undersized_preamble_length_closes_without_reading_the_body() {
    let pki = pki();
    // a two-minute preamble deadline: had the intake waited for the absent body, the close would take that long and
    // be counted as preamble_read, never preamble_length
    let limits = Limits {
        preamble_deadline: Duration::from_secs(120),
        ..Limits::default()
    };
    let h = Harness::start(server_cfg(&pki, false), Fake::admits(QUALIFIER), limits);
    let over = u32::try_from(MAX_PREAMBLE + 1).unwrap().to_be_bytes();
    deny(
        &h,
        &collector_cfg(&pki),
        &over,
        false,
        Close::PreambleLength,
    );
    // under the magic's four bytes (no body is sent either)
    let before = h.counts().ended;
    let mut c = connect(h.addr, &collector_cfg(&pki));
    send(&mut c, &3u32.to_be_bytes());
    assert!(closed_by_server(&mut c));
    let n = h.wait("the second end", |c| c.ended > before);
    assert_eq!(n.closed(Close::PreambleLength), 2, "{n:?}");
    assert_nothing_fed(&h);
    assert_eq!(h.admit_calls(), 0);
}

#[test]
fn deny_a_truncated_preamble() {
    let pki = pki();
    let h = start(&pki, Fake::admits(QUALIFIER));
    let full = preamble(DECISION);
    let mut c = connect(h.addr, &collector_cfg(&pki));
    send(&mut c, &full[..full.len() - 3]);
    c.conn.send_close_notify();
    let _ = c.flush();
    assert!(closed_by_server(&mut c));
    let n = h.wait("the end", |c| c.ended == 1);
    assert_eq!(n.closed(Close::PreambleRead), 1, "{n:?}");
    assert_nothing_fed(&h);
    assert_eq!(h.admit_calls(), 0);
}

#[test]
fn deny_a_preamble_or_handshake_that_misses_the_deadline() {
    let pki = pki();
    let limits = Limits {
        preamble_deadline: Duration::from_millis(500),
        ..Limits::default()
    };
    let h = Harness::start(server_cfg(&pki, false), Fake::admits(QUALIFIER), limits);
    // a partial record 1 after a complete handshake
    let t = Instant::now();
    let mut c = connect(h.addr, &collector_cfg(&pki));
    send(&mut c, &preamble(DECISION)[..6]);
    assert!(closed_by_server(&mut c), "a slow preamble must be closed");
    assert!(t.elapsed() >= limits.preamble_deadline);
    let n = h.wait("the first end", |c| c.ended == 1);
    assert_eq!(n.closed(Close::PreambleRead), 1, "{n:?}");
    // a TCP peer that never starts the handshake
    let t = Instant::now();
    let mut raw = TcpStream::connect(h.addr).unwrap();
    raw.set_read_timeout(Some(WAIT)).unwrap();
    assert!(closed_by_server(&mut raw), "a silent peer must be closed");
    assert!(t.elapsed() >= limits.preamble_deadline);
    let n = h.wait("the second end", |c| c.ended == 2);
    assert_eq!(n.closed(Close::Handshake), 1, "{n:?}");
    assert_nothing_fed(&h);
    assert_eq!(h.admit_calls(), 0);
}

#[test]
fn deny_an_admitted_peer_whose_qualifier_is_not_cp_020() {
    let pki = pki();
    for q in ["cp-023", "", "CP-020", "cp-0200", "plugin-worker/q/cp-020"] {
        let h = start(&pki, Fake::admits(q));
        deny(
            &h,
            &collector_cfg(&pki),
            &preamble(DECISION),
            true,
            Close::Qualifier,
        );
        assert_eq!(h.admit_calls(), 1, "{q:?}: the admitter did admit");
    }
}

#[test]
fn deny_a_client_without_a_certificate() {
    let pki = pki();
    let no_cert = client_cfg(&pki, false, &[ALPN]);
    // the caller's mandatory verifier refuses it in the handshake
    let h = start(&pki, Fake::admits(QUALIFIER));
    deny(&h, &no_cert, &preamble(DECISION), true, Close::Handshake);
    assert_eq!(h.admit_calls(), 0);
    drop(h);
    // a caller verifier that allows unauthenticated clients: the intake refuses the connection itself
    let h = Harness::start(
        server_cfg(&pki, true),
        Fake::admits(QUALIFIER),
        Limits::default(),
    );
    deny(&h, &no_cert, &preamble(DECISION), true, Close::NoClientCert);
    assert_eq!(h.admit_calls(), 0);
}

#[test]
fn deny_a_wrong_or_missing_alpn() {
    let pki = pki();
    let h = start(&pki, Fake::admits(QUALIFIER));
    // another protocol only: no common ALPN, so the handshake fails
    let other = client_cfg(&pki, true, &[b"http/1.1"]);
    deny(&h, &other, &preamble(DECISION), true, Close::Handshake);
    // no ALPN offered: the handshake completes without a protocol and the intake closes it
    let none = client_cfg(&pki, true, &[]);
    let before = h.counts().ended;
    let mut c = connect(h.addr, &none);
    send(&mut c, &preamble(DECISION));
    assert!(closed_by_server(&mut c));
    let n = h.wait("the second end", |c| c.ended > before);
    assert_eq!(n.closed(Close::Alpn), 1, "{n:?}");
    assert_nothing_fed(&h);
    assert_eq!(h.admit_calls(), 0);
}

// ---------------------------------------------------------------------------------------------------------------
// After admission: refused records, bounds and the idle deadline
// ---------------------------------------------------------------------------------------------------------------

/// Admits a collector, sends checkpoint 1 and reads its ack.
fn admitted_with_one(h: &Harness, pki: &Pki) -> Client {
    let mut c = connect(h.addr, &collector_cfg(pki));
    let mut out = preamble(DECISION);
    out.extend_from_slice(&record(&checkpoint(1)));
    send(&mut c, &out);
    assert_eq!(read_ack(&mut c).acked_checkpoint_seq, 1);
    c
}

#[test]
fn a_record_the_intake_refuses_closes_the_connection_and_earlier_records_stay() {
    let pki = pki();
    let h = start(&pki, Fake::admits(QUALIFIER));
    // not NVTC (an NVTB batch): the baseline refuses it
    let mut c = admitted_with_one(&h, &pki);
    send(&mut c, &record(&nvtb(2)));
    assert!(closed_by_server(&mut c));
    let n = h.wait("the first end", |c| c.ended == 1);
    assert_eq!(n.closed(Close::RecordRefused), 1, "{n:?}");
    let b = h.baseline();
    assert_eq!(
        (b.accepted, b.refused_not_nvtc, b.refused_fast_frames),
        (1, 1, 1)
    );
    // a length over 1 MiB, with no body: closed without reading it
    let mut c = admitted_with_one(&h, &pki);
    send(
        &mut c,
        &u32::try_from(MAX_RECORD + 1).unwrap().to_be_bytes(),
    );
    assert!(closed_by_server(&mut c));
    // a zero length
    let mut c2 = admitted_with_one(&h, &pki);
    send(&mut c2, &0u32.to_be_bytes());
    assert!(closed_by_server(&mut c2));
    let n = h.wait("three ends", |c| c.ended == 3);
    assert_eq!(n.closed(Close::RecordLength), 2, "{n:?}");
    assert_eq!((n.nvtc_fed, n.nvtc_accepted), (4, 3), "{n:?}");
    assert_eq!(h.baseline().accepted, 3);
}

#[test]
fn an_idle_admitted_connection_is_closed_at_the_idle_deadline() {
    let pki = pki();
    let limits = Limits {
        idle_deadline: Duration::from_millis(500),
        ..Limits::default()
    };
    let h = Harness::start(server_cfg(&pki, false), Fake::admits(QUALIFIER), limits);
    let mut c = admitted_with_one(&h, &pki);
    let t = Instant::now();
    assert!(closed_by_server(&mut c), "an idle peer must be closed");
    assert!(t.elapsed() >= limits.idle_deadline);
    let n = h.wait("the end", |c| c.ended == 1);
    assert_eq!(n.closed(Close::Idle), 1, "{n:?}");
    assert_eq!(h.baseline().accepted, 1);
}

#[test]
fn the_65th_concurrent_connection_is_refused_and_a_freed_slot_serves_again() {
    let pki = pki();
    // the K6 cap itself; long deadlines so that no held connection ends on its own during the test
    let limits = Limits {
        preamble_deadline: Duration::from_secs(300),
        idle_deadline: Duration::from_secs(300),
        ..Limits::default()
    };
    assert_eq!(limits.max_connections, 64);
    let h = Harness::start(server_cfg(&pki, false), Fake::admits(QUALIFIER), limits);
    let mut held: Vec<TcpStream> = (0..64)
        .map(|_| TcpStream::connect(h.addr).unwrap())
        .collect();
    h.wait("64 active connections", |c| {
        c.active == 64 && c.accepted == 64
    });
    let mut extra = TcpStream::connect(h.addr).unwrap();
    extra.set_read_timeout(Some(WAIT)).unwrap();
    assert!(closed_by_server(&mut extra), "the 65th must be closed");
    let n = h.wait("the over-cap refusal", |c| c.refused_over_cap == 1);
    assert_eq!((n.active, n.accepted), (64, 64), "{n:?}");
    // the paired positive: a freed slot is served, through to an acknowledged checkpoint
    drop(held.pop());
    h.wait("a freed slot", |c| c.active == 63 && c.ended == 1);
    let _c = admitted_with_one(&h, &pki);
    let n = h.counts();
    assert_eq!(
        (n.accepted, n.refused_over_cap, n.nvtc_accepted),
        (65, 1, 1)
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Start and constants
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn the_start_refuses_another_alpn_list_or_early_data() {
    let pki = pki();
    let try_start = |c: ServerConfig| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        serve_checkpoint(
            l,
            Arc::new(c),
            Arc::new(Fake::admits(QUALIFIER)),
            Arc::new(Mutex::new(ProviderState::with_baseline(Baseline::new(
                &[0x42; 32],
                7,
                BaselineConfig::default(),
            )))),
            Arc::new(AtomicBool::new(false)),
        )
    };
    let alpn: [&[&[u8]]; 4] = [&[], &[ALPN, b"h2"], &[b"h2", ALPN], &[b"nvtel-ckpt/2"]];
    for list in alpn {
        let mut c = server_cfg(&pki, false);
        c.alpn_protocols = list.iter().map(|a| a.to_vec()).collect();
        assert_eq!(try_start(c), Err(StartRefused::Alpn), "{list:?}");
    }
    let mut c = server_cfg(&pki, false);
    c.max_early_data_size = 1;
    assert_eq!(try_start(c), Err(StartRefused::EarlyData));
    // the K3 config itself starts: every other test serves with it (Harness::drop asserts Ok)
    assert_eq!(check_config(&server_cfg(&pki, false)), Ok(()));
}

#[test]
fn the_limits_are_the_k4_and_k6_values() {
    assert_eq!(ALPN, b"nvtel-ckpt/1");
    assert_eq!(LISTENER, "cp020.telemetry.checkpoint");
    assert_eq!(QUALIFIER, "cp-020");
    assert_eq!(&PREAMBLE_MAGIC, b"NVPA");
    assert_eq!(MAX_PREAMBLE, 4 + 16 * 1024);
    assert_eq!(MAX_RECORD, 1024 * 1024);
    let d = Limits::default();
    assert_eq!(d.max_connections, 64);
    assert_eq!(d.preamble_deadline, Duration::from_secs(10));
    assert_eq!(d.idle_deadline, Duration::from_secs(30));
    // every close reason has its own counter slot
    for (i, c) in Close::ALL.iter().enumerate() {
        assert_eq!(c.index(), i);
    }
}
