//! S5.4 P5 (WP-D4-04 task 9): what ONE node costs the verifier on a restart and on a steady refresh, recorded as an
//! input to SEAM-13 CT-ID-32 ("restart storm and steady refresh at 64 storage nodes plus KMS/LB roles within budget",
//! multi-card, M3, WP-D4-19). Level: unit, off card. One node, one verifier member, loopback; never a card measurement
//! and never CT-ID-32 itself.
//!
//! The harness drives the real `serve` (the built binary, its keyless `worker` children and its journal) over
//! `verifier.api` on 127.0.0.1, as the agent and the role processes call it today:
//!
//! * **Cold restart** of the node (every role re-admits from scratch, after a first boot the verifier remembers):
//!   - the agent's device attestation on an `MK` session (`OpenChallenge` purpose `Boot`, `SubmitEvidence`;
//!     `nv-stx-agent` `attest::attempt`, one session per attempt);
//!   - one `RequestServiceAdmission` per service role on the agent's leaf session, each with a fresh service key
//!     (SEAM-13: a fresh key per issuance), so each supersedes the first boot's decision (one journalled feed entry
//!     per role);
//!   - per feed consumer (the agent and each role's issued leaf), the `FeedClient` start: the restart read (a session,
//!     one snapshot), then the running session (a snapshot and `WatchRevocations`, whose first message is a
//!     heartbeat at the held generation; the watch then stays open).
//! * **Steady refresh**, `REFRESH_CYCLES` times: the device renewal (`OpenChallenge` purpose `Refresh`,
//!   `SubmitEvidence`) and one renewal per service role with the same key past the retry window (a new decision, no
//!   feed entry: `serve/dev.rs` `supersedes`). Feed heartbeats are time-driven, not per cycle: the record gives one
//!   heartbeat's bytes and the node's open watches, and M3 applies its own interval.
//!
//! **What is counted, and the oracle for each.** Client side, every request and response frame (bytes from the frame
//! header) and every TLS byte on the socket (a counting wrapper under rustls, handshakes included). Signatures the
//! verifier made: every decision and feed message is verified on receipt under the published member key
//! (`verify_decision`, `verify_feed`) and every issued leaf chained to the development root (`VerifiedLeaf::verify`),
//! so a counted signature is one that verified. Journal: with `--journal FILE` the `NVJ1` frames read from the file;
//! with `--journal-raft DIR` the entries published on a watch an observer node holds (an entry is published only once
//! committed), and the directory's size on disk; with the file journal the two must agree. Verifier CPU:
//! `/proc/<pid>/stat` utime + stime + cutime + cstime of the serve process (its waited worker children included), at
//! clock-tick resolution. Wall time: client side, per phase and per method.
//!
//! Not counted (no counter without product instrumentation in a separate process): the signatures the verifier
//! verifies (the TLS client's CertificateVerify per handshake, the `MK` forwarder signature in the worker per
//! `SubmitEvidence`, the device decision and the service key's proof, the latter twice, per `RequestServiceAdmission`).
//! `worker_spawns` is the code path's count (one keyless worker process per `SubmitEvidence` and per
//! `RequestServiceAdmission`, `worker::call_worker`), not a measurement.
//!
//! **The record.** One JSON object per run (one per journal kind), schema `nv-stx.verifier-node-load.v1`, appended as
//! one line to the file `NVSTX_VERIFIER_LOAD_RECORD` names, or printed when it is unset;
//! `NVSTX_VERIFIER_LOAD_NODELAY=1` sets `TCP_NODELAY` on the harness's sockets ([`NODELAY_ENV`]). Fields:
//! `PLANS/implementation/notes/WP-D4-04-verifier-node-load.md`.
//!
//! Admission exists only in the development `serve` (feature `dev-host-verifier`, operator ruling q74 (c)); the
//! production `serve` refuses every admission request before the bootstrap ceremony. So this file is compiled only
//! with that feature: `cargo test -p nv-stx-verifier --features dev-host-verifier --test verifier_node_load`.
#![cfg(feature = "dev-host-verifier")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods,
    clippy::print_stdout
)]

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::cert::dev_root::{DevRoot, dev_cluster, svc_pop_message};
use nv_stx_identity::cert::{IssueTime, issue_mgmt_chain};
use nv_stx_identity::decision::{DecisionKind, MemberKey, VerifyContext, verify_decision};
use nv_stx_identity::evidence::bundle::{BundleManifest, Collection, seal_bundle};
use nv_stx_identity::evidence::wire::decode_challenge;
use nv_stx_identity::evidence::{ChallengePurpose, EvidenceFormat};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::revocation::{RevocationView, verify_feed};
use nv_stx_identity::tls::mgmt::{KeyStoreTlsKey, MgmtPin};
use nv_stx_identity::tls::verifier_api::{VerifierServerCheck, verifier_api_client_config};
use nv_stx_identity::verifier_rpc::{
    FrameHeader, GetRevocationSnapshotRequest, HEADER_LEN, Message, OpenChallengeRequest,
    ServiceAdmissionRequest, WatchRevocationsRequest, decode_body, encode_frame,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const SCHEMA: &str = "nv-stx.verifier-node-load.v1";
const NOTE: &str = "input to CT-ID-32 (M3, WP-D4-19); one node, one verifier member as a child process on loopback; \
                    not a card measurement";
/// Where the record goes (one JSON line per run, appended); unset, the record is printed.
const RECORD_ENV: &str = "NVSTX_VERIFIER_LOAD_RECORD";
/// Steady refresh cycles. The verifier opens at most 6 challenges per node per 60 s (`serve/dev.rs`
/// `CHALLENGE_BURST`): the first boot, the restart and these 3 make 5.
const REFRESH_CYCLES: u64 = 3;
/// The service decisions' validity (`--service-ttl-ms`, at least 1000). A renewal of the same key is a new decision
/// only past the retry window, half of it (`serve/dev.rs` `retry_until`), so each cycle waits that long first. 6 s as in
/// `verifier_serve_e2e.rs`: `not_after` counts from handler entry, before the worker spawn and the journal commit, and
/// the client checks it with no skew allowance, so a short TTL flakes on a loaded builder (pilot review M1).
const SERVICE_TTL_MS: u64 = 6_000;
/// `--heartbeat-ms` at its maximum, so no time-driven heartbeat lands inside a measured phase.
const HEARTBEAT_MS: u64 = 60_000;
/// The roles the agent requests a service decision for. The agent's `HOSTED_ROLES` is storage and lb today; kms is
/// admitted by the verifier (`DEV_SERVICE_ROLES`) and has no agent consumer yet (a named residual), so it is included
/// as the upper bound CT-ID-32's "KMS/LB roles" asks for, and `per_role` lets M3 drop it.
const SERVICE_ROLES: [(ServiceRole, &str); 3] = [
    (ServiceRole::Storage, "storage"),
    (ServiceRole::Lb, "lb"),
    (ServiceRole::Kms, "kms"),
];
/// A decision's bound (SEAM-13 §3.10: at most 4 KiB).
const DECISION_MAX: usize = 4096;
/// Sanity bounds for one node's restart, about 4x what it carried when written (19 Nov 2026: 62 KB of TLS, 11 KB of
/// frames); a feed or decision that grew past them is a finding, not a bound to raise quietly.
const RESTART_TLS_MAX: u64 = 256 * 1024;
const RESTART_FRAMES_MAX: u64 = 64 * 1024;
/// Set to `1` to set `TCP_NODELAY` on the harness's sockets. Off by default, as the product's clients
/// (`revocation::client`, the agent's `VerifierSession`) leave it: then the first request on each new session waits
/// about 40 ms on loopback (measured 19 Nov 2026: 41 ms with it off, under 7 ms with it on), which dominates the wall
/// times and not the verifier's CPU.
const NODELAY_ENV: &str = "NVSTX_VERIFIER_LOAD_NODELAY";

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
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

    fn line(&self) -> String {
        format!(
            "{} {} 1\n",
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

/// A role's service key, as its key store holds it.
struct ServiceKey {
    pair: EcdsaKeyPair,
    pkcs8: Vec<u8>,
}

impl ServiceKey {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
        Self {
            pair,
            pkcs8: doc.as_ref().to_vec(),
        }
    }

    fn point(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }

    fn pop(&self, td: &str, node: &NodeId, role: ServiceRole, device: &[u8; 16]) -> Vec<u8> {
        let msg = svc_pop_message(td, node, role, device, 1);
        self.pair
            .sign(&SystemRandom::new(), &msg)
            .unwrap()
            .as_ref()
            .to_vec()
    }

    /// The role's TLS identity: the leaf the verifier issued for this key.
    fn certified(&self, leaf: &[u8]) -> Arc<CertifiedKey> {
        let signing = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(self.pkcs8.clone()),
        ))
        .unwrap();
        Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(leaf.to_vec())],
            signing,
        ))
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
            start.elapsed() < Duration::from_secs(30),
            "harness: serve never wrote its run file (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---- the counted socket

/// TLS bytes on one connection, as the client's socket sees them (handshake included).
#[derive(Default)]
struct IoCount {
    to_verifier: AtomicU64,
    from_verifier: AtomicU64,
}

/// A TCP stream that counts every byte written and read under rustls.
struct Counted {
    inner: TcpStream,
    io: Arc<IoCount>,
}

impl AsyncRead for Counted {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) {
            let n = buf.filled().len().saturating_sub(before) as u64;
            this.io.from_verifier.fetch_add(n, Ordering::Relaxed);
        }
        r
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            this.io.to_verifier.fetch_add(*n as u64, Ordering::Relaxed);
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

type Session = TlsStream<Counted>;

/// The next frame on `s`, which must answer request `id`, and its size on the wire (header and body).
async fn recv(s: &mut Session, id: u64) -> (Message, u64) {
    let mut head = [0u8; HEADER_LEN];
    s.read_exact(&mut head).await.unwrap();
    let h = FrameHeader::decode(&head).unwrap();
    assert_eq!(h.request_id, id, "a response repeats its request id");
    let mut body = vec![0u8; h.body_len as usize];
    s.read_exact(&mut body).await.unwrap();
    let size = (HEADER_LEN + body.len()) as u64;
    (decode_body(&h, &body).unwrap(), size)
}

// ---- what one phase cost

#[derive(Default, Clone, Copy)]
struct MethodStat {
    calls: u64,
    wall_us: u64,
    max_us: u64,
}

/// One phase's work, as the client counted it.
#[derive(Default, Clone)]
struct Work {
    connections: u64,
    requests: u64,
    by_method: BTreeMap<&'static str, MethodStat>,
    request_frame_bytes: u64,
    response_frame_bytes: u64,
    tls_bytes_to_verifier: u64,
    tls_bytes_from_verifier: u64,
    member_signatures: u64,
    leaf_certificates: u64,
    worker_spawns: u64,
    journal_records: u64,
    journal_disk_bytes: u64,
    wall_us: u64,
    verifier_cpu_ms: u64,
    /// Per role: (connections, requests, response frame bytes).
    per_role: BTreeMap<&'static str, (u64, u64, u64)>,
}

impl Work {
    fn tls_total(&self) -> u64 {
        self.tls_bytes_to_verifier + self.tls_bytes_from_verifier
    }

    fn frames_total(&self) -> u64 {
        self.request_frame_bytes + self.response_frame_bytes
    }
}

fn method(m: &Message) -> &'static str {
    match m {
        Message::OpenChallenge(_) => "OpenChallenge",
        Message::SubmitEvidence(_) => "SubmitEvidence",
        Message::ServiceAdmission(_) => "RequestServiceAdmission",
        Message::GetRevocationSnapshot(_) => "GetRevocationSnapshot",
        Message::WatchRevocations(_) => "WatchRevocations",
        _ => "other",
    }
}

/// The verifier's address and trust, the member key consumers verify under, and the node's cluster.
struct Ctx {
    addr: SocketAddr,
    root: CertificateDer<'static>,
    trust_domain: String,
    member_id: [u8; 16],
    member_public: Vec<u8>,
    feed_cluster: [u8; 16],
    cluster: [u8; 16],
    /// [`NODELAY_ENV`].
    nodelay: bool,
}

impl Ctx {
    fn members(&self) -> [MemberKey<'_>; 1] {
        [MemberKey {
            member_id: self.member_id,
            public_key: &self.member_public,
        }]
    }
}

fn never_revoked(_: &[u8; 16], _: u64) -> bool {
    false
}

/// Counts what a node's sessions cost; [`Meter::take`] closes a phase.
struct Meter {
    io: Vec<Arc<IoCount>>,
    io_base: (u64, u64),
    work: Work,
    /// The role the next connections and calls are charged to.
    role: &'static str,
}

impl Meter {
    fn new() -> Self {
        Self {
            io: Vec::new(),
            io_base: (0, 0),
            work: Work::default(),
            role: "agent",
        }
    }

    async fn connect(&mut self, c: &Ctx, identity: Arc<CertifiedKey>) -> Session {
        let io = Arc::new(IoCount::default());
        self.io.push(Arc::clone(&io));
        self.work.connections += 1;
        self.work.per_role.entry(self.role).or_default().0 += 1;
        let check = VerifierServerCheck::from_root(&c.root, &c.trust_domain).unwrap();
        let cfg = verifier_api_client_config(identity, check).unwrap();
        let tcp = TcpStream::connect(c.addr).await.unwrap();
        if c.nodelay {
            tcp.set_nodelay(true).unwrap();
        }
        TlsConnector::from(Arc::new(cfg))
            .connect(
                ServerName::try_from("verifier.invalid").unwrap(),
                Counted { inner: tcp, io },
            )
            .await
            .unwrap()
    }

    /// One request and its answer, timed and counted.
    async fn call(&mut self, s: &mut Session, id: u64, m: &Message) -> (Message, u64) {
        let frame = encode_frame(id, m).unwrap();
        let t = Instant::now();
        s.write_all(&frame).await.unwrap();
        s.flush().await.unwrap();
        let (reply, size) = recv(s, id).await;
        let us = u64::try_from(t.elapsed().as_micros()).unwrap();
        let st = self.work.by_method.entry(method(m)).or_default();
        st.calls += 1;
        st.wall_us += us;
        st.max_us = st.max_us.max(us);
        self.work.requests += 1;
        self.work.request_frame_bytes += frame.len() as u64;
        self.work.response_frame_bytes += size;
        let r = self.work.per_role.entry(self.role).or_default();
        r.1 += 1;
        r.2 += size;
        // each spawns one keyless worker process (worker::call_worker), whatever it answers
        if matches!(m, Message::SubmitEvidence(_) | Message::ServiceAdmission(_)) {
            self.work.worker_spawns += 1;
        }
        (reply, size)
    }

    /// A member signature (and a leaf certificate) the client verified.
    fn signed(&mut self, member: u64, leaves: u64) {
        self.work.member_signatures += member;
        self.work.leaf_certificates += leaves;
    }

    /// The phase's work since the last take.
    fn take(&mut self) -> Work {
        let sum = self.io.iter().fold((0, 0), |(t, f), io| {
            (
                t + io.to_verifier.load(Ordering::Relaxed),
                f + io.from_verifier.load(Ordering::Relaxed),
            )
        });
        let mut w = std::mem::take(&mut self.work);
        w.tls_bytes_to_verifier = sum.0 - self.io_base.0;
        w.tls_bytes_from_verifier = sum.1 - self.io_base.1;
        self.io_base = sum;
        w
    }
}

// ---- the node's calls, each verified as its consumer would

/// The card's device attestation: one `MK` session, a challenge and the evidence; the verified decision's bytes.
async fn device_admission(
    m: &mut Meter,
    c: &Ctx,
    card: &Card,
    purpose: ChallengePurpose,
) -> Vec<u8> {
    m.role = "agent";
    let mut s = m.connect(c, Arc::clone(&card.mk)).await;
    let open = Message::OpenChallenge(OpenChallengeRequest {
        node_id: card.node_bytes().to_vec(),
        purpose: purpose.code(),
        formats_supported: vec![EvidenceFormat::DevelopmentNone.code()],
    });
    let (reply, _) = m.call(&mut s, 1, &open).await;
    let Message::Challenge(ch) = reply else {
        panic!("expected a challenge, got {reply:?}");
    };
    let w = decode_challenge(&ch.challenge).unwrap();
    assert_eq!(w.node_id, card.node_bytes());
    let manifest = BundleManifest {
        evidence_id: [0x5A; 16],
        challenge_id: w.challenge_id,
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
    let wire = seal_bundle(&manifest, Vec::new(), Vec::new(), |msg| {
        card.sign_fixed(msg)
    })
    .unwrap();
    let (reply, _) = m
        .call(&mut s, 2, &Message::SubmitEvidence(wire.into()))
        .await;
    let Message::Decision(d) = reply else {
        panic!("expected a device decision, got {reply:?}");
    };
    assert!(d.decision.len() <= DECISION_MAX, "{}", d.decision.len());
    let members = c.members();
    let ctx = VerifyContext {
        trust_domain: &c.trust_domain,
        cluster_id: c.cluster,
        audience: "svc-issuer",
        expected_kind: DecisionKind::Device,
        now_ms: now_ms(),
        member_keys: &members,
        require_production: false,
        is_revoked: &never_revoked,
        presented_spki_sha256: None,
    };
    verify_decision(&d.decision, &ctx).expect("the device decision verifies");
    m.signed(1, 0);
    d.decision
}

/// One role's `RequestServiceAdmission` on the agent's session: the verified decision and the issued leaf.
#[allow(clippy::too_many_arguments)]
async fn service_admission(
    m: &mut Meter,
    c: &Ctx,
    card: &Card,
    agent: &Arc<CertifiedKey>,
    (role, name): (ServiceRole, &'static str),
    key: &ServiceKey,
    device: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let members = c.members();
    let dctx = VerifyContext {
        trust_domain: &c.trust_domain,
        cluster_id: c.cluster,
        audience: "svc-issuer",
        expected_kind: DecisionKind::Device,
        now_ms: now_ms(),
        member_keys: &members,
        require_production: false,
        is_revoked: &never_revoked,
        presented_spki_sha256: None,
    };
    let device_id = verify_decision(device, &dctx)
        .unwrap()
        .decision
        .common
        .admission_id;
    m.role = name;
    let mut s = m.connect(c, Arc::clone(agent)).await;
    let ask = Message::ServiceAdmission(ServiceAdmissionRequest {
        service_key: key.point(),
        pop: key.pop(&c.trust_domain, &card.node, role, &device_id),
        role: u64::from(role.code()),
        qualifier: String::new(),
        device_decision: device.to_vec(),
        config_generation: 1,
    });
    let (reply, _) = m.call(&mut s, 1, &ask).await;
    let Message::ServiceDecision(sd) = reply else {
        panic!("expected a service decision for {name}, got {reply:?}");
    };
    assert!(sd.decision.len() <= DECISION_MAX, "{}", sd.decision.len());
    let leaf = CertificateDer::from(sd.chain[0].clone());
    let ctx = VerifyContext {
        audience: "peers",
        expected_kind: DecisionKind::Service,
        presented_spki_sha256: Some(leaf_spki_sha256(leaf.as_ref()).unwrap()),
        ..dctx
    };
    let v = verify_decision(&sd.decision, &ctx).expect("the service decision verifies");
    assert_eq!(v.decision.service.unwrap().role, u64::from(role.code()));
    VerifiedLeaf::verify(
        core::slice::from_ref(&leaf),
        core::slice::from_ref(&c.root),
        UnixTime::now(),
        LeafUsage::ServerAuth,
    )
    .expect("the issued leaf chains to the development root");
    m.signed(1, 1);
    (sd.decision, sd.chain[0].clone())
}

/// A verified feed message: (its feed, signed by the member).
fn feed(c: &Ctx, reply: &Message) -> nv_stx_identity::revocation::RevocationFeed {
    let Message::RevocationFeed(f) = reply else {
        panic!("expected a feed message, got {reply:?}");
    };
    let (f, by) = verify_feed(&f.feed, &c.members()).expect("a member-signed feed message");
    assert_eq!(by, c.member_id);
    f
}

/// What the node holds after a boot: its decisions, each role's key, and the open watches.
struct Node {
    held: Vec<((ServiceRole, &'static str), ServiceKey, Vec<u8>)>,
    _watches: Vec<Session>,
    heartbeat_frame_bytes: u64,
    snapshot_frame_bytes: u64,
    snapshot_entries: u64,
}

/// A cold start of every role on the node (module docs, "Cold restart").
async fn boot(m: &mut Meter, c: &Ctx, card: &Card, agent: &Arc<CertifiedKey>) -> Node {
    let device = device_admission(m, c, card, ChallengePurpose::Boot).await;
    let mut readers = vec![("agent", Arc::clone(agent))];
    let mut held = Vec::new();
    for role in SERVICE_ROLES {
        // A fresh service key per issuance, as SEAM-13 requires.
        let key = ServiceKey::new();
        let (decision, leaf) = service_admission(m, c, card, agent, role, &key, &device).await;
        readers.push((role.1, key.certified(&leaf)));
        held.push((role, key, decision));
    }
    let snapshot = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
    let mut watches = Vec::new();
    let (mut heartbeat_frame_bytes, mut snapshot_frame_bytes, mut snapshot_entries) = (0, 0, 0);
    for (name, identity) in readers {
        m.role = name;
        // the restart read (one voter): one session, one snapshot
        let mut s = m.connect(c, Arc::clone(&identity)).await;
        feed(c, &m.call(&mut s, 1, &snapshot).await.0);
        m.signed(1, 0);
        drop(s);
        // the running session: a snapshot, then the watch from the generation held
        let mut s = m.connect(c, identity).await;
        let (reply, size) = m.call(&mut s, 1, &snapshot).await;
        let f = feed(c, &reply);
        m.signed(1, 0);
        snapshot_frame_bytes = size;
        snapshot_entries = f.entries.len() as u64;
        let watch = Message::WatchRevocations(WatchRevocationsRequest {
            from_generation: f.generation,
        });
        let (reply, size) = m.call(&mut s, 2, &watch).await;
        let hb = feed(c, &reply);
        m.signed(1, 0);
        assert!(hb.heartbeat && hb.base_generation == f.generation, "{hb:?}");
        heartbeat_frame_bytes = size;
        watches.push(s);
    }
    Node {
        held,
        _watches: watches,
        heartbeat_frame_bytes,
        snapshot_frame_bytes,
        snapshot_entries,
    }
}

/// One steady refresh cycle (module docs, "Steady refresh").
async fn refresh(m: &mut Meter, c: &Ctx, card: &Card, agent: &Arc<CertifiedKey>, node: &mut Node) {
    let device = device_admission(m, c, card, ChallengePurpose::Refresh).await;
    for (role, key, prev) in &mut node.held {
        let (decision, _) = service_admission(m, c, card, agent, *role, key, &device).await;
        assert_ne!(
            &decision, prev,
            "a renewal past the retry window is a new decision"
        );
        *prev = decision;
    }
}

// ---- the observer: another node's watch, the published entries' oracle

struct Observer {
    s: Session,
    view: RevocationView,
    messages: u64,
    entries: u64,
    frame_bytes: u64,
}

impl Observer {
    /// Read the watch until it holds `target` (the generation a probe snapshot reported).
    async fn drain_to(&mut self, c: &Ctx, target: u64) {
        while self.view.generation() != Some(target) {
            let (reply, size) = tokio::time::timeout(Duration::from_secs(5), recv(&mut self.s, 1))
                .await
                .expect("the observer's watch delivers within 5 s");
            let Message::RevocationFeed(f) = &reply else {
                panic!("expected a feed message, got {reply:?}");
            };
            let parsed = feed(c, &reply);
            self.view.apply(&f.feed, &c.members()).unwrap();
            self.messages += 1;
            self.entries += parsed.entries.len() as u64;
            self.frame_bytes += size;
        }
    }

    fn take(&mut self) -> (u64, u64, u64) {
        let r = (self.messages, self.entries, self.frame_bytes);
        (self.messages, self.entries, self.frame_bytes) = (0, 0, 0);
        r
    }
}

/// The feed's generation now, over a probe session the node's meter does not count.
async fn probe_generation(c: &Ctx, peer: &Card) -> u64 {
    let mut m = Meter::new();
    let mut s = m.connect(c, Arc::clone(&peer.mk)).await;
    let snapshot = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
    feed(c, &m.call(&mut s, 1, &snapshot).await.0).generation
}

// ---- the verifier's own side

#[derive(Clone, Copy)]
enum JournalKind {
    File,
    Raft,
}

impl JournalKind {
    fn name(self) -> &'static str {
        match self {
            JournalKind::File => "file",
            JournalKind::Raft => "raft",
        }
    }
}

/// The journal's records (`NVJ1` frames, file journal only) and its size on disk.
fn journal_state(kind: JournalKind, path: &Path) -> (Option<u64>, u64) {
    match kind {
        JournalKind::File => {
            let b = fs::read(path).unwrap_or_default();
            let (mut off, mut frames) = (0usize, 0u64);
            while off + 24 <= b.len() {
                assert_eq!(&b[off..off + 4], b"NVJ1", "journal frame magic at {off}");
                let len = u32::from_be_bytes(b[off + 4..off + 8].try_into().unwrap()) as usize;
                off += 24 + len;
                frames += 1;
            }
            assert_eq!(off, b.len(), "the journal ends on a frame boundary");
            (Some(frames), b.len() as u64)
        }
        JournalKind::Raft => (None, dir_bytes(path)),
    }
}

fn dir_bytes(p: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(p) else {
        return 0;
    };
    rd.flatten()
        .map(|e| match e.metadata() {
            Ok(md) if md.is_dir() => dir_bytes(&e.path()),
            Ok(md) => md.len(),
            Err(_) => 0,
        })
        .sum()
}

/// utime + stime + cutime + cstime of `pid`, in clock ticks.
fn cpu_ticks(pid: u32) -> u64 {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let rest = &stat[stat.rfind(')').unwrap() + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // fields 14..=17 of proc(5); `rest` starts at field 3
    f[11..15].iter().map(|v| v.parse::<u64>().unwrap()).sum()
}

fn clock_ticks_per_s() -> u64 {
    Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(100)
}

fn host() -> String {
    let uname = Command::new("uname")
        .arg("-srm")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map_or_else(|| "unknown".to_owned(), |s| s.trim().to_owned());
    let cpu = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("model name"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().to_owned())
        })
        .unwrap_or_else(|| "unknown cpu".to_owned());
    let n = std::thread::available_parallelism().map_or(0, |n| n.get());
    format!("{uname}; {cpu}; {n} cpus")
}

// ---- the record (a minimal JSON writer: numbers, booleans, strings, arrays, objects)

enum J {
    N(u64),
    F(f64),
    B(bool),
    S(String),
    A(Vec<J>),
    O(Vec<(&'static str, J)>),
}

impl J {
    fn write(&self, out: &mut String) {
        match self {
            J::N(n) => out.push_str(&n.to_string()),
            J::F(f) => out.push_str(&format!("{f:.3}")),
            J::B(b) => out.push_str(if *b { "true" } else { "false" }),
            J::S(s) => {
                out.push('"');
                for ch in s.chars() {
                    match ch {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        c if u32::from(c) < 0x20 => {
                            out.push_str(&format!("\\u{:04x}", u32::from(c)))
                        }
                        c => out.push(c),
                    }
                }
                out.push('"');
            }
            J::A(v) => {
                out.push('[');
                for (i, x) in v.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    x.write(out);
                }
                out.push(']');
            }
            J::O(v) => {
                out.push('{');
                for (i, (k, x)) in v.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    J::S((*k).to_owned()).write(out);
                    out.push(':');
                    x.write(out);
                }
                out.push('}');
            }
        }
    }
}

fn s(v: &str) -> J {
    J::S(v.to_owned())
}

fn ms(us: u64) -> J {
    J::F(us as f64 / 1000.0)
}

fn work_json(w: &Work, journal_records_source: &str) -> J {
    let by_method = w
        .by_method
        .iter()
        .map(|(k, st)| {
            (
                *k,
                J::O(vec![
                    ("calls", J::N(st.calls)),
                    ("wall_ms_mean", ms(st.wall_us / st.calls.max(1))),
                    ("wall_ms_max", ms(st.max_us)),
                ]),
            )
        })
        .collect();
    let per_role = w
        .per_role
        .iter()
        .map(|(k, (conns, reqs, bytes))| {
            (
                *k,
                J::O(vec![
                    ("connections", J::N(*conns)),
                    ("requests", J::N(*reqs)),
                    ("response_frame_bytes", J::N(*bytes)),
                ]),
            )
        })
        .collect();
    J::O(vec![
        ("connections", J::N(w.connections)),
        ("tls_handshakes", J::N(w.connections)),
        ("requests", J::N(w.requests)),
        ("by_method", J::O(by_method)),
        ("request_frame_bytes", J::N(w.request_frame_bytes)),
        ("response_frame_bytes", J::N(w.response_frame_bytes)),
        ("tls_bytes_to_verifier", J::N(w.tls_bytes_to_verifier)),
        ("tls_bytes_from_verifier", J::N(w.tls_bytes_from_verifier)),
        ("member_signatures_made", J::N(w.member_signatures)),
        ("leaf_certificates_issued", J::N(w.leaf_certificates)),
        ("tls_server_signatures", J::N(w.connections)),
        ("worker_spawns_by_code_path", J::N(w.worker_spawns)),
        ("journal_records", J::N(w.journal_records)),
        ("journal_records_source", s(journal_records_source)),
        ("journal_disk_bytes", J::N(w.journal_disk_bytes)),
        ("wall_ms", ms(w.wall_us)),
        ("verifier_cpu_ms", J::N(w.verifier_cpu_ms)),
        ("per_role", J::O(per_role)),
    ])
}

/// A phase's start.
struct Phase {
    t0: Instant,
    cpu0: u64,
    journal0: (Option<u64>, u64),
}

/// The verifier process and its journal, as one run measures them.
struct Rig<'a> {
    c: &'a Ctx,
    peer: &'a Card,
    pid: u32,
    hz: u64,
    kind: JournalKind,
    journal: PathBuf,
}

impl Rig<'_> {
    fn start(&self) -> Phase {
        Phase {
            t0: Instant::now(),
            cpu0: cpu_ticks(self.pid),
            journal0: journal_state(self.kind, &self.journal),
        }
    }

    /// Ends a phase: the meter's work plus the wall time, the verifier's CPU and the journal's growth, checked against
    /// the entries the observer's watch received; also returns what that watch received (messages, entries, bytes).
    async fn finish(&self, p: Phase, m: &mut Meter, obs: &mut Observer) -> (Work, (u64, u64, u64)) {
        let wall_us = u64::try_from(p.t0.elapsed().as_micros()).unwrap();
        let cpu = cpu_ticks(self.pid) - p.cpu0;
        let target = probe_generation(self.c, self.peer).await;
        obs.drain_to(self.c, target).await;
        let (msgs, entries, bytes) = obs.take();
        let j1 = journal_state(self.kind, &self.journal);
        let mut w = m.take();
        w.wall_us = wall_us;
        w.verifier_cpu_ms = cpu * 1000 / self.hz;
        w.journal_disk_bytes = j1.1.saturating_sub(p.journal0.1);
        w.journal_records = match (p.journal0.0, j1.0) {
            (Some(a), Some(b)) => {
                // the independent oracle: every frame on disk is an entry the feed published, and back
                assert_eq!(b - a, entries, "journal frames == published entries");
                b - a
            }
            _ => entries,
        };
        (w, (msgs, entries, bytes))
    }
}

/// One run of the scenario on a fresh verifier with journal `kind`: the record.
#[allow(clippy::too_many_lines)]
fn run_once(kind: JournalKind) -> String {
    let base = std::env::temp_dir().join(format!(
        "nvstx-verifier-load-{}-{}",
        kind.name(),
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let _tmp = Tmp(base.clone());
    let root = DevRoot::create(&base.join("dev-root"), IssueTime(now_s())).unwrap();
    let card = Card::new(&base.join("card"), [0x21; 16]);
    // another associated node: its watch is the published entries' oracle, its probe the feed's generation
    let peer = Card::new(&base.join("peer"), [0x31; 16]);
    let host = NodeId::from_bytes([0x11; 16]).unwrap();
    let assoc = base.join("associations");
    fs::write(&assoc, format!("{}{}", card.line(), peer.line())).unwrap();
    let (journal_flag, journal_path) = match kind {
        JournalKind::File => ("--journal", base.join("verifier.journal")),
        JournalKind::Raft => ("--journal-raft", base.join("verifier.raft")),
    };
    let run_file = base.join("serve.run");
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_nv-stx-verifier"))
            .arg("serve")
            .arg("--dir")
            .arg(base.join("dev-root"))
            .arg("--node")
            .arg(host.to_text())
            .arg("--listen")
            .arg("127.0.0.1:0")
            .arg("--associations")
            .arg(&assoc)
            .arg("--run-file")
            .arg(&run_file)
            .arg("--member-key")
            .arg(base.join("member.key"))
            .arg(journal_flag)
            .arg(&journal_path)
            .args(["--heartbeat-ms", &HEARTBEAT_MS.to_string()])
            .args(["--service-ttl-ms", &SERVICE_TTL_MS.to_string()])
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let run = read_run_file(&run_file, &mut server);
    let pid = server.0.id();
    let hz = clock_ticks_per_s();
    let c = Ctx {
        addr: run.addr,
        root: root.certificate(),
        trust_domain: run.trust_domain.clone(),
        member_id: run.member_id,
        member_public: run.member_public.clone(),
        feed_cluster: run.feed_cluster,
        cluster: *dev_cluster(&card.node).unwrap().as_bytes(),
        nodelay: std::env::var_os(NODELAY_ENV).is_some_and(|v| v == "1"),
    };
    // the card agent's `agent` identity, as its DevMode makes it at mode entry (local, no verifier call)
    let a = root
        .issue_agent_identity(&card.node, IssueTime(now_s()))
        .unwrap();
    let agent = Arc::new(CertifiedKey::new(
        vec![a.leaf().cert_der.clone()],
        rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(a.private_key_pkcs8().to_vec()),
        ))
        .unwrap(),
    ));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let journal_source = match kind {
        JournalKind::File => "file-frames",
        JournalKind::Raft => "published-feed-entries",
    };

    rt.block_on(async {
        // the first boot (not measured): the verifier then remembers each role's decision, as before a restart
        let first = boot(&mut Meter::new(), &c, &card, &agent).await;
        drop(first);

        // the observer's watch (another node's), from the generation of the snapshot it installed
        let mut view = RevocationView::new(&c.trust_domain, c.feed_cluster);
        let g0 = view
            .apply(&probe_snapshot_bytes(&c, &peer).await, &c.members())
            .unwrap();
        let mut om = Meter::new();
        let mut os = om.connect(&c, Arc::clone(&peer.mk)).await;
        let watch = Message::WatchRevocations(WatchRevocationsRequest {
            from_generation: g0,
        });
        let (reply, _) = om.call(&mut os, 1, &watch).await;
        assert!(
            feed(&c, &reply).heartbeat,
            "the watch starts at the held generation"
        );
        let mut obs = Observer {
            s: os,
            view,
            messages: 0,
            entries: 0,
            frame_bytes: 0,
        };
        let rig = Rig {
            c: &c,
            peer: &peer,
            pid,
            hz,
            kind,
            journal: journal_path.clone(),
        };
        let mut m = Meter::new();

        // ---- (a) the cold restart
        let p = rig.start();
        let mut node = boot(&mut m, &c, &card, &agent).await;
        let (restart, fanout) = rig.finish(p, &mut m, &mut obs).await;

        // ---- (b) steady refresh cycles
        let mut cycles = Vec::new();
        for _ in 0..REFRESH_CYCLES {
            // past the retry window of the decisions held (not measured)
            tokio::time::sleep(Duration::from_millis(SERVICE_TTL_MS / 2 + 150)).await;
            let p = rig.start();
            refresh(&mut m, &c, &card, &agent, &mut node).await;
            let (w, (msgs, ..)) = rig.finish(p, &mut m, &mut obs).await;
            assert_eq!(msgs, 0, "a refresh publishes nothing to other watches");
            cycles.push(w);
        }

        assess(&restart, &cycles, &node);
        record(&c, kind, journal_source, &restart, &cycles, &node, fanout)
    })
}

/// A fresh snapshot's bytes over a probe session.
async fn probe_snapshot_bytes(c: &Ctx, peer: &Card) -> Vec<u8> {
    let mut m = Meter::new();
    let mut s = m.connect(c, Arc::clone(&peer.mk)).await;
    let snapshot = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
    match m.call(&mut s, 1, &snapshot).await.0 {
        Message::RevocationFeed(f) => f.feed,
        other => panic!("expected a feed message, got {other:?}"),
    }
}

/// The sanity bounds (module docs): restart work above zero, refresh work per cycle above zero and below the restart's,
/// the journal as the product defines it, and the bytes bounded.
fn assess(restart: &Work, cycles: &[Work], node: &Node) {
    let roles = SERVICE_ROLES.len() as u64;
    let readers = roles + 1;
    // restart: one MK session, one agent session per role, two sessions per feed consumer
    assert_eq!(restart.connections, 1 + roles + 2 * readers);
    assert_eq!(restart.requests, 2 + roles + 3 * readers);
    // one device decision, one service decision per role, three feed messages per consumer
    assert_eq!(restart.member_signatures, 1 + roles + 3 * readers);
    assert_eq!(restart.leaf_certificates, roles);
    // every role's fresh key supersedes the first boot's decision: one entry each, on disk before it is published
    assert_eq!(restart.journal_records, roles, "restart journal records");
    assert!(restart.response_frame_bytes > 0 && restart.tls_total() > 0);
    assert!(
        restart.tls_total() < RESTART_TLS_MAX,
        "restart TLS bytes {}",
        restart.tls_total()
    );
    assert!(
        restart.frames_total() < RESTART_FRAMES_MAX,
        "restart frame bytes {}",
        restart.frames_total()
    );
    assert!(
        node.heartbeat_frame_bytes > 0 && node.snapshot_frame_bytes > node.heartbeat_frame_bytes
    );
    for w in cycles {
        assert!(w.requests > 0 && w.member_signatures > 0 && w.response_frame_bytes > 0);
        assert!(
            w.requests < restart.requests,
            "refresh requests below restart"
        );
        assert!(w.connections < restart.connections);
        assert!(w.member_signatures < restart.member_signatures);
        assert!(w.response_frame_bytes < restart.response_frame_bytes);
        assert!(
            w.tls_total() < restart.tls_total(),
            "refresh TLS bytes below restart"
        );
        // a renewal of the same key appends nothing (serve/dev.rs `supersedes`)
        assert_eq!(w.journal_records, 0, "refresh journal records");
        assert_eq!(
            w.leaf_certificates, roles,
            "a renewal issues a new leaf per role"
        );
    }
}

/// The run's JSON record (one line).
fn record(
    c: &Ctx,
    kind: JournalKind,
    journal_source: &str,
    restart: &Work,
    cycles: &[Work],
    node: &Node,
    (fan_msgs, fan_entries, fan_bytes): (u64, u64, u64),
) -> String {
    let k = cycles.len() as u64;
    // per cycle: the counts are the same each cycle (asserted equal to the first's); times are the mean
    let first = &cycles[0];
    for w in cycles {
        assert_eq!(
            (
                w.connections,
                w.requests,
                w.member_signatures,
                w.journal_records
            ),
            (
                first.connections,
                first.requests,
                first.member_signatures,
                first.journal_records
            )
        );
    }
    let mut mean = first.clone();
    let sum = |f: fn(&Work) -> u64| cycles.iter().map(f).sum::<u64>() / k;
    mean.request_frame_bytes = sum(|w| w.request_frame_bytes);
    mean.response_frame_bytes = sum(|w| w.response_frame_bytes);
    mean.tls_bytes_to_verifier = sum(|w| w.tls_bytes_to_verifier);
    mean.tls_bytes_from_verifier = sum(|w| w.tls_bytes_from_verifier);
    mean.journal_disk_bytes = sum(|w| w.journal_disk_bytes);
    mean.wall_us = sum(|w| w.wall_us);
    mean.verifier_cpu_ms = sum(|w| w.verifier_cpu_ms);
    for (name, st) in &mut mean.by_method {
        let all: Vec<MethodStat> = cycles.iter().map(|w| w.by_method[name]).collect();
        st.calls = all.iter().map(|x| x.calls).sum::<u64>() / k;
        st.wall_us = all.iter().map(|x| x.wall_us).sum::<u64>() / k;
        st.max_us = all.iter().map(|x| x.max_us).max().unwrap_or(0);
    }
    let per_entry = fan_bytes
        .saturating_sub(fan_msgs * node.heartbeat_frame_bytes)
        .checked_div(fan_entries)
        .unwrap_or(0);
    let roles_json = J::O(vec![
        ("device", J::A(vec![s("agent")])),
        (
            "service_admitted",
            J::A(SERVICE_ROLES.iter().map(|r| s(r.1)).collect()),
        ),
        (
            "feed_consumers",
            J::A(
                std::iter::once("agent")
                    .chain(SERVICE_ROLES.iter().map(|r| r.1))
                    .map(s)
                    .collect(),
            ),
        ),
    ]);
    let rec = J::O(vec![
        ("schema", s(SCHEMA)),
        ("level", s("unit-off-card")),
        ("note", s(NOTE)),
        ("host", J::S(host())),
        (
            "build_profile",
            s(if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }),
        ),
        ("journal", s(kind.name())),
        ("roles", roles_json),
        (
            "params",
            J::O(vec![
                ("refresh_cycles", J::N(k)),
                ("service_ttl_ms", J::N(SERVICE_TTL_MS)),
                ("heartbeat_ms", J::N(HEARTBEAT_MS)),
                ("client_tcp_nodelay", J::B(c.nodelay)),
            ]),
        ),
        ("restart", work_json(restart, journal_source)),
        ("refresh_per_cycle", work_json(&mean, journal_source)),
        (
            "refresh_cycle_wall_ms",
            J::A(cycles.iter().map(|w| ms(w.wall_us)).collect()),
        ),
        (
            "feed",
            J::O(vec![
                (
                    "open_watches_per_node",
                    J::N(SERVICE_ROLES.len() as u64 + 1),
                ),
                ("heartbeat_frame_bytes", J::N(node.heartbeat_frame_bytes)),
                ("snapshot_frame_bytes", J::N(node.snapshot_frame_bytes)),
                ("snapshot_entries", J::N(node.snapshot_entries)),
                (
                    "restart_delta_to_each_other_open_watch",
                    J::O(vec![
                        ("messages", J::N(fan_msgs)),
                        ("entries", J::N(fan_entries)),
                        ("frame_bytes", J::N(fan_bytes)),
                        ("frame_bytes_per_entry", J::N(per_entry)),
                    ]),
                ),
            ]),
        ),
        (
            "not_measured",
            J::A(vec![
                s("signatures verified by the verifier (no counter outside the process)"),
                s(
                    "time-driven feed heartbeats (interval-dependent; one heartbeat's bytes are under feed)",
                ),
                s("verifier memory"),
            ]),
        ),
    ]);
    let mut out = String::new();
    rec.write(&mut out);
    out
}

/// WP-D4-04 task 9: one node's restart and steady-refresh load on the verifier, one record per journal kind.
#[test]
fn verifier_node_load_restart_and_refresh() {
    let records: Vec<String> = [JournalKind::File, JournalKind::Raft]
        .into_iter()
        .map(run_once)
        .collect();
    match std::env::var_os(RECORD_ENV) {
        Some(path) => {
            use std::io::Write as _;
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .unwrap();
            for r in &records {
                writeln!(f, "{r}").unwrap();
            }
            println!(
                "verifier node load: {} record(s) appended to {}",
                records.len(),
                Path::new(&path).display()
            );
        }
        None => {
            for r in &records {
                println!("{r}");
            }
        }
    }
}
