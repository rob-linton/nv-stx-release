//! CT-MGT-68 (agent part; SEAM-17 §3.21.3, OD-MGT-08; SEAM-13 §3.13.1 rule 2): `POST /v1/system/kms/admin-requests`
//! over real TLS on `agent.mgmt`, with service callers' leaves issued by a scratch `svc` CA (`bed_pki`, test tooling).
//!
//! Oracles independent of the code under test: the SCC end is a recording double ([`Recorder`]) or a KMS stand-in on a
//! real `SOCK_SEQPACKET` supervisor socket that decodes every packet it receives with the SEAM-17 codec, so each test
//! sees exactly what reached the SCC; the expected problem codes come from SEAM-13 §3.13.1 and SEAM-20, the request
//! and result bytes are compared byte for byte. The real nv-stx-kms half of CT-MGT-68 is nv-stx-kms's
//! `binary_agent_relay_carries_the_request_and_the_result_unchanged`, over the same dial and session code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use nv_stx_config::bootstrap::{Identity, IdentityFeed, IdentityInput, IdentityStore};
use nv_stx_identity::cert::bed_pki::{BedCa, LeafUsage as BedUsage, sign_bundle};
use nv_stx_identity::cert::{leaf_serial, pem_certificates};
use nv_stx_identity::tls::mgmt::{MgmtPin, mgmt_client_config};
use nv_stx_identity::trust::{BundleMember, Capability, TrustBundleContent};
use nv_stx_mgmt_api::scc::{
    CAP_KMS_ADMIN_V1, HelloAck, KmsAdminResult, Role, ScBody, decode_packet, encode_packet,
};
use nv_stx_net::bind::{BindPlan, bind_unix_seqpacket};
use nv_stx_types::id::NodeId;
use prost::Message as _;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::*;
use crate::mgmt::identity::{self, NodeIdentity};
use crate::mgmt::listener;
use crate::mgmt::local::ClaimHost;
use crate::mgmt::session::Authority;

static N: AtomicU32 = AtomicU32::new(0);

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!(
        "nvstx-kms-relay-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    TmpDir(d)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn now_s() -> u64 {
    UnixTime::now().as_secs()
}

const PW: &str = "correct horse battery staple";
/// This cluster (the relay's trust).
const CLUSTER: [u8; 16] = [0xc1; 16];
/// The node CP-023's provider runs on (the cluster-authority card, not this one).
const CP023_NODE: [u8; 16] = [0x42; 16];

/// A served `agent.mgmt` with its node identity, the scratch `svc` CA and the relay's recorder.
struct Bed {
    _dir: TmpDir,
    id: NodeIdentity,
    ca: BedCa,
}

fn bed(tag: &str) -> Bed {
    let dir = tmp(tag);
    let lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7443);
    let id = identity::start(&dir.0, &identity::sans(&[lo]), now_s()).unwrap();
    let ca = BedCa::new("svc issuing CA", now_s() - 300, now_s() + 86_400).unwrap();
    Bed { _dir: dir, id, ca }
}

impl Bed {
    fn pin(&self) -> MgmtPin {
        let certs = pem_certificates(&std::fs::read(&self.id.ca_file).unwrap()).unwrap();
        MgmtPin::from_mk_certificate(&certs[0]).unwrap()
    }

    /// `[identity.store]` for a bundle of `domain`, generation `generation`, whose `svc` plane is this bed's CA (and
    /// `retired` lists it when `retire`), signed by a fresh root and written to `name` in the bed's directory.
    fn store_of(&self, name: &str, domain: &str, generation: u64, retire: bool) -> IdentityStore {
        let (bytes, pin) =
            sign_bundle(&bundle_content(&self.ca, domain, generation, retire)).unwrap();
        let path = self._dir.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        IdentityStore {
            root_spki_sha256: pin,
            trust_bundle: path,
        }
    }

    /// The relay's trust as production loads it: the signed `prod` bundle of this bed, through `source::load_trust`.
    fn trust(&self) -> ServiceClientTrust {
        source::load_trust(&self.store_of("bundle.cbor", "prod", 1, false), 0)
            .unwrap()
            .0
    }

    /// A clientAuth leaf of `ca` for `nvstx://<domain>/<cluster>/node/<node>/role/<role>[/q/<q>]`.
    fn leaf_of(
        ca: &BedCa,
        domain: &str,
        cluster: [u8; 16],
        node: NodeId,
        role: &str,
        q: Option<&str>,
    ) -> Arc<CertifiedKey> {
        let uri = format!(
            "nvstx://{domain}/{}/node/{}/role/{role}{}",
            ClusterId::from_bytes(cluster).unwrap().to_text(),
            node.to_text(),
            q.map(|q| format!("/q/{q}")).unwrap_or_default()
        );
        let l = ca
            .issue_leaf_with_uri("svc", BedUsage::Client, &uri, now_s() - 300, now_s() + 3600)
            .unwrap();
        let key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(l.key_pkcs8_der.to_vec()),
        ))
        .unwrap();
        Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(l.cert_der)],
            key,
        ))
    }

    fn leaf(&self, role: &str, q: Option<&str>) -> Arc<CertifiedKey> {
        Self::leaf_of(
            &self.ca,
            "prod",
            CLUSTER,
            NodeId::from_bytes(CP023_NODE).unwrap(),
            role,
            q,
        )
    }

    fn cp023(&self) -> Arc<CertifiedKey> {
        self.leaf("plugin-worker", Some(CP023_QUALIFIER))
    }

    /// The host (claimed, with `relay`) and `agent.mgmt` served over it, with the service-client verifier when the
    /// relay has one (as `lifecycle::serve` builds it).
    async fn serve(&self, relay: Option<Arc<KmsRelay>>) -> (SocketAddr, Arc<ClaimHost>) {
        let j: Arc<std::sync::Mutex<dyn crate::bootstrap_store::Journal>> = self.id.journal.clone();
        let host = Arc::new(
            ClaimHost::open(j, self.id.node_id, 1_762_400_000_000)
                .unwrap()
                .0
                .with_kms_relay(relay),
        );
        claim(&host).await;
        let tls = match host.kms_relay.as_ref().and_then(|r| r.client_verifier()) {
            Some(v) => {
                listener::tls_config_with_clients(Arc::clone(&self.id.certified), v).unwrap()
            }
            None => listener::tls_config(Arc::clone(&self.id.certified)).unwrap(),
        };
        let l = listener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(listener::serve(
            vec![l],
            tls,
            Arc::clone(&host),
            Authority::Node,
        ));
        (addr, host)
    }
}

/// The local claim by uid 0 (the account the session caller logs in with).
async fn claim(host: &Arc<ClaimHost>) {
    let body = format!(r#"{{"admin":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /local/v1/node/claim HTTP/1.1\r\nidempotency-key: ik_0123456789ABCDEFGHJKMNPQRS\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    let h = Arc::clone(host);
    let task = tokio::spawn(async move { crate::mgmt::local::respond(&mut server, 0, &h).await });
    client.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    assert!(out.starts_with(b"HTTP/1.1 201 "), "harness: claim failed");
}

/// A client certificate presented whatever the server asks.
#[derive(Debug)]
struct Present(Arc<CertifiedKey>);

impl rustls::client::ResolvesClientCert for Present {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
    fn has_certs(&self) -> bool {
        true
    }
}

/// One request over SEAM-13's pinned `mgmt` client, presenting `client` if given; the whole response, empty when the
/// connection was refused or closed unanswered.
async fn ask(
    addr: SocketAddr,
    pin: MgmtPin,
    client: Option<Arc<CertifiedKey>>,
    req: &[u8],
) -> Vec<u8> {
    let mut cfg = mgmt_client_config(pin).unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    if let Some(ck) = client {
        cfg.client_auth_cert_resolver = Arc::new(Present(ck));
    }
    let Ok(tcp) = TcpStream::connect(addr).await else {
        return Vec::new();
    };
    let name = ServerName::IpAddress(addr.ip().into());
    let Ok(mut tls) = TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await else {
        return Vec::new();
    };
    let _ = tls.write_all(req).await;
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    out
}

/// The status, head and body of one answer.
fn parse(resp: &[u8]) -> (u16, String, Vec<u8>) {
    let at = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no HTTP answer: {resp:?}"));
    let head = String::from_utf8(resp[..at].to_vec()).unwrap();
    (head[9..12].parse().unwrap(), head, resp[at + 4..].to_vec())
}

/// The status and `detail_code` of a problem answer.
fn problem(resp: &[u8]) -> (u16, String) {
    let (status, head, body) = parse(resp);
    assert!(head.contains("application/problem+json"), "{head}");
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    (status, v["detail_code"].as_str().unwrap().to_owned())
}

/// `POST` of the relay route with `body` declared as `declared` bytes (only the body's bytes are sent).
fn post(body: &[u8], declared: usize, bearer: Option<&str>) -> Vec<u8> {
    let auth = bearer.map_or_else(String::new, |t| format!("authorization: Bearer {t}\r\n"));
    let mut req = format!(
        "POST {ADMIN_REQUESTS_PATH} HTTP/1.1\r\nhost: node\r\n{auth}\
         content-type: application/octet-stream\r\ncontent-length: {declared}\r\n\r\n"
    )
    .into_bytes();
    req.extend_from_slice(body);
    req
}

/// A node session's bearer, by the local login over `addr` (no client certificate).
async fn session(addr: SocketAddr, pin: MgmtPin) -> String {
    let body = format!(r#"{{"mechanism":"local","username":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\nhost: node\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, _, b) = parse(&ask(addr, pin, None, req.as_bytes()).await);
    assert_eq!(status, 201, "harness: login");
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    v["access_token"].as_str().unwrap().to_owned()
}

/// The SCC double: every request that reached it, and one fixed answer.
struct Recorder {
    seen: Mutex<Vec<Vec<u8>>>,
    answer: Result<Vec<u8>, RelayError>,
}

impl Recorder {
    fn new(answer: Result<Vec<u8>, RelayError>) -> Arc<Self> {
        Arc::new(Self {
            seen: Mutex::new(Vec::new()),
            answer,
        })
    }
    fn seen(&self) -> Vec<Vec<u8>> {
        self.seen.lock().unwrap().clone()
    }
}

impl KmsScc for Recorder {
    fn relay(&self, request: &[u8]) -> Result<Vec<u8>, RelayError> {
        self.seen.lock().unwrap().push(request.to_vec());
        self.answer.clone()
    }
}

/// The feed member's ID in every test bundle.
const MEMBER: [u8; 16] = [0x4d; 16];

/// A v1 bundle of `domain` at `generation` whose `svc` plane is `ca` (retired when `retire`), with one verifier member
/// holding `admission-sign` and `feed-sign`.
fn bundle_content(ca: &BedCa, domain: &str, generation: u64, retire: bool) -> TrustBundleContent {
    let member = ca
        .issue_leaf(
            "verifier member",
            BedUsage::Both,
            now_s() - 300,
            now_s() + 3600,
        )
        .unwrap()
        .cert_der;
    let ca_der = ca.cert_der().to_vec();
    TrustBundleContent {
        trust_domain: domain.to_owned(),
        cluster_id: CLUSTER,
        generation,
        issued_at_ms: 1_800_000_000_000,
        retired: if retire {
            vec![cert_spki_sha256(&ca_der).unwrap()]
        } else {
            Vec::new()
        },
        planes: vec![(Plane::Svc, vec![ca_der])],
        feed_signers: vec![cert_spki_sha256(&member).unwrap()],
        members: vec![BundleMember {
            id: MEMBER,
            node: [0x11; 16],
            cert: member,
            capabilities: vec![Capability::AdmissionSign, Capability::FeedSign],
        }],
        min_peer_bundle: 1,
        nvidia_roots: Vec::new(),
    }
}

/// The feed stand-in (`LeafRevocation`, the route's only view of the feed): fresh or not, and the serials and nodes it
/// revokes. The real feed client and `RevocationView::revokes_leaf` are SEAM-13's, tested there.
#[derive(Default)]
struct Feed {
    stale: bool,
    serials: Vec<Vec<u8>>,
    nodes: Vec<[u8; 16]>,
}

impl LeafRevocation for Feed {
    fn is_fresh(&self, now_ms: u64, max_staleness_ms: u64) -> bool {
        assert!(now_ms > 1_700_000_000_000, "harness: the route's clock");
        assert_eq!(max_staleness_ms, STALENESS_MS, "the configured bound");
        !self.stale
    }
    fn revokes_leaf(&self, serial: &[u8], node: &[u8; 16], _lineage: &[[u8; 16]]) -> bool {
        self.serials.iter().any(|s| s == serial) || self.nodes.contains(node)
    }
}

/// The staleness bound the tests' relays carry.
const STALENESS_MS: u64 = 120_000;

/// A relay with this bed's trust and `feed` over `scc`.
fn relay_with(b: &Bed, feed: Option<Feed>, scc: Arc<dyn KmsScc>) -> Option<Arc<KmsRelay>> {
    Some(Arc::new(KmsRelay::new(Some(b.trust()), scc).with_feed(
        feed.map(|f| Arc::new(f) as RelayFeed),
        STALENESS_MS,
    )))
}

/// A relay with this bed's trust and a fresh feed that revokes nothing over `scc`.
fn relay_over(b: &Bed, scc: Arc<dyn KmsScc>) -> Option<Arc<KmsRelay>> {
    relay_with(b, Some(Feed::default()), scc)
}

/// A request that is no valid `KmsAdminRequest`: the agent never decodes it.
fn opaque(len: usize) -> Vec<u8> {
    (0u8..=250).cycle().take(len).collect()
}

/// A `KmsAdminResult` refusal as nv-stx-kms writes it (SEAM-22 §3.19, `nv_stx_kms_proto::admin`).
fn not_leader() -> Vec<u8> {
    nv_stx_kms_proto::admin::KmsAdminResult {
        status: nv_stx_kms_proto::admin::STATUS_REFUSED,
        body: Vec::new(),
        approval_id: Vec::new(),
        audit_index: 0,
        detail: "KMS_NOT_LEADER".to_owned(),
    }
    .encode_to_vec()
}

/// ALLOW: CP-023's `plugin-worker/q/cp-023` leaf over mutual TLS: the request reaches the SCC end byte for byte and the
/// 200 body is the SCC's answer byte for byte (`application/octet-stream`), a `KMS_NOT_LEADER` refusal included; the
/// largest request (exactly `MAX_REQUEST` bytes) relays too.
#[test]
fn ct_mgt_68_kms_relay_allow_cp023_relays_unchanged() {
    rt().block_on(async {
        for answer in [b"\x08\x00\x12\x02ok".to_vec(), not_leader()] {
            let b = bed("allow");
            let rec = Recorder::new(Ok(answer.clone()));
            let (addr, _h) = b.serve(relay_over(&b, rec.clone())).await;
            for len in [3000, MAX_REQUEST] {
                let body = opaque(len);
                let resp = ask(addr, b.pin(), Some(b.cp023()), &post(&body, len, None)).await;
                let (status, head, got) = parse(&resp);
                assert_eq!(status, 200, "{head}");
                assert!(
                    head.contains("content-type: application/octet-stream"),
                    "{head}"
                );
                assert_eq!(got, answer, "the result unchanged");
                assert_eq!(rec.seen().last(), Some(&body), "the request unchanged");
            }
            assert_eq!(rec.seen().len(), 2);
        }
    });
}

/// DENY (SEAM-13 §3.13.1 rule 2): every caller but CP-023's leaf is 403 `ID_ROLE_MISMATCH`, decided before the body
/// (each declares 100,000 bytes and sends none, so a body read would be a 413 or a stall): a `storage` leaf, CP-020's
/// `plugin-worker/q/cp-020`, an unqualified `plugin-worker`, this node's own `agent` leaf, and a caller with no
/// certificate, without and with a valid node session. Leaves outside the trust (a `dev-*` domain, another cluster,
/// another CA) are 403 `ID_ROLE_MISMATCH` too: since review L4 the handshake accepts any client certificate and the
/// route runs the chain, domain and cluster checks. Nothing reaches the SCC. PRESERVE: CP-023's leaf on the same
/// listener still relays.
#[test]
fn ct_mgt_68_kms_relay_deny_other_callers_before_the_body() {
    let b = bed("deny");
    rt().block_on(async {
        let rec = Recorder::new(Ok(b"never".to_vec()));
        let (addr, _h) = b.serve(relay_over(&b, rec.clone())).await;
        let bearer = session(addr, b.pin()).await;
        let own_agent = Bed::leaf_of(&b.ca, "prod", CLUSTER, b.id.node_id, "agent", None);
        // (who, client certificate, bearer)
        type Caller<'a> = (&'a str, Option<Arc<CertifiedKey>>, Option<&'a str>);
        let callers: Vec<Caller<'_>> = vec![
            ("storage leaf", Some(b.leaf("storage", None)), None),
            (
                "cp-020 leaf",
                Some(b.leaf("plugin-worker", Some("cp-020"))),
                None,
            ),
            (
                "unqualified plugin-worker",
                Some(b.leaf("plugin-worker", None)),
                None,
            ),
            ("the node's own agent leaf", Some(own_agent), None),
            ("no certificate", None, None),
            ("a node session", None, Some(bearer.as_str())),
            (
                "a storage leaf with a session",
                Some(b.leaf("storage", None)),
                Some(bearer.as_str()),
            ),
        ];
        for (who, cert, token) in callers {
            let resp = ask(addr, b.pin(), cert, &post(b"", 100_000, token)).await;
            assert_eq!(
                problem(&resp),
                (403, "ID_ROLE_MISMATCH".to_owned()),
                "{who}"
            );
        }
        let node = NodeId::from_bytes(CP023_NODE).unwrap();
        let other_ca = BedCa::new("another CA", now_s() - 300, now_s() + 86_400).unwrap();
        let outside = [
            (
                "dev domain",
                Bed::leaf_of(
                    &b.ca,
                    "dev-0123456789abcdef",
                    CLUSTER,
                    node,
                    "plugin-worker",
                    Some("cp-023"),
                ),
            ),
            (
                "other cluster",
                Bed::leaf_of(
                    &b.ca,
                    "prod",
                    [0xc2; 16],
                    node,
                    "plugin-worker",
                    Some("cp-023"),
                ),
            ),
            (
                "other CA",
                Bed::leaf_of(
                    &other_ca,
                    "prod",
                    CLUSTER,
                    node,
                    "plugin-worker",
                    Some("cp-023"),
                ),
            ),
        ];
        for (who, cert) in outside {
            let resp = ask(addr, b.pin(), Some(cert), &post(b"", 100_000, None)).await;
            assert_eq!(
                problem(&resp),
                (403, "ID_ROLE_MISMATCH".to_owned()),
                "{who}"
            );
        }
        assert!(rec.seen().is_empty(), "nothing reached the SCC");
        // PRESERVE
        let resp = ask(addr, b.pin(), Some(b.cp023()), &post(&opaque(10), 10, None)).await;
        assert_eq!(parse(&resp).0, 200);
        assert_eq!(rec.seen(), vec![opaque(10)]);
    });
}

/// DENY: a body declared over `MAX_REQUEST` is 413 `ERR_LIMIT_EXCEEDED` for CP-023 itself, before a byte of it is read
/// and with nothing written to the SCC. PRESERVE: exactly `MAX_REQUEST` relays.
#[test]
fn ct_mgt_68_kms_relay_deny_oversize_before_any_scc_write() {
    let b = bed("oversize");
    rt().block_on(async {
        let rec = Recorder::new(Ok(b"ok".to_vec()));
        let (addr, _h) = b.serve(relay_over(&b, rec.clone())).await;
        let resp = ask(
            addr,
            b.pin(),
            Some(b.cp023()),
            &post(b"", MAX_REQUEST + 1, None),
        )
        .await;
        assert_eq!(problem(&resp), (413, "ERR_LIMIT_EXCEEDED".to_owned()));
        assert!(rec.seen().is_empty());
        let resp = ask(
            addr,
            b.pin(),
            Some(b.cp023()),
            &post(&opaque(MAX_REQUEST), MAX_REQUEST, None),
        )
        .await;
        assert_eq!(parse(&resp).0, 200);
        assert_eq!(rec.seen().len(), 1);
    });
}

/// DENY: off a KMS card (no relay attached) the route is absent: 401 without a session, the concealed 404 with one,
/// and the listener asks for no client certificate (CP-023's leaf is not even read).
#[test]
fn ct_mgt_68_kms_relay_is_absent_off_a_kms_card() {
    let b = bed("absent");
    rt().block_on(async {
        let (addr, _h) = b.serve(None).await;
        let resp = ask(addr, b.pin(), Some(b.cp023()), &post(&opaque(10), 10, None)).await;
        assert_eq!(problem(&resp), (401, "AUZ_TOKEN_INVALID".to_owned()));
        let bearer = session(addr, b.pin()).await;
        let resp = ask(addr, b.pin(), None, &post(&opaque(10), 10, Some(&bearer))).await;
        let (status, _, body) = parse(&resp);
        assert_eq!(status, 404);
        // the router's concealed 404 names no detail_code (a handler's 404 would)
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(v.get("detail_code").is_none(), "{v}");
    });
}

/// A KMS stand-in on a real supervisor socket under `rt` (SEAM-12 0x0005, the role binds): it answers `Hello` with a
/// `HelloAck` carrying `token` and `caps`, a `KmsAdmin` with `answer`, and returns every packet it received, decoded.
fn kms_standin(
    rt: &Path,
    token: [u8; 32],
    caps: &'static [&'static str],
    answer: Vec<u8>,
) -> std::thread::JoinHandle<Vec<ScBody>> {
    for (d, mode) in [("supervisor", 0o755), ("supervisor/kms", 0o750)] {
        std::fs::create_dir(rt.join(d)).unwrap();
        std::fs::set_permissions(rt.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let spec = nv_stx_net::registry::listener_by_name("svc.supervisor").unwrap();
    let gid = std::fs::metadata(rt).unwrap().gid();
    let l = bind_unix_seqpacket(
        spec,
        &BindPlan::Unix {
            path: "supervisor/<role>/supervisor.sock",
        },
        rt,
        Some(gid),
        ServiceRole::Kms,
    )
    .unwrap();
    std::thread::spawn(move || {
        let (c, _) = l.accept().unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0u8; scc::MAX_PACKET_BYTES];
        while let Ok(n @ 1..) = c.recv(&mut buf) {
            let body = decode_packet(&buf[..n]).unwrap();
            let reply = match &body {
                ScBody::Hello(_) => Some(ScBody::HelloAck(HelloAck {
                    protocol_major: 1,
                    protocol_minor: 0,
                    role: i32::from(Role::Kms),
                    pid: 4242,
                    instance_token: token.to_vec(),
                    loaded_artifact_digest: vec![0xd1; 32],
                    release_version: "0.1.0".into(),
                    capabilities: caps.iter().map(|c| (*c).to_owned()).collect(),
                })),
                ScBody::KmsAdmin(_) => Some(ScBody::KmsAdminResult(KmsAdminResult {
                    result: answer.clone(),
                })),
                _ => None,
            };
            got.push(body);
            if let Some(r) = reply {
                c.send(&encode_packet(r).unwrap()).unwrap();
            }
        }
        got
    })
}

/// The agent's own SCC end ([`SupervisorScc`]: its dial and session) behind the route, against a KMS stand-in.
/// ALLOW: a KMS role offering `kms-admin.v1` under the launch's token gets `Hello` then one `KmsAdmin` with the request
/// byte for byte, and its result is the 200 body byte for byte. DENY: a role that did not offer the capability gets
/// `Hello` and nothing else (503 `ERR_DEPENDENCY_UNAVAILABLE`); with no launch token held, or no socket, nothing is
/// dialled and the answer is the same 503.
#[test]
fn ct_mgt_68_kms_relay_scc_peer_without_the_kms_role_gets_nothing() {
    let token: [u8; 32] = std::array::from_fn(|i| u8::try_from(i + 1).unwrap());
    let launched = |rt: &Path| -> Arc<dyn KmsScc> {
        Arc::new(SupervisorScc::launched(
            rt.join("supervisor/kms/supervisor.sock"),
            InstanceToken::from_wire(&token).unwrap(),
        ))
    };
    rt().block_on(async {
        // ALLOW
        let b = bed("scc-allow");
        let dir = tmp("scc-allow-rt");
        let standin = kms_standin(&dir.0, token, &["other.v1", CAP_KMS_ADMIN_V1], not_leader());
        let (addr, _h) = b.serve(relay_over(&b, launched(&dir.0))).await;
        let resp = ask(
            addr,
            b.pin(),
            Some(b.cp023()),
            &post(&opaque(500), 500, None),
        )
        .await;
        let (status, _, got) = parse(&resp);
        assert_eq!((status, got), (200, not_leader()));
        let seen = standin.join().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(matches!(seen[0], ScBody::Hello(_)));
        let ScBody::KmsAdmin(a) = &seen[1] else {
            panic!("not a KmsAdmin: {seen:?}");
        };
        assert_eq!(a.request, opaque(500));

        // DENY: the role did not offer kms-admin.v1
        let b = bed("scc-deny");
        let dir = tmp("scc-deny-rt");
        let standin = kms_standin(&dir.0, token, &["other.v1"], b"never".to_vec());
        let (addr, _h) = b.serve(relay_over(&b, launched(&dir.0))).await;
        let resp = ask(
            addr,
            b.pin(),
            Some(b.cp023()),
            &post(&opaque(500), 500, None),
        )
        .await;
        assert_eq!(
            problem(&resp),
            (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned())
        );
        let seen = standin.join().unwrap();
        assert_eq!(seen.len(), 1, "only Hello: {seen:?}");
        assert!(matches!(seen[0], ScBody::Hello(_)));

        // DENY: no launch token, and no socket
        let dir = tmp("scc-none");
        let unlaunched: Arc<dyn KmsScc> = Arc::new(SupervisorScc::new(
            dir.0.join("supervisor/kms/supervisor.sock"),
        ));
        for scc in [unlaunched, launched(&dir.0)] {
            let b = bed("scc-none");
            let (addr, _h) = b.serve(relay_over(&b, scc)).await;
            let resp = ask(addr, b.pin(), Some(b.cp023()), &post(&opaque(5), 5, None)).await;
            assert_eq!(
                problem(&resp),
                (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned())
            );
        }
    });
}

/// `GET path` with `bearer`.
fn get(path: &str, bearer: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {bearer}\r\n\r\n")
        .into_bytes()
}

/// A node session's bearer, by the local login over `addr`, presenting `cert` as the client certificate.
async fn session_presenting(addr: SocketAddr, pin: MgmtPin, cert: Arc<CertifiedKey>) -> String {
    let body = format!(r#"{{"mechanism":"local","username":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\nhost: node\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, _, b) = parse(&ask(addr, pin, Some(cert), req.as_bytes()).await);
    assert_eq!(status, 201, "login presenting a client certificate");
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    v["access_token"].as_str().unwrap().to_owned()
}

/// S4.17 DENY (SEAM-13 §3.13.1 rule 1, review M1 on #2233): a CP-023 leaf the feed revokes, by its certificate serial
/// or by its node, is 409 `ID_ADMISSION_REVOKED` (kind `fenced`, schemas/errors/id.v1.toml) before a byte of the body
/// (100,000 declared, none sent); nothing
/// reaches the SCC. PRESERVE: a CP-023 leaf of the same CA and node whose serial is not revoked relays, through the
/// same feed.
#[test]
fn s4_17_kms_relay_deny_a_revoked_cp023_leaf_by_serial_or_node() {
    rt().block_on(async {
        for (who, by_node) in [("serial", false), ("node", true)] {
            let b = bed("revoked");
            let leaf = b.cp023();
            let feed = if by_node {
                Feed {
                    nodes: vec![CP023_NODE],
                    ..Feed::default()
                }
            } else {
                Feed {
                    serials: vec![leaf_serial(leaf.cert[0].as_ref()).unwrap()],
                    ..Feed::default()
                }
            };
            let nodes_revoked = by_node;
            let rec = Recorder::new(Ok(b"ok".to_vec()));
            let (addr, _h) = b.serve(relay_with(&b, Some(feed), rec.clone())).await;
            let resp = ask(
                addr,
                b.pin(),
                Some(Arc::clone(&leaf)),
                &post(b"", 100_000, None),
            )
            .await;
            assert_eq!(
                problem(&resp),
                (409, "ID_ADMISSION_REVOKED".to_owned()),
                "{who}"
            );
            assert!(rec.seen().is_empty(), "{who}: nothing reached the SCC");
            // PRESERVE: another leaf of the same node passes only when the node itself is not revoked
            let resp = ask(addr, b.pin(), Some(b.cp023()), &post(&opaque(10), 10, None)).await;
            if nodes_revoked {
                assert_eq!(problem(&resp), (409, "ID_ADMISSION_REVOKED".to_owned()));
            } else {
                assert_eq!(parse(&resp).0, 200, "{who}: an unrevoked serial relays");
                assert_eq!(rec.seen(), vec![opaque(10)]);
            }
        }
    });
}

/// S4.17, as changed by WP-D3-17 L2b (a ruled behaviour change, operator ruling q122; SEAM-13 INV-ID-10 as the XO
/// approved it). This test asserted 503 for a stale feed too; its intent is kept for what still refuses:
/// - DENY: with no feed configured or started, a valid CP-023 leaf is 503 `ID_REVOCATION_FEED_STALE` before the body,
///   nothing reaches the SCC, and readiness names `kms_relay_identity_feed_unavailable`;
/// - ALLOW (was DENY): a stale feed, and the real feed client before its first quorum snapshot (one voter that never
///   answers), relay the same leaf, the relay is not closed, and readiness carries the advisory `revocation_feed_stale`
///   in `data.advisories`, never in `data.reasons` (the SEAM-19 key owner's condition (a));
/// - DENY: a stale feed that applied an entry revoking the leaf's serial still refuses it, 409 `ID_ADMISSION_REVOKED`,
///   nothing relayed;
/// - ALLOW: a fresh feed relays and readiness carries neither reason.
#[test]
fn s4_17_kms_relay_deny_no_feed_and_relay_on_a_stale_feed() {
    rt().block_on(async {
        let b0 = bed("stale-client");
        let held = source::start_feed(
            &IdentityFeed {
                voters: vec![nv_stx_config::bootstrap::FeedVoter {
                    member_id: MEMBER,
                    node: NodeId::from_bytes([0x11; 16]).unwrap(),
                    addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
                }],
                cluster_id: CLUSTER,
                max_staleness_s: 120,
                max_clock_skew_s: 300,
            },
            &source::load_trust(&b0.store_of("feed.cbor", "prod", 1, false), 0)
                .unwrap()
                .1,
            &b0.id.keys,
            b0.id.certified.cert[1].as_ref(),
        )
        .unwrap();
        const STALE: &str = nv_stx_identity::revocation::watch::FEED_STALE_REASON;
        const STALE_ADVISORY: nv_stx_config::readiness::AdvisoryCode =
            nv_stx_identity::revocation::watch::FEED_STALE_ADVISORY;
        // DENY: no feed
        let b = bed("stale");
        let rec = Recorder::new(Ok(b"ok".to_vec()));
        let relay = KmsRelay::new(Some(b.trust()), rec.clone()).with_feed(None, STALENESS_MS);
        assert_eq!(
            relay.closed_reason(false),
            Some("kms_relay_identity_feed_unavailable")
        );
        let (addr, h) = b.serve(Some(Arc::new(relay))).await;
        let resp = ask(addr, b.pin(), Some(b.cp023()), &post(b"", 100_000, None)).await;
        assert_eq!(problem(&resp), (503, "ID_REVOCATION_FEED_STALE".to_owned()));
        assert!(rec.seen().is_empty());
        let r = crate::mgmt::session::readiness_body(&h).unwrap();
        assert!(
            r.data
                .reasons
                .iter()
                .any(|x| x == "kms_relay_identity_feed_unavailable"),
            "{:?}",
            r.data.reasons
        );
        // ALLOW (ruled change): a stale feed and the real client before its first snapshot relay, with the alert
        let cases: Vec<(&str, RelayFeed)> = vec![
            (
                "a stale feed",
                Arc::new(Feed {
                    stale: true,
                    ..Feed::default()
                }),
            ),
            ("the feed client before a snapshot", Arc::new(held)),
        ];
        for (who, feed) in cases {
            let b = bed("stale-relays");
            let rec = Recorder::new(Ok(b"ok".to_vec()));
            let relay =
                KmsRelay::new(Some(b.trust()), rec.clone()).with_feed(Some(feed), STALENESS_MS);
            assert_eq!(relay.closed_reason(false), None, "{who}: not closed");
            assert_eq!(relay.alert_advisory(), Some(STALE_ADVISORY), "{who}");
            let (addr, h) = b.serve(Some(Arc::new(relay))).await;
            let resp = ask(addr, b.pin(), Some(b.cp023()), &post(&opaque(10), 10, None)).await;
            assert_eq!(parse(&resp).0, 200, "{who}");
            assert_eq!(rec.seen(), vec![opaque(10)], "{who}");
            let r = crate::mgmt::session::readiness_body(&h).unwrap();
            // the SEAM-19 key owner's condition (a): an advisory, never a reason
            assert_eq!(r.data.advisories, vec![STALE_ADVISORY], "{who}");
            assert!(
                !r.data.reasons.iter().any(|x| x == STALE),
                "{who}: {:?}",
                r.data.reasons
            );
            assert!(
                !r.data.reasons.iter().any(|x| x.starts_with("kms_relay_")),
                "{who}: {:?}",
                r.data.reasons
            );
        }
        // DENY: a revocation the stale feed applied is still enforced
        let b = bed("stale-revoked");
        let leaf = b.cp023();
        let feed = Feed {
            stale: true,
            serials: vec![leaf_serial(leaf.cert[0].as_ref()).unwrap()],
            ..Feed::default()
        };
        let rec = Recorder::new(Ok(b"ok".to_vec()));
        let (addr, _h) = b.serve(relay_with(&b, Some(feed), rec.clone())).await;
        let resp = ask(addr, b.pin(), Some(leaf), &post(b"", 100_000, None)).await;
        assert_eq!(problem(&resp), (409, "ID_ADMISSION_REVOKED".to_owned()));
        assert!(rec.seen().is_empty(), "nothing relayed");
        // ALLOW: fresh, no reason
        let b = bed("stale-allow");
        let rec = Recorder::new(Ok(b"ok".to_vec()));
        let (addr, h) = b.serve(relay_over(&b, rec.clone())).await;
        let resp = ask(addr, b.pin(), Some(b.cp023()), &post(&opaque(10), 10, None)).await;
        assert_eq!(parse(&resp).0, 200);
        assert_eq!(rec.seen(), vec![opaque(10)]);
        let r = crate::mgmt::session::readiness_body(&h).unwrap();
        assert!(
            !r.data
                .reasons
                .iter()
                .any(|x| x.starts_with("kms_relay_") || x == STALE),
            "{:?}",
            r.data.reasons
        );
        assert!(r.data.advisories.is_empty(), "{:?}", r.data.advisories);
    });
}

/// S4.17 DENY (SEAM-13 INV-ID-17): a `dev-*` bundle admits nothing on a production node. Through the route (this host
/// has no development state machine, so it is production) a dev-domain CP-023 leaf under a dev bundle is 403
/// `ID_ROLE_MISMATCH`; the check itself admits the same leaf only with `development` true.
#[test]
fn s4_17_kms_relay_deny_a_dev_bundle_on_a_production_node() {
    rt().block_on(async {
        let b = bed("dev-bundle");
        const DEV: &str = "dev-0123456789abcdef";
        let trust = source::load_trust(&b.store_of("dev.cbor", DEV, 1, false), 0)
            .unwrap()
            .0;
        let node = NodeId::from_bytes(CP023_NODE).unwrap();
        let dev_leaf = Bed::leaf_of(&b.ca, DEV, CLUSTER, node, "plugin-worker", Some("cp-023"));
        let chain = dev_leaf.cert.clone();
        let now = UnixTime::now();
        assert!(trust.admit_cp023(&chain, now, true).is_ok(), "development");
        assert_eq!(
            trust.admit_cp023(&chain, now, false).unwrap_err(),
            IdCode::TrustDomainMismatch
        );
        let rec = Recorder::new(Ok(b"never".to_vec()));
        let relay = KmsRelay::new(Some(trust), rec.clone())
            .with_feed(Some(Arc::new(Feed::default())), STALENESS_MS);
        let (addr, h) = b.serve(Some(Arc::new(relay))).await;
        let resp = ask(addr, b.pin(), Some(dev_leaf), &post(b"", 100_000, None)).await;
        assert_eq!(problem(&resp), (403, "ID_ROLE_MISMATCH".to_owned()));
        assert!(rec.seen().is_empty());
        // review M1 (cause a): readiness names the cause while the relay refuses
        let r = crate::mgmt::session::readiness_body(&h).unwrap();
        assert!(
            r.data
                .reasons
                .iter()
                .any(|x| x == "kms_relay_dev_bundle_on_production_node"),
            "{:?}",
            r.data.reasons
        );
    });
}

/// S4.17 (the SEAM-19 owner's rule 2): the floor is read, never advanced. DENY: a bundle below the `0x8013`
/// `trust_bundle_generation` floor is refused at load (naming `identity.store.trust_bundle`). On one served relay whose
/// bundle is generation 2: ALLOW at floor 2 (200, no relay reason); the floor rising to 3 after start is 409
/// `ID_FLOOR_ROLLBACK` before the body with readiness reason `kms_relay_bundle_below_floor` (review M1 cause b); an
/// unreadable floor is a retryable 503 `ERR_DEPENDENCY_UNAVAILABLE` (review LOW) with `kms_relay_floor_unavailable`
/// (cause c). The bed's journal floors are unchanged by all of it.
#[test]
fn s4_17_kms_relay_deny_a_bundle_below_the_floor() {
    use nv_stx_identity::floors::FloorStore as _;
    rt().block_on(async {
        let b = bed("floor");
        let c = source::load_trust(&b.store_of("g1.cbor", "prod", 2, false), 3).unwrap_err();
        assert_eq!(c.key, "identity.store.trust_bundle");
        assert!(c.reason.contains("ID_FLOOR_ROLLBACK"), "{c:?}");
        let before = b.id.floors.load().unwrap();
        let trust = source::load_trust(&b.store_of("g2.cbor", "prod", 2, false), 0)
            .unwrap()
            .0;
        let floor = Arc::new(Mutex::new(Some(2u64)));
        let read = Arc::clone(&floor);
        let rec = Recorder::new(Ok(b"ok".to_vec()));
        let relay = KmsRelay::new(Some(trust), rec.clone())
            .with_feed(Some(Arc::new(Feed::default())), STALENESS_MS)
            .with_floor(Arc::new(move || *read.lock().unwrap()));
        let (addr, h) = b.serve(Some(Arc::new(relay))).await;
        let reasons = || {
            crate::mgmt::session::readiness_body(&h)
                .unwrap()
                .data
                .reasons
                .into_iter()
                .filter(|x| x.starts_with("kms_relay_"))
                .collect::<Vec<_>>()
        };
        // ALLOW at the floor
        let resp = ask(addr, b.pin(), Some(b.cp023()), &post(&opaque(10), 10, None)).await;
        assert_eq!(parse(&resp).0, 200);
        assert!(reasons().is_empty(), "{:?}", reasons());
        for (now, status, code, reason) in [
            (
                Some(3),
                409,
                "ID_FLOOR_ROLLBACK",
                "kms_relay_bundle_below_floor",
            ),
            (
                None,
                503,
                "ERR_DEPENDENCY_UNAVAILABLE",
                "kms_relay_floor_unavailable",
            ),
        ] {
            *floor.lock().unwrap() = now;
            let resp = ask(addr, b.pin(), Some(b.cp023()), &post(b"", 100_000, None)).await;
            assert_eq!(problem(&resp), (status, code.to_owned()), "{now:?}");
            assert_eq!(reasons(), [reason], "{now:?}");
        }
        assert_eq!(rec.seen().len(), 1, "only the ALLOW reached the SCC");
        assert_eq!(
            b.id.floors.load().unwrap(),
            before,
            "the floor is never advanced"
        );
    });
}

/// S4.17 DENY at load (`source::load_trust`, each naming `identity.store.trust_bundle`): a bundle that does not verify
/// under the configured pin, a bundle reached through a symlink, and a bundle whose only `svc` CA is retired. And for
/// the feed (`source::start_feed`): a `cluster_id` that is not the bundle's, and a voter that names no `feed-sign`
/// member. ALLOW: the bundle as written loads.
#[test]
fn s4_17_kms_relay_sources_refuse_unverifiable_inputs() {
    let b = bed("sources");
    let good = b.store_of("good.cbor", "prod", 1, false);
    assert!(source::load_trust(&good, 0).is_ok());
    let wrong_pin = IdentityStore {
        root_spki_sha256: [0xab; 32],
        ..good.clone()
    };
    let link = b._dir.0.join("link.cbor");
    std::os::unix::fs::symlink(&good.trust_bundle, &link).unwrap();
    let via_link = IdentityStore {
        trust_bundle: link,
        ..good.clone()
    };
    let retired = b.store_of("retired.cbor", "prod", 1, true);
    for (who, s) in [
        ("pin", wrong_pin),
        ("symlink", via_link),
        ("retired", retired),
    ] {
        let c = source::load_trust(&s, 0).unwrap_err();
        assert_eq!(c.key, "identity.store.trust_bundle", "{who}: {c:?}");
    }
    let (_, bundle) = source::load_trust(&good, 0).unwrap();
    let feed = |cluster: [u8; 16], member: [u8; 16]| IdentityFeed {
        voters: vec![nv_stx_config::bootstrap::FeedVoter {
            member_id: member,
            node: NodeId::from_bytes([0x11; 16]).unwrap(),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
        }],
        cluster_id: cluster,
        max_staleness_s: 120,
        max_clock_skew_s: 300,
    };
    let mk = b.id.certified.cert[1].as_ref();
    for (f, key) in [
        (feed([0xc2; 16], MEMBER), "identity.feed.cluster_id"),
        (feed(CLUSTER, [0x77; 16]), "identity.feed.voters.member_id"),
    ] {
        let Err(c) = source::start_feed(&f, &bundle, &b.id.keys, mk) else {
            panic!("{key}: started");
        };
        assert_eq!(c.key, key);
    }
}

/// S4.17, the SEAM-19 owner's rule 1: a bad `[identity.store]` (a pin that verifies nothing, or a refused table) never
/// fails anything: `source::open` returns a closed relay (readiness reason
/// `kms_relay_identity_store_unavailable`), `agent.mgmt` serves `GET /v1/health` (200) to a session on the same
/// listener, and CP-023's valid leaf is 403 `ID_ROLE_MISMATCH` with nothing reaching the SCC.
#[test]
fn s4_17_kms_relay_bad_identity_store_closes_the_relay_never_the_host() {
    rt().block_on(async {
        for bad_pin in [true, false] {
            let b = bed("bad-pin");
            let store = if bad_pin {
                IdentityInput::Set(IdentityStore {
                    root_spki_sha256: [0xab; 32],
                    ..b.store_of("bundle.cbor", "prod", 1, false)
                })
            } else {
                IdentityInput::Refused(nv_stx_config::bootstrap::BootstrapError::Invalid {
                    path: "identity.store.root_spki_sha256".to_owned(),
                    reason: "must be 64 hex digits",
                })
            };
            let rec = Recorder::new(Ok(b"never".to_vec()));
            let identity = Identity {
                store,
                feed: IdentityInput::Absent,
            };
            let relay = source::open(
                source::Inputs {
                    identity: &identity,
                    floor: Arc::new(|| Some(0)),
                    keys: Arc::clone(&b.id.keys),
                    mk_cert: Some(b.id.certified.cert[1].as_ref().to_vec()),
                },
                rec.clone(),
            );
            assert_eq!(
                relay.closed_reason(false),
                Some("kms_relay_identity_store_unavailable")
            );
            let (addr, h) = b.serve(Some(Arc::new(relay))).await;
            let bearer = session(addr, b.pin()).await;
            let (status, _, _) =
                parse(&ask(addr, b.pin(), None, &get("/v1/health", &bearer)).await);
            assert_eq!(status, 200, "the host serves");
            let resp = ask(addr, b.pin(), Some(b.cp023()), &post(b"", 100_000, None)).await;
            assert_eq!(problem(&resp), (403, "ID_ROLE_MISMATCH".to_owned()));
            assert!(rec.seen().is_empty());
            let r = crate::mgmt::session::readiness_body(&h).unwrap();
            assert!(
                r.data
                    .reasons
                    .iter()
                    .any(|x| x == "kms_relay_identity_store_unavailable")
            );
        }
    });
}

/// S4.17, review L4 on #2233. With the relay's anchors wired, a session caller presenting a certificate that chains to
/// nothing the node trusts (another CA's leaf, as a browser's smartcard would) completes the handshake, logs in,
/// reaches the session routes (`GET /v1/health` 200), and never the relay: 403 `ID_ROLE_MISMATCH`, with its bearer
/// too, and nothing reaches the SCC. PRESERVE: CP-023's leaf relays on the same listener.
#[test]
fn s4_17_l4_a_non_chaining_client_cert_reaches_session_routes_never_the_relay() {
    rt().block_on(async {
        let b = bed("l4");
        let rec = Recorder::new(Ok(b"ok".to_vec()));
        let (addr, _h) = b.serve(relay_over(&b, rec.clone())).await;
        let stranger_ca = BedCa::new("a smartcard CA", now_s() - 300, now_s() + 86_400).unwrap();
        let stranger = Bed::leaf_of(
            &stranger_ca,
            "prod",
            CLUSTER,
            NodeId::from_bytes(CP023_NODE).unwrap(),
            "plugin-worker",
            Some("cp-023"),
        );
        let bearer = session_presenting(addr, b.pin(), Arc::clone(&stranger)).await;
        let (status, _, _) = parse(
            &ask(
                addr,
                b.pin(),
                Some(Arc::clone(&stranger)),
                &get("/v1/health", &bearer),
            )
            .await,
        );
        assert_eq!(status, 200, "a session route");
        for token in [None, Some(bearer.as_str())] {
            let resp = ask(
                addr,
                b.pin(),
                Some(Arc::clone(&stranger)),
                &post(b"", 100_000, token),
            )
            .await;
            assert_eq!(
                problem(&resp),
                (403, "ID_ROLE_MISMATCH".to_owned()),
                "{token:?}"
            );
        }
        assert!(rec.seen().is_empty());
        let resp = ask(addr, b.pin(), Some(b.cp023()), &post(&opaque(10), 10, None)).await;
        assert_eq!(parse(&resp).0, 200);
    });
}

/// S4.17: the feed from a real `nv-stx-verifier serve` opens the relay.
mod e2e;
