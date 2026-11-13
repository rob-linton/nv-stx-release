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

use nv_stx_identity::cert::bed_pki::{BedCa, LeafUsage as BedUsage};
use nv_stx_identity::cert::pem_certificates;
use nv_stx_identity::tls::mgmt::{MgmtPin, mgmt_client_config};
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

    fn trust(&self) -> ServiceClientTrust {
        ServiceClientTrust::new(
            vec![CertificateDer::from(self.ca.cert_der().to_vec())],
            ClusterId::from_bytes(CLUSTER).unwrap(),
        )
        .unwrap()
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

/// A relay with this bed's trust over `scc`.
fn relay_over(b: &Bed, scc: Arc<dyn KmsScc>) -> Option<Arc<KmsRelay>> {
    Some(Arc::new(KmsRelay::new(Some(b.trust()), scc)))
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
/// another CA) get no answer at all: the handshake refuses them. Nothing reaches the SCC. PRESERVE: CP-023's leaf on
/// the same listener still relays.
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
            let resp = ask(addr, b.pin(), Some(cert), &post(&opaque(10), 10, None)).await;
            assert!(!resp.starts_with(b"HTTP/"), "{who}: answered");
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
