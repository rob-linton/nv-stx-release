//! S4.14 the KMS hop: the field gate's deny and allow cases (R1 (2), (4); R1b (3), (4)), and the relay client against
//! a stub `agent.mgmt` relay over real TLS 1.3 (R1b (1), (2), (5), (6)): byte equality both ways on the allow, the wrong
//! card refused by the pin, no leaf refused before any handshake.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::{Ipv4Addr, TcpListener};
use std::sync::Mutex;
use std::thread;

use nv_stx_identity::cert::{IssueTime, MgmtSan, issue_mgmt_chain};
use nv_stx_identity::keystore::FileKeyStore;
use nv_stx_identity::node::{MK_KEY_NAME, activate};
use nv_stx_identity::tls::mgmt::{mgmt_certified_key, mgmt_crypto_provider};
use nv_stx_kms_proto::admin::{GetKeyBody, KEY_QUERY_LIST, KeySummary, ListKeysAnswer, STATUS_OK};
use nv_stx_mgmt_api::dispatch::ScopeRef;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::UnixTime;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

use super::*;

const TENANT: [u8; 16] = [0x0E; 16];
const NS: [u8; 16] = [0x2A; 16];
const ASSERTION: &[u8] = b"\x84opaque-cose-sign1";

fn op_body() -> Vec<u8> {
    GetKeyBody {
        key_id: Vec::new(),
        after_version: 0,
        sub_op: KEY_QUERY_LIST,
    }
    .encode_body()
    .unwrap()
    .to_vec()
}

fn hop(op: u32) -> KmsAdminHop {
    KmsAdminHop {
        kms_op: op,
        op_body: op_body(),
        authorization_assertion: ASSERTION.to_vec(),
    }
}

const CLUSTER: [u8; 16] = [0x09; 16];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

fn request(operation: &str, kms_admin: Option<KmsAdminHop>) -> DispatchRequest {
    DispatchRequest {
        request_id: vec![0x31; 16],
        operation: operation.to_owned(),
        authority: Some(cluster()),
        principal: Some(dispatch::PrincipalContext {
            principal_id: vec![0xA1; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: TENANT.to_vec(),
            credential_id: vec![0x28; 16],
            credential_generation: 3,
            authority: Some(cluster()),
        }),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: TENANT.to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: NS.to_vec(),
            },
        ],
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        principal_state_generation: 3,
        kms_admin,
        ..DispatchRequest::default()
    }
}

/// R1 (2) / R1b (3), (4): DENY a hop on a non-key route, a key route without one, another op, an oversized or empty
/// body or assertion; ALLOW the key route with its own op within bounds, and a non-key route with none.
#[test]
fn s414_the_field_gate_refuses_every_hop_out_of_place() {
    let code = |r: &DispatchRequest| gate(r).err();
    assert_eq!(
        code(&request(
            crate::security_profile::OPERATION,
            Some(hop(kms::OP_GET_KEY))
        )),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
    assert_eq!(
        code(&request(KEYS_LIST_OPERATION, None)),
        Some(auz::AUZ_DENIED)
    );
    assert_eq!(
        code(&request(
            KEYS_LIST_OPERATION,
            Some(hop(kms::OP_KEY_DESTRUCTION))
        )),
        Some(auz::AUZ_DENIED)
    );
    let mut big = hop(kms::OP_GET_KEY);
    big.op_body = vec![0; MAX_OP_BODY + 1];
    assert_eq!(
        code(&request(KEYS_LIST_OPERATION, Some(big))),
        Some(err::ERR_LIMIT_EXCEEDED)
    );
    let mut big = hop(kms::OP_GET_KEY);
    big.authorization_assertion = vec![0; MAX_ASSERTION + 1];
    assert_eq!(
        code(&request(KEYS_LIST_OPERATION, Some(big))),
        Some(err::ERR_LIMIT_EXCEEDED)
    );
    let mut empty = hop(kms::OP_GET_KEY);
    empty.authorization_assertion.clear();
    assert_eq!(
        code(&request(KEYS_LIST_OPERATION, Some(empty))),
        Some(err::ERR_LIMIT_EXCEEDED)
    );
    // ALLOW
    assert!(matches!(
        gate(&request(KEYS_LIST_OPERATION, Some(hop(kms::OP_GET_KEY)))),
        Ok(Some(_))
    ));
    assert!(matches!(
        gate(&request(crate::security_profile::OPERATION, None)),
        Ok(None)
    ));
    // the bounds are SEAM-22's, held equal to the dispatch crate's copies
    assert_eq!(
        (MAX_OP_BODY, MAX_ASSERTION),
        (dispatch::MAX_KMS_OP_BODY, dispatch::MAX_KMS_ASSERTION)
    );
    // Debug never shows the assertion
    assert!(!format!("{:?}", hop(kms::OP_GET_KEY)).contains("opaque"));
}

/// The key item route has its own gate row, op 0x0228: ALLOW the hop with that op; DENY it without a hop or with
/// any other op.
#[test]
fn s414_the_field_gate_takes_the_key_get_route_with_its_op_only() {
    assert_eq!(key_op_of(KEYS_GET_OPERATION), Some(kms::OP_GET_KEY));
    assert!(matches!(
        gate(&request(KEYS_GET_OPERATION, Some(hop(kms::OP_GET_KEY)))),
        Ok(Some(h)) if h.kms_op == 0x0228
    ));
    assert_eq!(
        gate(&request(KEYS_GET_OPERATION, None)).err(),
        Some(auz::AUZ_DENIED)
    );
    for op in [
        kms::OP_ROTATE_KEY,
        kms::OP_REVOKE_KEY,
        kms::OP_KEY_DESTRUCTION,
        kms::OP_REGISTER_SECURITY_DOMAIN,
    ] {
        assert_eq!(
            gate(&request(KEYS_GET_OPERATION, Some(hop(op)))).err(),
            Some(auz::AUZ_DENIED),
            "{op:#06x}"
        );
    }
}

fn keyed(operation: &str, op: u32, key: &[u8; 8]) -> DispatchRequest {
    let mut r = request(operation, Some(hop(op)));
    r.idempotency = Some(dispatch::IdempotencyBinding {
        key_fingerprint: key.to_vec(),
        binding_digest: vec![0x5b; 32],
        actor_key_digest: vec![0x5c; 32],
    });
    r
}

/// (S4.14 PR B) The rotation and revocation routes have their own gate rows: ALLOW each with its own op (0x0220,
/// 0x0222); DENY each without a hop or with any other op, the read's 0x0228 included.
#[test]
fn s414_the_field_gate_takes_rotate_and_revoke_with_their_ops_only() {
    for (operation, own) in [
        (KEYS_ROTATE_OPERATION, kms::OP_ROTATE_KEY),
        (KEYS_REVOKE_OPERATION, kms::OP_REVOKE_KEY),
    ] {
        assert_eq!(key_op_of(operation), Some(own));
        assert!(matches!(
            gate(&request(operation, Some(hop(own)))),
            Ok(Some(h)) if h.kms_op == own
        ));
        assert_eq!(gate(&request(operation, None)).err(), Some(auz::AUZ_DENIED));
        for op in [
            kms::OP_GET_KEY,
            kms::OP_ROTATE_KEY,
            kms::OP_REVOKE_KEY,
            kms::OP_KEY_DESTRUCTION,
        ] {
            if op != own {
                assert_eq!(
                    gate(&request(operation, Some(hop(op)))).err(),
                    Some(auz::AUZ_DENIED),
                    "{operation} {op:#06x}"
                );
            }
        }
    }
}

/// (S4.14 PR B) A keyed key route's KMS request ID is the principal's Idempotency-Key on that route: the same for a
/// retry, another for another key, route or principal, and none without a binding (the route then posts nothing:
/// `ERR_MALFORMED_MESSAGE`).
#[test]
fn s414_a_keyed_route_names_its_kms_request_by_the_idempotency_key() {
    let a = kms_request_id(&keyed(KEYS_ROTATE_OPERATION, kms::OP_ROTATE_KEY, &[1; 8])).unwrap();
    assert_eq!(a.len(), 16);
    assert_eq!(
        kms_request_id(&keyed(KEYS_ROTATE_OPERATION, kms::OP_ROTATE_KEY, &[1; 8])),
        Some(a.clone())
    );
    assert_ne!(
        kms_request_id(&keyed(KEYS_ROTATE_OPERATION, kms::OP_ROTATE_KEY, &[2; 8])),
        Some(a.clone())
    );
    assert_ne!(
        kms_request_id(&keyed(KEYS_REVOKE_OPERATION, kms::OP_REVOKE_KEY, &[1; 8])),
        Some(a.clone())
    );
    let mut other = keyed(KEYS_ROTATE_OPERATION, kms::OP_ROTATE_KEY, &[1; 8]);
    other.principal.as_mut().unwrap().principal_id = vec![0xA2; 16];
    assert_ne!(kms_request_id(&other), Some(a));
    let unbound = request(KEYS_ROTATE_OPERATION, Some(hop(kms::OP_ROTATE_KEY)));
    assert_eq!(kms_request_id(&unbound), None);
    let relay = MtlsRelay::new(None, None);
    let resp = route(unbound, &relay);
    let want = nv_stx_errors::map::problem::http_status_for(
        nv_stx_errors::registry::lookup(err::ERR_MALFORMED_MESSAGE).unwrap(),
    );
    assert_eq!(
        resp.status,
        u32::from(want),
        "a keyed route without its binding posts nothing"
    );
}

/// The gate runs on the provider's route path: a hop on the security-profile route is refused before its handler
/// (nothing forwarded), through `provider::route`.
#[test]
fn s414_the_provider_route_refuses_a_hop_on_another_route() {
    struct NoForward;
    impl crate::security_profile::MetadataForward for NoForward {
        fn forward(&self, _: &DispatchRequest) -> crate::security_profile::Forwarded {
            panic!("nothing is forwarded for a refused hop")
        }
    }
    let r = request(
        crate::security_profile::OPERATION,
        Some(hop(kms::OP_GET_KEY)),
    );
    struct Unreached;
    impl KmsRelay for Unreached {
        fn post(&self, _: &[u8], _: Duration) -> Result<Vec<u8>, PostFailure> {
            panic!("nothing is posted for a refused hop")
        }
    }
    let out = crate::provider::route_with(
        0,
        dispatch::METHOD_ROUTE,
        &prost::Message::encode_to_vec(&r),
        &NoForward,
        &Unreached,
    )
    .unwrap();
    let resp = dispatch::decode_response(&out).unwrap();
    assert!(resp.status >= 400, "refused: {}", resp.status);
    // and a key route without its hop: refused, nothing posted
    let out = crate::provider::route_with(
        0,
        dispatch::METHOD_ROUTE,
        &prost::Message::encode_to_vec(&request(KEYS_LIST_OPERATION, None)),
        &NoForward,
        &Unreached,
    )
    .unwrap();
    assert_eq!(dispatch::decode_response(&out).unwrap().status, 403);
}

// ---- the stub relay ------------------------------------------------------------------------------------------------

/// A test card: an activated `MK` and its `mgmt` chain for 127.0.0.1.
struct Card {
    _dir: tempdir::Dir,
    certified: Arc<CertifiedKey>,
    endpoint_pin: (NodeId, NodeFingerprint),
}

mod tempdir {
    pub(super) struct Dir(pub(super) std::path::PathBuf);
    impl Dir {
        pub(super) fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!(
                "nvstx-cp023-s414-{}-{tag}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&d);
            Self(d)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn now_s() -> u64 {
    UnixTime::now().as_secs()
}

fn card(tag: &str) -> Card {
    let dir = tempdir::Dir::new(tag);
    let store = Arc::new(FileKeyStore::create(&dir.0).unwrap());
    let id = activate(store.as_ref()).unwrap();
    let node_id = NodeId::from_bytes(id.node_id).unwrap();
    let chain = issue_mgmt_chain(
        store.as_ref(),
        MK_KEY_NAME,
        "mtk-1",
        &node_id,
        &[MgmtSan::Ip(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))],
        IssueTime(now_s()),
    )
    .unwrap();
    let certified = mgmt_certified_key(chain.chain, store, &chain.mtk_name).unwrap();
    Card {
        _dir: dir,
        certified: Arc::new(certified),
        endpoint_pin: (node_id, id.fingerprint),
    }
}

/// CP-023's own client leaf: a key in its own store under [`CLIENT_KEY_NAME`], with a certificate over it. The test
/// PKI is the product issuer (`issue_mgmt_chain` on a scratch store; its fresh leaf key is then moved under the client
/// key's name), since `bed-test-pki` is not open to this crate (INV-WS-40); the stub relay records the leaf and checks
/// the handshake signature with it, which is all R1b (2) asks of the client half.
fn client_leaf(tag: &str) -> (tempdir::Dir, ClientLeaf, Vec<u8>) {
    let dir = tempdir::Dir::new(tag);
    let store = FileKeyStore::create(&dir.0).unwrap();
    let id = activate(&store).unwrap();
    let node_id = NodeId::from_bytes(id.node_id).unwrap();
    let chain = issue_mgmt_chain(
        &store,
        MK_KEY_NAME,
        "mtk-1",
        &node_id,
        &[MgmtSan::Ip(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))],
        IssueTime(now_s()),
    )
    .unwrap();
    store.replace(&chain.mtk_name, CLIENT_KEY_NAME).unwrap();
    let leaf = chain.chain[0].to_vec();
    (
        dir,
        ClientLeaf::new(vec![CertificateDer::from(leaf.clone())], Arc::new(store)),
        leaf,
    )
}

/// Records the client leaf it was shown; the handshake signature is still verified.
#[derive(Debug)]
struct Recorder {
    seen: Mutex<Option<Vec<u8>>>,
    algs: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for Recorder {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        *self.seen.lock().unwrap() = Some(end_entity.to_vec());
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 only".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// What the stub relay saw: the request path, its body and the client leaf.
#[derive(Debug, Default)]
struct Seen {
    path: String,
    body: Vec<u8>,
    leaf: Option<Vec<u8>>,
}

/// A one-request `agent.mgmt` stand-in presenting `card`'s chain, answering `answer` with 200; what it saw comes back
/// from the join handle.
fn stub_relay(card: &Card, answer: Vec<u8>) -> (SocketAddr, thread::JoinHandle<Option<Seen>>) {
    let provider = Arc::new(mgmt_crypto_provider());
    let recorder = Arc::new(Recorder {
        seen: Mutex::new(None),
        algs: provider.signature_verification_algorithms,
    });
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::clone(&recorder) as Arc<dyn ClientCertVerifier>)
        .with_cert_resolver(Arc::new(Fixed(Arc::clone(&card.certified))));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let cfg = Arc::new(cfg);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (tcp, _) = listener.accept().ok()?;
        tcp.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let conn = rustls::ServerConnection::new(cfg).ok()?;
        let mut s = rustls::StreamOwned::new(conn, tcp);
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        let total = loop {
            let n = s.read(&mut buf).ok()?;
            if n == 0 {
                return None;
            }
            got.extend_from_slice(&buf[..n]);
            if let Some(t) = complete(&got) {
                break t;
            }
        };
        let end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8(got[..end].to_vec()).unwrap();
        let path = head.split(' ').nth(1).unwrap().to_owned();
        let body = got[end + 4..total].to_vec();
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            answer.len()
        );
        s.write_all(reply.as_bytes()).ok()?;
        s.write_all(&answer).ok()?;
        s.conn.send_close_notify();
        let _ = s.flush();
        Some(Seen {
            path,
            body,
            leaf: recorder.seen.lock().unwrap().clone(),
        })
    });
    (addr, h)
}

fn list_result() -> Vec<u8> {
    KmsAdminResult {
        status: STATUS_OK,
        body: ListKeysAnswer {
            keys: vec![KeySummary {
                key_id: vec![0x4B; 16],
                current_active: 2,
                next_version: 3,
            }],
            more: false,
        }
        .encode_body()
        .unwrap()
        .to_vec(),
        approval_id: Vec::new(),
        audit_index: 9,
        detail: String::new(),
    }
    .encode_body()
    .unwrap()
    .to_vec()
}

fn endpoint(addr: SocketAddr, pin: (NodeId, NodeFingerprint)) -> KmsEndpoint {
    KmsEndpoint {
        address: addr,
        node_id: pin.0,
        fingerprint: pin.1,
    }
}

/// R1b (6) ALLOW: keys list end to end through the stub relay. The relay receives exactly the `KmsAdminRequest` the
/// hop describes (the op, the op body and the assertion byte for byte, the path's namespace, the dispatch's request
/// ID), at the constant path, from CP-023's own leaf; the dispatch answers the relay's `KmsAdminResult` byte for byte.
#[test]
fn s414_keys_list_through_the_stub_relay_is_byte_equal_both_ways() {
    let c = card("allow");
    let answer = list_result();
    let (addr, h) = stub_relay(&c, answer.clone());
    let (_d, leaf, leaf_der) = client_leaf("allow-leaf");
    let relay = MtlsRelay::new(Some(endpoint(addr, c.endpoint_pin)), Some(leaf));
    let resp = route(
        request(KEYS_LIST_OPERATION, Some(hop(kms::OP_GET_KEY))),
        &relay,
    );
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, answer, "the KmsAdminResult comes back unchanged");
    let seen = h.join().unwrap().expect("the stub relay was reached");
    assert_eq!(seen.path, ADMIN_REQUESTS_PATH);
    assert_eq!(seen.leaf.as_deref(), Some(leaf_der.as_slice()));
    let sent = KmsAdminRequest::decode_body(&seen.body).unwrap();
    assert_eq!(sent.authorization_assertion, ASSERTION);
    assert_eq!(sent.op_body, op_body());
    assert_eq!(sent.op, kms::OP_GET_KEY);
    assert_eq!(sent.request_id, vec![0x31; 16]);
    assert_eq!(
        sent.scope,
        Some(KmsAdminRequest::namespace_scope(&NamespaceScope {
            tenant: TenantId::from_bytes(TENANT).unwrap(),
            namespace: NamespaceId::from_bytes(NS).unwrap(),
        }))
    );
    // the relay's bytes are exactly the request CP-023 encodes for this hop
    let mut expected = request(KEYS_LIST_OPERATION, Some(hop(kms::OP_GET_KEY)));
    let h = expected.kms_admin.take().unwrap();
    let exp = KmsAdminRequest {
        admin_version: kms::ADMIN_VERSION,
        request_id: expected.request_id.clone(),
        principal: principal_of(&expected),
        authorization_assertion: h.authorization_assertion,
        scope: namespace_of(&expected).map(|s| KmsAdminRequest::namespace_scope(&s)),
        op: h.kms_op,
        op_body: h.op_body,
        approval_id: Vec::new(),
        trace_context: Vec::new(),
    };
    assert_eq!(seen.body, exp.encode_body().unwrap().to_vec());
}

/// R1b (6) DENY: a server that is not the KMS card's agent (another card's mgmt chain) is refused by the pin; the
/// route answers 503 and the stub sees no request.
#[test]
fn s414_a_server_that_is_not_the_kms_card_agent_is_refused() {
    let kms_card = card("pinned");
    let impostor = card("impostor");
    let (addr, h) = stub_relay(&impostor, list_result());
    let (_d, leaf, _) = client_leaf("pin-leaf");
    let relay = MtlsRelay::new(Some(endpoint(addr, kms_card.endpoint_pin)), Some(leaf));
    let resp = route(
        request(KEYS_LIST_OPERATION, Some(hop(kms::OP_GET_KEY))),
        &relay,
    );
    assert_eq!(resp.status, 503);
    assert!(
        h.join().unwrap().is_none(),
        "no request reached the impostor"
    );
    // the failure is the server identity, not a transport error
    let impostor2 = card("impostor2");
    let (addr, _h) = stub_relay(&impostor2, list_result());
    let (_d, leaf, _) = client_leaf("pin-leaf2");
    let relay = MtlsRelay::new(Some(endpoint(addr, kms_card.endpoint_pin)), Some(leaf));
    assert_eq!(
        relay.post(b"x", Duration::from_secs(5)),
        Err(PostFailure::ServerIdentity)
    );
}

/// R1b (2) DENY: no client leaf is 503 before any handshake (never anonymous TLS); no endpoint record likewise.
#[test]
fn s414_no_leaf_or_no_endpoint_posts_nothing() {
    let c = card("noleaf");
    let (addr, h) = stub_relay(&c, list_result());
    let relay = MtlsRelay::new(Some(endpoint(addr, c.endpoint_pin)), None);
    assert_eq!(
        relay.post(b"x", Duration::from_secs(1)),
        Err(PostFailure::NoLeaf)
    );
    let resp = route(
        request(KEYS_LIST_OPERATION, Some(hop(kms::OP_GET_KEY))),
        &relay,
    );
    assert_eq!(resp.status, 503);
    // wake the stub so its thread ends: nothing was sent to it by the client
    drop(TcpStream::connect(addr));
    assert!(h.join().unwrap().is_none());
    let (_d, leaf, _) = client_leaf("noendpoint");
    assert_eq!(
        MtlsRelay::new(None, Some(leaf)).post(b"x", Duration::from_secs(1)),
        Err(PostFailure::NoEndpoint)
    );
}

/// The endpoint record: every member required, nothing else accepted.
#[test]
fn s414_the_endpoint_record_reads_whole() {
    let c = card("record");
    let d = tempdir::Dir::new("record-file");
    std::fs::create_dir_all(&d.0).unwrap();
    let p = d.0.join("kms-endpoint.json");
    let (node, fp) = c.endpoint_pin;
    std::fs::write(
        &p,
        format!(
            r#"{{"node_id":"{}","mk_fingerprint":"{}","address":"127.0.0.1:7443"}}"#,
            node.to_text(),
            fp
        ),
    )
    .unwrap();
    set_mode(&p, 0o644);
    let e = KmsEndpoint::from_record(&p).unwrap();
    assert_eq!((e.node_id, e.fingerprint), (node, fp));
    std::fs::write(
        &p,
        format!(
            r#"{{"node_id":"{}","mk_fingerprint":"{}","address":"127.0.0.1:7443","path":"/x"}}"#,
            node.to_text(),
            fp
        ),
    )
    .unwrap();
    assert!(KmsEndpoint::from_record(&p).is_err());
}

fn set_mode(p: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// nv-stx6's SEAM-16 condition on #2748 (the endpoint record pins the KMS card): DENY a symlink, a group- or
/// other-writable file, another owner and a non-regular file; ALLOW the reader's own 0644 and 0600 file, and root's.
#[test]
fn s414_the_endpoint_record_is_trusted_only_as_a_private_regular_file() {
    let c = card("trust");
    let d = tempdir::Dir::new("record-trust");
    std::fs::create_dir_all(&d.0).unwrap();
    let p = d.0.join("kms-endpoint.json");
    let (node, fp) = c.endpoint_pin;
    std::fs::write(
        &p,
        format!(
            r#"{{"node_id":"{}","mk_fingerprint":"{}","address":"127.0.0.1:7443"}}"#,
            node.to_text(),
            fp
        ),
    )
    .unwrap();
    // ALLOW: the reader's own file, not group- or other-writable
    for mode in [0o644, 0o600, 0o400] {
        set_mode(&p, mode);
        assert!(KmsEndpoint::from_record(&p).is_ok(), "mode {mode:o}");
    }
    // DENY: group- or other-writable
    for mode in [0o664, 0o646, 0o666] {
        set_mode(&p, mode);
        assert_eq!(
            KmsEndpoint::from_record(&p),
            Err("group or other writable"),
            "mode {mode:o}"
        );
    }
    set_mode(&p, 0o644);
    // DENY: a symlink to the very same good record is never followed
    let link = d.0.join("link.json");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert_eq!(KmsEndpoint::from_record(&link), Err("unreadable"));
    // DENY: a directory
    assert!(KmsEndpoint::from_record(&d.0).is_err());
    // the pure rule: another owner is refused, root and the reader's own uid are trusted
    assert_eq!(super::record_trusted(4242, 0o100_644, 1000), Err("owner"));
    assert_eq!(super::record_trusted(0, 0o100_644, 1000), Ok(()));
    assert_eq!(super::record_trusted(1000, 0o100_600, 1000), Ok(()));
    assert_eq!(
        super::record_trusted(1000, 0o040_755, 1000),
        Err("not a regular file")
    );
}

/// (S4.10b2-1b) A relay double: counts posts and keeps their bodies; answers `answer`.
struct CountingRelay {
    posts: Mutex<Vec<Vec<u8>>>,
    answer: Vec<u8>,
}

impl KmsRelay for CountingRelay {
    fn post(&self, body: &[u8], _: Duration) -> Result<Vec<u8>, PostFailure> {
        self.posts.lock().unwrap().push(body.to_vec());
        Ok(self.answer.clone())
    }
}

fn kms_result(status: u32, audit_index: u64) -> Vec<u8> {
    KmsAdminResult {
        status,
        body: Vec::new(),
        approval_id: Vec::new(),
        audit_index,
        detail: if status == STATUS_OK {
            String::new()
        } else {
            "KMS_SEALED".into()
        },
    }
    .encode_body()
    .unwrap()
    .to_vec()
}

/// (S4.10b2-1b) A metadata-forward double: records each inner request; answers the check with `check` and the record
/// with `record`.
struct Scripted {
    seen: Mutex<Vec<DispatchRequest>>,
    check: (u32, Vec<u8>),
    record: (u32, Vec<u8>),
}

impl crate::security_profile::MetadataForward for Scripted {
    fn forward(&self, inner: &DispatchRequest) -> crate::security_profile::Forwarded {
        self.seen.lock().unwrap().push(inner.clone());
        let (status, body) = if inner.operation == SDR_CHECK_OPERATION {
            self.check.clone()
        } else {
            self.record.clone()
        };
        crate::security_profile::Forwarded::Answered(DispatchResponse {
            status,
            body,
            etag_revision: None,
            audit_ref: Vec::new(),
        })
    }
}

fn register() -> DispatchRequest {
    keyed(
        KEYS_SECURITY_DOMAINS_REGISTER_OPERATION,
        kms::OP_REGISTER_SECURITY_DOMAIN,
        &[0x4b; 8],
    )
}

fn scripted(check: u32, record: u32) -> Scripted {
    Scripted {
        seen: Mutex::new(Vec::new()),
        check: (check, b"{\"changed\":false}".to_vec()),
        record: (record, b"{\"changed\":false}".to_vec()),
    }
}

/// (nv-stx3's SEAM-17 ruling Q5 (b), condition 1; condition 2) DENY-before-KMS: a check answering 409 (a different
/// record), or 200 (an identical record, or the same key's first answer), is final: the KMS is never asked and nothing
/// is recorded. The check carries the open dispatch's fields 4, 9 and 14 and request ID byte for byte, and the forward
/// body names the op body and assertion with no KMS audit index.
#[test]
fn s410b2_1b_a_conflict_or_identical_check_answers_before_the_kms_is_asked() {
    for status in [409, 200] {
        let relay = CountingRelay {
            posts: Mutex::new(Vec::new()),
            answer: kms_result(STATUS_OK, 9),
        };
        let fwd = scripted(status, 200);
        let rq = register();
        let r = route_forwarded(rq.clone(), &relay, &fwd);
        assert_eq!(r.status, status);
        assert!(
            relay.posts.lock().unwrap().is_empty(),
            "the KMS is never asked"
        );
        let seen = fwd.seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "the check only");
        let c = &seen[0];
        assert_eq!(c.operation, SDR_CHECK_OPERATION);
        assert_eq!(
            (
                &c.principal,
                &c.idempotency,
                c.principal_state_generation,
                &c.request_id
            ),
            (
                &rq.principal,
                &rq.idempotency,
                rq.principal_state_generation,
                &rq.request_id
            )
        );
        assert!(
            c.kms_admin.is_none(),
            "a nested request never carries field 15"
        );
        let f = nv_stx_metadata::records::security_domain_registration::decode_forward(&c.body)
            .unwrap();
        assert_eq!(
            (f.op_body, f.assertion, f.kms_audit_index),
            (op_body(), ASSERTION.to_vec(), 0)
        );
    }
}

/// ALLOW: an absent record (204) posts once under the key's request ID, then forwards the record once with the KMS
/// audit index and answers storage's 200. DENY: a KMS refusal is answered unchanged and nothing is recorded.
#[test]
fn s410b2_1b_status_ok_records_once_and_a_kms_refusal_records_nothing() {
    let relay = CountingRelay {
        posts: Mutex::new(Vec::new()),
        answer: kms_result(STATUS_OK, 41),
    };
    let fwd = scripted(204, 200);
    let r = route_forwarded(register(), &relay, &fwd);
    assert_eq!(r.status, 200);
    let posts = relay.posts.lock().unwrap();
    assert_eq!(posts.len(), 1);
    let sent = KmsAdminRequest::decode_body(&posts[0]).unwrap();
    assert_eq!(sent.op, kms::OP_REGISTER_SECURITY_DOMAIN);
    assert_eq!(Some(sent.request_id), kms_request_id(&register()));
    let seen = fwd.seen.lock().unwrap();
    assert_eq!(
        seen.iter()
            .map(|s| s.operation.as_str())
            .collect::<Vec<_>>(),
        [SDR_CHECK_OPERATION, SDR_RECORD_OPERATION]
    );
    let f = nv_stx_metadata::records::security_domain_registration::decode_forward(&seen[1].body)
        .unwrap();
    assert_eq!((f.assertion, f.kms_audit_index), (ASSERTION.to_vec(), 41));
    let refusing = CountingRelay {
        posts: Mutex::new(Vec::new()),
        answer: kms_result(kms::STATUS_REFUSED, 0),
    };
    let fwd = scripted(204, 200);
    let r = route_forwarded(register(), &refusing, &fwd);
    assert_eq!(r.status, 200, "the KMS's refusal, unchanged");
    assert_eq!(
        KmsAdminResult::decode_body(&r.body).unwrap().status,
        kms::STATUS_REFUSED
    );
    assert_eq!(
        fwd.seen.lock().unwrap().len(),
        1,
        "the check only: nothing recorded"
    );
}

/// (nv-stx3's failure order) KMS ok then the record write fails: the route answers the MD error; the retry with the
/// same key posts the SAME KMS request ID (the KMS replays 0x0201 from RequestDedup) and records.
#[test]
fn s410b2_1b_an_md_failure_after_the_kms_is_answered_and_the_retry_replays_0x0201() {
    let relay = CountingRelay {
        posts: Mutex::new(Vec::new()),
        answer: kms_result(STATUS_OK, 41),
    };
    let failing = Scripted {
        seen: Mutex::new(Vec::new()),
        check: (204, Vec::new()),
        record: (503, b"{\"code\":\"dependency_unavailable\"}".to_vec()),
    };
    assert_eq!(route_forwarded(register(), &relay, &failing).status, 503);
    let fwd = scripted(204, 200);
    assert_eq!(route_forwarded(register(), &relay, &fwd).status, 200);
    let posts = relay.posts.lock().unwrap();
    assert_eq!(posts.len(), 2);
    let ids: Vec<_> = posts
        .iter()
        .map(|p| KmsAdminRequest::decode_body(p).unwrap().request_id)
        .collect();
    assert_eq!(
        ids[0], ids[1],
        "the same KMS request: RequestDedup replays it"
    );
}
