//! `lb.readiness` (S5.8 slice 4): the authn ALLOW and DENY halves over real TLS 1.3 handshakes against the listener's
//! own accept loop, the frontend verifier's rule one input at a time, the empty node, the drain, another pool and a
//! bad request, and the 200 body against `schemas/config/net-readiness.v1.schema.json`. Slice 7: the source allowlist's
//! ALLOW and DENY over the same listener, the mapped-address match and the refusal fold. Slice 8: the stop's drain
//! window over the listener with its evaluation loop (404 at once, held for a prober not yet told, for an open `lb.s3`
//! connection, never past the bound, ended by a second signal) and the probe-source table.
//!
//! The PKI: a signed trust bundle (the product tests' `World`: its root and admission member) whose `svc`, `kms` and
//! `frontend` planes each hold one CA made here, so a leaf can differ from the ALLOW leaf by one input (its plane, its
//! EKU, its role, its qualifier (slice 6: this lb's ingress group), its domain, its validity).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::Arc;

use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::trust::{Capability, Plane, VerifiedTrustBundle, verify_trust_bundle};
use nv_stx_net::haproxy::Token;
use nv_stx_net::readiness::{ReadinessState, ReasonCode, route};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{ClusterId, IngressGroupId, NodeId};
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde_json::Value;
use tokio::io::AsyncReadExt as _;

use super::verify::{FrontendProbeVerifier, judge};
use super::*;
use crate::admission::product_tests::{NOW_MS, World};

const CLUSTER: [u8; 16] = [0x5C; 16];
const POOL: &str = "p_5be0c1";
/// This lb's ingress group (S5.8 slice 6: `[readiness] ingress_group`).
const IG: &str = "ig_0123456789abcdefghjkmnpqrs";
/// The ALLOW leaf's role: `frontend` qualified with [`IG`].
const FRONTEND_OWN_IG: &str = "frontend/q/ig_0123456789abcdefghjkmnpqrs";
/// Another ingress group, a canonical `ig_` ID.
const FRONTEND_OTHER_IG: &str = "frontend/q/ig_7zzzzzzzzzzzzzzzzzzzzzzzzz";

fn ig() -> IngressGroupId {
    IngressGroupId::parse_text(IG).unwrap()
}

/// A CA made here (self-signed: a plane anchor needs no chain to the root).
struct Ca {
    key: KeyPair,
    params: CertificateParams,
    der: Vec<u8>,
}

fn ca(cn: &str) -> Ca {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let der = params.self_signed(&key).unwrap().der().to_vec();
    Ca { key, params, der }
}

/// What a leaf differs by.
struct LeafSpec<'a> {
    domain: &'a str,
    role: &'a str,
    ekus: Vec<ExtendedKeyUsagePurpose>,
    not_after: Option<(i32, u8, u8)>,
}

fn frontend<'a>() -> LeafSpec<'a> {
    LeafSpec {
        domain: "prod",
        role: FRONTEND_OWN_IG,
        ekus: vec![ExtendedKeyUsagePurpose::ClientAuth],
        not_after: None,
    }
}

/// A P-256 leaf from `ca`, its SAN URI 1 `nvstx://<domain>/<cluster>/node/<node>/role/<role>`.
fn leaf(ca: &Ca, s: &LeafSpec<'_>) -> (Vec<u8>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cluster = ClusterId::from_bytes(CLUSTER).unwrap().to_text();
    let node = NodeId::from_bytes([0x7F; 16]).unwrap().to_text();
    let uri = format!("nvstx://{}/{cluster}/node/{node}/role/{}", s.domain, s.role);
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "probe");
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = s.ekus.clone();
    p.subject_alt_names = vec![SanType::URI(Ia5String::try_from(uri).unwrap())];
    if let Some((y, m, d)) = s.not_after {
        p.not_before = rcgen::date_time_ymd(2020, 1, 1);
        p.not_after = rcgen::date_time_ymd(y, m, d);
    }
    let issuer = Issuer::from_params(&ca.params, &ca.key);
    let der = p.signed_by(&key, &issuer).unwrap().der().to_vec();
    let pk = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (der, pk)
}

/// The world: the bundle with one CA per plane.
struct Pki {
    _world: World,
    bundle: VerifiedTrustBundle,
    svc: Ca,
    kms: Ca,
    frontend: Ca,
}

fn pki(tag: &str) -> Pki {
    let world = World::new(tag);
    let (svc, kms, frontend) = (ca("svc CA"), ca("kms CA"), ca("frontend CA"));
    let mut content = world.content();
    content.planes = vec![
        (Plane::Svc, vec![svc.der.clone()]),
        (Plane::Kms, vec![kms.der.clone()]),
        (Plane::Frontend, vec![frontend.der.clone()]),
    ];
    let bytes = world.root.sign_bundle(&content).unwrap();
    let bundle = verify_trust_bundle(&bytes, &world.root.pin().unwrap()).unwrap();
    Pki {
        _world: world,
        bundle,
        svc,
        kms,
        frontend,
    }
}

fn now() -> UnixTime {
    UnixTime::since_unix_epoch(core::time::Duration::from_millis(NOW_MS))
}

fn at_now() -> Option<(u64, UnixTime)> {
    Some((NOW_MS, now()))
}

fn frontend_anchors(p: &Pki) -> Vec<CertificateDer<'static>> {
    p.bundle
        .plane_anchor_certs(Plane::Frontend)
        .into_iter()
        .map(CertificateDer::from)
        .collect()
}

fn signing_key(k: &PrivateKeyDer<'static>) -> Arc<dyn rustls::sign::SigningKey> {
    rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(k.clone_key())
        .unwrap()
}

/// The lb's server leaf (an svc leaf, serverAuth) for the acceptor.
fn server_leaf(p: &Pki) -> Arc<CertifiedKey> {
    let (der, key) = leaf(
        &p.svc,
        &LeafSpec {
            domain: "prod",
            role: "lb",
            ekus: vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
            not_after: None,
        },
    );
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(der)],
        signing_key(&key),
    ))
}

/// Signals with a decision that never expires (the server leaf is not used in process).
fn live() -> Arc<Signals> {
    let signals = Arc::new(Signals::default());
    let key = signing_key(&leaf(&ca("x"), &frontend()).1);
    signals.adopt(u64::MAX, Arc::new(CertifiedKey::new(Vec::new(), key)));
    signals
}

fn inputs(signals: Arc<Signals>, endpoints: usize) -> LbInputs {
    LbInputs {
        s3: true,
        endpoints,
        service_generation: InstanceGeneration::new(42).unwrap(),
        clock: at_now,
        signals,
    }
}

fn evaluator() -> Evaluator {
    Evaluator::new(
        Token::new("m_a1").unwrap(),
        Token::new(POOL).unwrap(),
        ConfigGeneration::new(17).unwrap(),
        InstanceGeneration::new(1).unwrap(),
    )
}

/// A listener on loopback with a risen cache, taking TCP from loopback, serving until the test ends; its address.
async fn listening(p: &Pki) -> SocketAddr {
    listening_from(p, &["127.0.0.1"]).await
}

/// [`listening`] with `allowed` as `[readiness] allowed_sources`.
async fn listening_from(p: &Pki, allowed: &[&str]) -> SocketAddr {
    let allowed: Vec<IpNet> = allowed
        .iter()
        .map(|s| crate::config::source_net(s).unwrap())
        .collect();
    let signals = Arc::new(Signals::default());
    signals.adopt(u64::MAX, server_leaf(p));
    let verifier = FrontendProbeVerifier::new(&p.bundle, "prod", ig()).unwrap();
    let acceptor = acceptor(Arc::clone(&signals), Arc::new(verifier)).unwrap();
    let signals_run = Arc::clone(&signals);
    let inputs = inputs(signals, 1);
    let mut ev = evaluator();
    for _ in 0..nv_stx_net::readiness::RISE_AFTER {
        ev.evaluate(&inputs, NOW_MS);
    }
    let (tx, rx) = cache(&mut ev, &inputs);
    assert_eq!(tx.borrow().state, ReadinessState::Ready);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _keep = tx;
        run(
            listener,
            acceptor,
            Limits::probe(),
            allowed,
            rx,
            signals_run,
        )
        .await
    });
    addr
}

/// Accepts any server certificate: these tests judge the lb's client verifier, not the probe's.
#[derive(Debug)]
struct AnyServer;

impl rustls::client::danger::ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A probe with `client` (a chain and key, or none) and ALPN `http/1.1`: the bytes the lb answered, or the error.
async fn probe(
    addr: SocketAddr,
    client: Option<(Vec<u8>, PrivateKeyDer<'static>)>,
    request: &str,
) -> std::io::Result<Vec<u8>> {
    let b = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyServer));
    let mut cfg = match client {
        Some((der, key)) => b
            .with_client_auth_cert(vec![CertificateDer::from(der)], key)
            .unwrap(),
        None => b.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("lb").unwrap(), tcp)
        .await?;
    tls.write_all(request.as_bytes()).await?;
    let mut out = Vec::new();
    tls.read_to_end(&mut out).await?;
    Ok(out)
}

const GET: &str = "GET /readiness/v1/pools/p_5be0c1 HTTP/1.1\r\nHost: readiness\r\n\r\n";

/// A DENY: the lb answered nothing (the handshake failed on the client's certificate).
fn refused(r: &std::io::Result<Vec<u8>>) -> bool {
    match r {
        Err(_) => true,
        Ok(b) => b.is_empty(),
    }
}

/// The status and JSON body of a response.
fn parse(resp: &[u8]) -> (u16, Value) {
    let text = std::str::from_utf8(resp).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head
        .strip_prefix("HTTP/1.1 ")
        .and_then(|s| s.get(..3))
        .unwrap()
        .parse()
        .unwrap();
    (status, serde_json::from_str(body).unwrap())
}

// ---- the schema, by a small structural validator over its own keywords ----

fn schema() -> Value {
    let p = format!(
        "{}/../../schemas/config/net-readiness.v1.schema.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// `^[a-z][a-z0-9_-]{0,31}$` and `^[1-9][0-9]{0,19}$`, the schema's two patterns, by hand.
fn pattern_ok(pattern: &str, s: &str) -> bool {
    let b = s.as_bytes();
    match pattern {
        "^[a-z][a-z0-9_-]{0,31}$" => {
            (1..=32).contains(&b.len())
                && b[0].is_ascii_lowercase()
                && b.iter().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-'
                })
        }
        "^[1-9][0-9]{0,19}$" => {
            (1..=20).contains(&b.len()) && b[0] != b'0' && b.iter().all(u8::is_ascii_digit)
        }
        other => panic!("extend the validator for {other}"),
    }
}

fn validate(root: &Value, s: &Value, v: &Value, path: &str) -> Result<(), String> {
    let s = match s.get("$ref").and_then(Value::as_str) {
        Some(r) => &root["$defs"][r.strip_prefix("#/$defs/").unwrap()],
        None => s,
    };
    if let Some(c) = s.get("const")
        && c != v
    {
        return Err(format!("{path}: const"));
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array)
        && !e.contains(v)
    {
        return Err(format!("{path}: enum"));
    }
    match s.get("type").and_then(Value::as_str) {
        Some("object") => {
            let o = v.as_object().ok_or(format!("{path}: not an object"))?;
            for r in s["required"].as_array().unwrap() {
                if !o.contains_key(r.as_str().unwrap()) {
                    return Err(format!("{path}: missing {r}"));
                }
            }
            let props = s["properties"].as_object().unwrap();
            for (k, x) in o {
                let sub = props.get(k).ok_or(format!("{path}: unknown {k}"))?;
                validate(root, sub, x, &format!("{path}.{k}"))?;
            }
        }
        Some("string") => {
            let t = v.as_str().ok_or(format!("{path}: not a string"))?;
            let len = u64::try_from(t.len()).unwrap();
            if s.get("minLength")
                .and_then(Value::as_u64)
                .is_some_and(|m| len < m)
                || s.get("maxLength")
                    .and_then(Value::as_u64)
                    .is_some_and(|m| len > m)
            {
                return Err(format!("{path}: length"));
            }
            if let Some(p) = s.get("pattern").and_then(Value::as_str)
                && !pattern_ok(p, t)
            {
                return Err(format!("{path}: pattern"));
            }
        }
        Some("integer") => {
            let n = v
                .as_u64()
                .ok_or(format!("{path}: not a non-negative integer"))?;
            if s.get("minimum")
                .and_then(Value::as_u64)
                .is_some_and(|m| n < m)
                || s.get("maximum")
                    .and_then(Value::as_u64)
                    .is_some_and(|m| n > m)
            {
                return Err(format!("{path}: range"));
            }
        }
        None => {}
        Some(other) => panic!("extend the validator for type {other}"),
    }
    Ok(())
}

fn schema_valid(v: &Value) -> Result<(), String> {
    let root = schema();
    validate(&root, &root, v, "$")
}

/// The validator is not vacuous: the committed fixture passes, and one changed member of it fails.
#[test]
fn the_schema_validator_reads_the_schema() {
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../schemas/config/fixtures/net-readiness/ready.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    schema_valid(&fixture).unwrap();
    for (k, bad) in [
        ("state", Value::from("up")),
        ("service_generation", Value::from(42)),
        ("config_generation", Value::from("017")),
        ("pool", Value::from("P_UPPER")),
        ("weight_pct", Value::from(0)),
        ("reason", Value::from("fine")),
        ("v", Value::from(2)),
    ] {
        let mut f = fixture.clone();
        f[k] = bad;
        assert!(schema_valid(&f).is_err(), "{k}");
    }
    let mut extra = fixture.clone();
    extra["tenant"] = Value::from("t");
    assert!(schema_valid(&extra).is_err());
}

// ---- ALLOW and DENY over the listener ----

/// ALLOW (SEAM-13 INV-ID-48): a frontend-plane `frontend/q/<this lb's ingress group>` certificate gets 200 and a
/// schema-valid body.
#[tokio::test]
async fn allow_a_frontend_plane_frontend_cert_gets_200() {
    let p = pki("rdy-allow");
    let addr = listening(&p).await;
    let resp = probe(addr, Some(leaf(&p.frontend, &frontend())), GET)
        .await
        .unwrap();
    let (status, body) = parse(&resp);
    assert_eq!(status, 200);
    assert_eq!(body["state"], "ready");
    assert_eq!(body["reason"], "ok");
    assert_eq!(body["pool"], POOL);
    schema_valid(&body).unwrap();
    assert!(
        resp.len() < 1024,
        "the body is bounded (≤ 512) and the head small"
    );
}

/// DENY: no client certificate is refused at the handshake (`tls.service` makes one mandatory).
#[tokio::test]
async fn deny_no_client_cert() {
    let p = pki("rdy-nocert");
    let addr = listening(&p).await;
    assert!(refused(&probe(addr, None, GET).await));
}

/// DENY: a `frontend` leaf chained to the `svc` plane, and one chained to the `kms` plane, are refused.
#[tokio::test]
async fn deny_another_planes_chain() {
    let p = pki("rdy-planes");
    let addr = listening(&p).await;
    assert!(refused(
        &probe(addr, Some(leaf(&p.svc, &frontend())), GET).await
    ));
    assert!(refused(
        &probe(addr, Some(leaf(&p.kms, &frontend())), GET).await
    ));
    // the same request with the frontend-plane leaf is answered: the plane alone made the difference
    assert!(!refused(
        &probe(addr, Some(leaf(&p.frontend, &frontend())), GET).await
    ));
}

/// DENY: a frontend-plane leaf without the clientAuth EKU (serverAuth only).
#[tokio::test]
async fn deny_a_frontend_plane_chain_without_client_auth() {
    let p = pki("rdy-eku");
    let addr = listening(&p).await;
    let spec = LeafSpec {
        ekus: vec![ExtendedKeyUsagePurpose::ServerAuth],
        ..frontend()
    };
    assert!(refused(
        &probe(addr, Some(leaf(&p.frontend, &spec)), GET).await
    ));
}

/// DENY: a frontend-plane leaf whose svc role is not `frontend`.
#[tokio::test]
async fn deny_a_frontend_plane_cert_of_another_role() {
    let p = pki("rdy-role");
    let addr = listening(&p).await;
    let spec = LeafSpec {
        role: "lb",
        ..frontend()
    };
    assert!(refused(
        &probe(addr, Some(leaf(&p.frontend, &spec)), GET).await
    ));
}

/// DENY (S5.8 slice 6, SEAM-13 INV-ID-48): a frontend-plane `frontend` leaf qualified with another ingress group is
/// refused at the handshake; PRESERVE: this lb's own group on the same listener is answered.
#[tokio::test]
async fn deny_a_frontend_cert_of_another_ingress_group() {
    let p = pki("rdy-other-ig");
    let addr = listening(&p).await;
    let spec = LeafSpec {
        role: FRONTEND_OTHER_IG,
        ..frontend()
    };
    assert!(refused(
        &probe(addr, Some(leaf(&p.frontend, &spec)), GET).await
    ));
    assert!(!refused(
        &probe(addr, Some(leaf(&p.frontend, &frontend())), GET).await
    ));
}

/// DENY (S5.8 slice 6, SEAM-13 INV-ID-48): a frontend-plane `frontend` leaf with no `/q/` qualifier is refused at the
/// handshake; it is never read as "any group".
#[tokio::test]
async fn deny_a_frontend_cert_without_a_qualifier() {
    let p = pki("rdy-no-q");
    let addr = listening(&p).await;
    let spec = LeafSpec {
        role: "frontend",
        ..frontend()
    };
    assert!(refused(
        &probe(addr, Some(leaf(&p.frontend, &spec)), GET).await
    ));
}

// ---- slice 7: the source allowlist ----

/// ALLOW (SEAM-12 §3.3 row 0x0012 "plus source allowlist"): a loopback probe with `allowed_sources = ["127.0.0.1"]`
/// completes mTLS and gets 200, as does one under a prefix that covers it.
#[tokio::test]
async fn allow_an_approved_source_completes_mtls_and_gets_200() {
    let p = pki("rdy-src-allow");
    for allowed in [&["127.0.0.1"][..], &["192.0.2.10", "127.0.0.0/8"][..]] {
        let addr = listening_from(&p, allowed).await;
        let resp = probe(addr, Some(leaf(&p.frontend, &frontend())), GET)
            .await
            .unwrap();
        assert_eq!(parse(&resp).0, 200, "{allowed:?}");
    }
}

/// DENY: the same client with `allowed_sources = ["192.0.2.10"]` is closed before any TLS byte. A raw TCP client that
/// sends a ClientHello-sized write reads nothing back (EOF or reset, never a ServerHello), and the ALLOW leaf's mTLS
/// probe fails.
#[tokio::test]
async fn deny_an_unlisted_source_is_closed_before_tls() {
    let p = pki("rdy-src-deny");
    let addr = listening_from(&p, &["192.0.2.10"]).await;
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    // a TLS record header (handshake, TLS 1.0 legacy version) and some body: whatever the lb does, it answers nothing
    let _ = tcp
        .write_all(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0, 0, 0])
        .await;
    let mut got = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut got))
        .await
        .expect("the lb closes the connection at once, not after the handshake deadline");
    assert!(
        got.is_empty(),
        "no TLS byte before the close: {got:02x?} ({read:?})"
    );
    assert!(refused(
        &probe(addr, Some(leaf(&p.frontend, &frontend())), GET).await
    ));
}

/// Matching: an IPv4-mapped IPv6 peer matches its IPv4 form; another address, the other family and a prefix's edge
/// do not.
#[test]
fn a_mapped_peer_matches_its_ipv4_source() {
    let nets: Vec<IpNet> = ["127.0.0.1", "10.9.0.0/24", "2001:db8::/32"]
        .iter()
        .map(|s| crate::config::source_net(s).unwrap())
        .collect();
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    assert!(sources::allows(&nets, ip("::ffff:127.0.0.1")));
    assert!(sources::allows(&nets, ip("127.0.0.1")));
    assert!(sources::allows(&nets, ip("::ffff:10.9.0.255")));
    assert!(sources::allows(&nets, ip("2001:db8:1::7")));
    assert!(!sources::allows(&nets, ip("127.0.0.2")));
    assert!(!sources::allows(&nets, ip("10.9.1.0")));
    assert!(!sources::allows(&nets, ip("::1")));
    assert!(!sources::allows(&nets, ip("2001:db9::1")));
    assert!(!sources::allows(&[], ip("127.0.0.1")));
}

/// The refusal fold: one record per source key per window carrying the folded count, an IPv6 /64 as one key, and,
/// with the table full, the overflow key; every refusal is counted in `refused_total`.
#[test]
fn refusals_are_logged_once_per_source_per_minute() {
    use sources::{FOLD_KEYS, RefusalFold, WINDOW};
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    let t0 = std::time::Instant::now();
    let mut f = RefusalFold::default();
    let first = f.refused(ip("192.0.2.1"), t0).unwrap();
    assert_eq!(
        (first.overflow, first.suppressed, first.refused_total),
        (false, 0, 1)
    );
    for i in 0..5 {
        assert_eq!(
            f.refused(ip("192.0.2.1"), t0 + Duration::from_secs(i)),
            None
        );
    }
    // the mapped form is the same key
    assert_eq!(f.refused(ip("::ffff:192.0.2.1"), t0), None);
    let next = f.refused(ip("192.0.2.1"), t0 + WINDOW).unwrap();
    assert_eq!((next.suppressed, next.refused_total), (6, 8));
    // one IPv6 /64 is one key
    assert!(f.refused(ip("2001:db8::1"), t0).is_some());
    assert_eq!(f.refused(ip("2001:db8::2"), t0), None);
    // fill the table: a new key then folds into the overflow key, once per window
    let mut f = RefusalFold::default();
    for i in 0..FOLD_KEYS {
        let a = u32::try_from(i).unwrap();
        assert!(
            f.refused(std::net::IpAddr::from((0x0a00_0000 + a).to_be_bytes()), t0)
                .is_some()
        );
    }
    let o = f.refused(ip("198.51.100.1"), t0).unwrap();
    assert!(o.overflow);
    assert_eq!(f.refused(ip("198.51.100.2"), t0), None);
    // after the window the stale keys are pruned and a new source gets its own record again
    let fresh = f.refused(ip("198.51.100.3"), t0 + WINDOW).unwrap();
    assert!(!fresh.overflow);
    assert_eq!(fresh.refused_total, u64::try_from(FOLD_KEYS).unwrap() + 3);
}

/// nv-stx7's ruling (3): a frontend-plane certificate is refused on the service-plane mTLS path. nv-stx-lb has no
/// service-plane listener of its own, so the path is nv-stx-identity's `service_peer_server_config` (the `storage.rpc`
/// acceptor's configuration) under the bundle's `svc` plane: the ALLOW leaf of `lb.readiness` is refused there.
#[tokio::test]
async fn a_frontend_plane_cert_is_refused_on_the_service_plane_path() {
    use nv_stx_identity::service_peer::{
        DEFAULT_MAX_STALENESS_MS, NVRPC_ALPN, ServicePeerPolicy, ServicePeerVerifier,
        service_peer_server_config,
    };
    let p = pki("rdy-svcpath");
    let cluster = ClusterId::from_bytes(CLUSTER).unwrap();
    let members = p.bundle.member_keys(Capability::AdmissionSign);
    let svc_anchors: Vec<CertificateDer<'static>> = p
        .bundle
        .plane_anchor_certs(Plane::Svc)
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let policy = ServicePeerPolicy::new(
        "prod",
        cluster,
        cluster,
        svc_anchors,
        &members,
        vec![
            (ServiceRole::Lb, None),
            (ServiceRole::Frontend, Some(IG.to_owned())),
        ],
        DEFAULT_MAX_STALENESS_MS,
    )
    .unwrap();
    let cfg = service_peer_server_config(
        server_leaf(&p),
        Arc::new(ServicePeerVerifier::new(Arc::new(policy))),
        NVRPC_ALPN,
    )
    .unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(cfg)).unwrap();
    let (der, key) = leaf(&p.frontend, &frontend());
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyServer))
    .with_client_auth_cert(vec![CertificateDer::from(der)], key)
    .unwrap();
    client_cfg.alpn_protocols = vec![b"nvrpc/1".to_vec()];
    let mut client = rustls::ClientConnection::new(
        Arc::new(client_cfg),
        ServerName::try_from("storage").unwrap(),
    )
    .unwrap();
    // drive the handshake in memory until one side fails or both finish
    let mut refused_by_server = None;
    for _ in 0..10 {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            server.read_tls(&mut rd).unwrap();
        }
        if let Err(e) = server.process_new_packets() {
            refused_by_server = Some(e);
            break;
        }
        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            client.read_tls(&mut rd).unwrap();
        }
        let _ = client.process_new_packets();
    }
    assert!(
        matches!(
            refused_by_server,
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ),
        "{refused_by_server:?}"
    );
}

// ---- the rule, one input at a time ----

#[test]
fn judge_takes_the_frontend_plane_frontend_leaf_only() {
    let p = pki("rdy-judge");
    let anchors = frontend_anchors(&p);
    let chain = |ca: &Ca, s: &LeafSpec<'_>| vec![CertificateDer::from(leaf(ca, s).0)];
    assert_eq!(
        judge(
            &chain(&p.frontend, &frontend()),
            &anchors,
            false,
            ig(),
            now()
        ),
        Ok(())
    );
    assert_eq!(
        judge(&chain(&p.svc, &frontend()), &anchors, false, ig(), now()),
        Err(IdCode::CertChainInvalid)
    );
    assert_eq!(
        judge(&chain(&p.kms, &frontend()), &anchors, false, ig(), now()),
        Err(IdCode::CertChainInvalid)
    );
    let no_client_auth = LeafSpec {
        ekus: vec![ExtendedKeyUsagePurpose::ServerAuth],
        ..frontend()
    };
    assert_eq!(
        judge(
            &chain(&p.frontend, &no_client_auth),
            &anchors,
            false,
            ig(),
            now()
        ),
        Err(IdCode::CertChainInvalid)
    );
    let storage = LeafSpec {
        role: "storage",
        ..frontend()
    };
    assert_eq!(
        judge(&chain(&p.frontend, &storage), &anchors, false, ig(), now()),
        Err(IdCode::RoleMismatch)
    );
}

/// S5.8 slice 6 (SEAM-13 INV-ID-48, nv-stx7's ruling (b)): the qualifier must parse as an `IngressGroupId` equal to
/// this lb's; a leaf that differs from the ALLOW leaf only by its qualifier is `ID_ROLE_MISMATCH`.
#[test]
fn judge_takes_only_this_lbs_ingress_group_as_the_qualifier() {
    let p = pki("rdy-judge-ig");
    let anchors = frontend_anchors(&p);
    let with_role = |role: &str| {
        let spec = LeafSpec { role, ..frontend() };
        judge(
            &[CertificateDer::from(leaf(&p.frontend, &spec).0)],
            &anchors,
            false,
            ig(),
            now(),
        )
    };
    // ALLOW: this lb's group
    assert_eq!(with_role(FRONTEND_OWN_IG), Ok(()));
    for role in [
        // another group
        FRONTEND_OTHER_IG,
        // no qualifier
        "frontend",
        // not an IngressGroupId: free text, an extra digit (no prefix match), another kind with the same digits
        "frontend/q/ig_test",
        "frontend/q/ig_0123456789abcdefghjkmnpqrs0",
        "frontend/q/fr_0123456789abcdefghjkmnpqrs",
    ] {
        assert_eq!(with_role(role), Err(IdCode::RoleMismatch), "{role}");
    }
    // the same leaf is accepted by an lb of the other group: the comparison is against the configured value
    let spec = LeafSpec {
        role: FRONTEND_OTHER_IG,
        ..frontend()
    };
    let other = IngressGroupId::parse_text("ig_7zzzzzzzzzzzzzzzzzzzzzzzzz").unwrap();
    assert_eq!(
        judge(
            &[CertificateDer::from(leaf(&p.frontend, &spec).0)],
            &anchors,
            false,
            other,
            now(),
        ),
        Ok(())
    );
}

/// SEAM-13 INV-ID-17: a `dev-*` leaf only at a development lb; a production leaf is not refused for its domain.
#[test]
fn judge_takes_a_dev_leaf_only_at_a_dev_lb() {
    let p = pki("rdy-dev");
    let anchors = frontend_anchors(&p);
    let dev = LeafSpec {
        domain: "dev-bed1",
        ..frontend()
    };
    let chain = vec![CertificateDer::from(leaf(&p.frontend, &dev).0)];
    assert_eq!(
        judge(&chain, &anchors, false, ig(), now()),
        Err(IdCode::TrustDomainMismatch)
    );
    assert_eq!(judge(&chain, &anchors, true, ig(), now()), Ok(()));
}

/// A leaf outside its validity is refused (an expired one as expired).
#[test]
fn judge_needs_a_valid_time_window() {
    let p = pki("rdy-time");
    let anchors = frontend_anchors(&p);
    let expired = LeafSpec {
        not_after: Some((2021, 1, 1)),
        ..frontend()
    };
    let chain = vec![CertificateDer::from(leaf(&p.frontend, &expired).0)];
    assert_eq!(
        judge(&chain, &anchors, false, ig(), now()),
        Err(IdCode::CertExpired)
    );
}

/// A bundle without a frontend plane builds no verifier (so no lb.readiness is bound).
#[test]
fn no_frontend_plane_no_verifier() {
    let world = World::new("rdy-noplane");
    let bytes = world.root.sign_bundle(&world.content()).unwrap();
    let bundle = verify_trust_bundle(&bytes, &world.root.pin().unwrap()).unwrap();
    assert_eq!(
        FrontendProbeVerifier::new(&bundle, "prod", ig()).err(),
        Some(IdCode::CertChainInvalid)
    );
}

// ---- the answers, in process ----

fn evaluated(inputs: &LbInputs, times: usize) -> ReadinessReport {
    let mut ev = evaluator();
    let mut last = None;
    for t in 0..times {
        last = Some(ev.evaluate(inputs, NOW_MS + u64::try_from(t).unwrap()));
    }
    last.unwrap()
}

/// INV-NET-11 (the CT-NET-09 shape, in process): an empty node answers 503 `not_assigned`, a node without S3
/// `s3_provider_absent`, however long it runs.
#[test]
fn an_empty_node_is_503_not_assigned() {
    let signals = live();
    let r = evaluated(&inputs(Arc::clone(&signals), 0), 10);
    let (status, bytes) = answer(route("GET /readiness/v1/pools/p_5be0c1 HTTP/1.1"), &r);
    let (s, body) = parse(&bytes);
    assert_eq!((status, s), (503, 503));
    assert_eq!(body["state"], "not_ready");
    assert_eq!(body["reason"], "not_assigned");
    schema_valid(&body).unwrap();
    let mut no_s3 = inputs(signals, 3);
    no_s3.s3 = false;
    assert_eq!(evaluated(&no_s3, 10).reason, ReasonCode::S3ProviderAbsent);
}

/// SEAM-12 INV-NET-12: a stop answers 404 `draining` (its own evaluation, at once).
#[test]
fn a_drain_is_404() {
    let signals = live();
    let i = inputs(Arc::clone(&signals), 1);
    let mut ev = evaluator();
    for t in 0..3 {
        assert_eq!(
            ev.evaluate(&i, t).http_status(),
            if t < 2 { 503 } else { 200 }
        );
    }
    signals.drain();
    let r = ev.evaluate(&i, 4);
    let (status, bytes) = answer(route("GET /readiness/v1/pools/p_5be0c1 HTTP/1.1"), &r);
    assert_eq!(status, 404);
    let (_, body) = parse(&bytes);
    assert_eq!(
        (body["state"].as_str(), body["reason"].as_str()),
        (Some("draining"), Some("draining"))
    );
    schema_valid(&body).unwrap();
}

/// A storage session down is transient: one degraded evaluation keeps 200, the second is 503 `metadata_unreachable`;
/// the service decision past its `not_after` is 503 `admission_expired` at once; no trusted time `clock_untrusted`.
#[test]
fn degraded_falls_on_the_second_evaluation_and_authority_at_once() {
    let signals = live();
    let i = inputs(Arc::clone(&signals), 1);
    let mut ev = evaluator();
    for t in 0..3 {
        ev.evaluate(&i, t);
    }
    signals.set_degraded(true);
    assert_eq!(ev.evaluate(&i, 3).http_status(), 200);
    let r = ev.evaluate(&i, 4);
    assert_eq!(
        (r.http_status(), r.reason),
        (503, ReasonCode::MetadataUnreachable)
    );
    signals.set_degraded(false);
    let mut ev = evaluator();
    for t in 0..3 {
        ev.evaluate(&i, t);
    }
    signals.adopt(NOW_MS, signals.current().unwrap());
    let r = ev.evaluate(&i, 5);
    assert_eq!(
        (r.http_status(), r.reason),
        (503, ReasonCode::AdmissionExpired)
    );
    let mut untrusted = inputs(signals, 1);
    untrusted.clock = || None;
    assert_eq!(evaluated(&untrusted, 5).reason, ReasonCode::ClockUntrusted);
}

/// Another pool is 503 `not_assigned`; any other request is 400, never 404.
#[test]
fn another_pool_is_503_and_a_bad_request_400() {
    let signals = live();
    let r = evaluated(&inputs(signals, 1), 3);
    assert_eq!(r.state, ReadinessState::Ready);
    let (status, bytes) = answer(route("GET /readiness/v1/pools/p_other HTTP/1.1"), &r);
    let (_, body) = parse(&bytes);
    assert_eq!(
        (status, body["pool"].as_str(), body["reason"].as_str()),
        (503, Some("p_other"), Some("not_assigned"))
    );
    for bad in [
        "GET /v1/health HTTP/1.1",
        "POST /readiness/v1/pools/p_5be0c1 HTTP/1.1",
        "GET /readiness/v1/pools/p_5be0c1?x HTTP/1.1",
    ] {
        let (status, bytes) = answer(route(bad), &r);
        assert_eq!(status, 400, "{bad}");
        assert!(bytes.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    }
}

// ---- slice 8: the stop's drain window ----

/// A risen listener on loopback with its evaluation loop (as [`Prepared::serve`] runs them): its address, its signals,
/// the cache, and the task (aborting it closes the listener, as the lb's stop does after the window).
async fn serving(
    p: &Pki,
) -> (
    SocketAddr,
    Arc<Signals>,
    watch::Receiver<ReadinessReport>,
    tokio::task::JoinHandle<()>,
) {
    let allowed = vec![crate::config::source_net("127.0.0.1").unwrap()];
    let signals = Arc::new(Signals::default());
    signals.adopt(u64::MAX, server_leaf(p));
    let verifier = FrontendProbeVerifier::new(&p.bundle, "prod", ig()).unwrap();
    let acceptor = acceptor(Arc::clone(&signals), Arc::new(verifier)).unwrap();
    let inputs = inputs(Arc::clone(&signals), 1);
    let mut ev = evaluator();
    for _ in 0..nv_stx_net::readiness::RISE_AFTER {
        ev.evaluate(&inputs, NOW_MS);
    }
    let (tx, rx) = cache(&mut ev, &inputs);
    assert_eq!(tx.borrow().state, ReadinessState::Ready);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (s, cached) = (Arc::clone(&signals), rx.clone());
    let task = tokio::spawn(async move {
        tokio::select! {
            never = evaluate(ev, inputs, tx) => match never {},
            never = run(listener, acceptor, Limits::probe(), allowed, cached, s) => match never {},
        }
    });
    (addr, signals, rx, task)
}

/// The window in the background, with `bound` and the override `overridden`: its end and how long it ran.
fn window(
    signals: &Arc<Signals>,
    open: &Arc<crate::serve::OpenConnections>,
    bound: Duration,
    overridden: impl Future<Output = ()> + Send + 'static,
) -> tokio::task::JoinHandle<(DrainEnd, Duration)> {
    let (s, o) = (Arc::clone(signals), Arc::clone(open));
    tokio::spawn(async move {
        let t0 = Instant::now();
        let end = drain_window(&s, &o, bound, overridden).await;
        (end, t0.elapsed())
    })
}

/// SEAM-12 INV-NET-12 (WP-D4-08 task 3): a stop re-evaluates at once (the cache says `draining` well before the 1 s
/// tick); a frontend that probed before the stop holds the window open until it has been answered 404 `draining`;
/// then the window ends and, the listener closed, a probe is refused at connect.
#[tokio::test]
async fn a_stop_answers_404_at_once_and_the_window_holds_until_the_prober_was_told() {
    let p = pki("rdy-drain");
    let fe = || Some(leaf(&p.frontend, &frontend()));
    let (addr, signals, mut rx, task) = serving(&p).await;
    assert_eq!(parse(&probe(addr, fe(), GET).await.unwrap()).0, 200);
    let open = Arc::new(crate::serve::OpenConnections::default());
    let t0 = Instant::now();
    signals.drain();
    tokio::time::timeout(
        Duration::from_millis(EVALUATION_PERIOD_MS / 2),
        rx.wait_for(|r| r.state == ReadinessState::Draining),
    )
    .await
    .expect("the drain is evaluated at once, not on the next tick")
    .unwrap();
    let w = window(
        &signals,
        &open,
        Duration::from_secs(10),
        std::future::pending(),
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !w.is_finished(),
        "the prober seen before the stop has not been told yet"
    );
    let (status, body) = parse(&probe(addr, fe(), GET).await.unwrap());
    assert_eq!(status, 404);
    assert_eq!(
        (body["state"].as_str(), body["reason"].as_str()),
        (Some("draining"), Some("draining"))
    );
    schema_valid(&body).unwrap();
    let (end, _) = tokio::time::timeout(Duration::from_secs(2), w)
        .await
        .expect("the window ends once the prober was told and no connection is open")
        .unwrap();
    assert_eq!(end, DrainEnd::Drained);
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "well inside the bound"
    );
    // the lb drops lb.readiness after the window: nothing listens any more
    task.abort();
    let _ = task.await;
    let e = tokio::net::TcpStream::connect(addr).await.unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);
}

/// An open `lb.s3` connection holds the window until it closes (inside the bound); probes meanwhile get 404.
#[tokio::test]
async fn an_open_s3_connection_holds_the_window_until_it_closes() {
    let p = pki("rdy-drain-conn");
    let (addr, signals, _rx, _task) = serving(&p).await;
    let open = Arc::new(crate::serve::OpenConnections::default());
    let conn = open.open();
    signals.drain();
    let w = window(
        &signals,
        &open,
        Duration::from_secs(10),
        std::future::pending(),
    );
    let resp = probe(addr, Some(leaf(&p.frontend, &frontend())), GET)
        .await
        .unwrap();
    assert_eq!(parse(&resp).0, 404);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!w.is_finished(), "the open connection holds the window");
    assert_eq!(open.count(), 1);
    drop(conn);
    let (end, ran) = tokio::time::timeout(Duration::from_secs(2), w)
        .await
        .expect("the window ends when the connection closes")
        .unwrap();
    assert_eq!(end, DrainEnd::Drained);
    assert!(
        ran >= Duration::from_millis(500) && ran < Duration::from_secs(5),
        "{ran:?}"
    );
    assert_eq!(open.count(), 0);
}

/// The bound: a connection that never closes (and a prober never told) ends the window at `drain_s`, not later.
#[tokio::test]
async fn a_connection_that_never_closes_ends_the_window_at_the_bound() {
    let signals = live();
    let open = Arc::new(crate::serve::OpenConnections::default());
    let _never = open.open();
    signals.answered(IpAddr::from([192, 0, 2, 7]), 200);
    signals.drain();
    let (end, ran) = window(
        &signals,
        &open,
        Duration::from_secs(1),
        std::future::pending(),
    )
    .await
    .unwrap();
    assert_eq!(end, DrainEnd::Bound);
    assert!(
        ran >= Duration::from_secs(1) && ran < Duration::from_millis(1500),
        "{ran:?}"
    );
}

/// A second stop signal ends the window at once, whatever still holds it.
#[tokio::test]
async fn a_second_signal_ends_the_window_at_once() {
    let signals = live();
    let open = Arc::new(crate::serve::OpenConnections::default());
    let _held = open.open();
    signals.drain();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let w = window(&signals, &open, Duration::from_secs(60), async move {
        let _ = rx.await;
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!w.is_finished());
    tx.send(()).unwrap();
    let (end, ran) = tokio::time::timeout(Duration::from_secs(1), w)
        .await
        .expect("the override ends the window at once")
        .unwrap();
    assert_eq!(end, DrainEnd::Overridden);
    assert!(ran < Duration::from_secs(2), "{ran:?}");
}

/// The probe-source table: only a non-200 answer after the stop tells a source (a 503 before it, or a 200 cached
/// just after it, does not); a source silent for longer than the lookback is not waited for; a mapped IPv6 peer is
/// its IPv4 source; the table holds at most `MAX_PROBE_SOURCES`.
#[test]
fn a_source_is_told_only_by_a_non_200_answer_after_the_stop() {
    let signals = live();
    let a = IpAddr::from([192, 0, 2, 7]);
    let lookback = Duration::from_secs(10);
    signals.answered(a, 503);
    signals.drain();
    let since = Instant::now();
    assert_eq!(signals.untold(since, lookback), 1, "a 503 before the stop");
    signals.answered(a, 200);
    assert_eq!(signals.untold(since, lookback), 1, "a 200 after the stop");
    signals.answered("::ffff:192.0.2.7".parse().unwrap(), 404);
    assert_eq!(signals.untold(since, lookback), 0, "its mapped form, 404");
    // a source last answered before the lookback is not waited for
    let later = Instant::now() + Duration::from_secs(20);
    signals.answered(IpAddr::from([192, 0, 2, 8]), 200);
    assert_eq!(signals.untold(later, lookback), 0);
    for i in 0..200_u8 {
        signals.answered(IpAddr::from([10, 0, 0, i]), 200);
    }
    let n = signals
        .sources
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .len();
    assert_eq!(n, MAX_PROBE_SOURCES);
}
