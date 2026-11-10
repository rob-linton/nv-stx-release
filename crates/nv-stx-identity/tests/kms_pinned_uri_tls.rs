//! `kms_client_config_pinned_uri`: the `kms-mtls-v1` client authenticates nv-stx-kms by its SEAM-13 §3.12 identity URI
//! (role `kms`) under one pinned root, never by the DNS name it dials (SEAM-15 §3.12.2 "Server authentication").
//!
//! Every case is a real rustls handshake between the pinned-URI client and `kms_server_config`, pumped through byte
//! buffers in memory. Leaves come from a real development root (`DevRoot::create` in a scratch directory, the issuer
//! the colocated development KMS uses) or, for SAN shapes that root never writes (a DNS SAN, two URIs, a clientAuth-only
//! leaf, a foreign domain or cluster under the pinned root), from an rcgen CA used as the pinned root. Each DENY asserts
//! the exact certificate error the client reports, so a refusal for an unrelated reason cannot pass, and every DENY
//! test has its PRESERVE (an accepted handshake on the same PKI) in the same test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
};

use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DEV_ROOT_ROLES, DevLeaf, DevRoot, dev_svc_uri, pop_message};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::tls::{
    TlsConfigError, TlsProfile, kms_client_config, kms_client_config_pinned_uri, kms_server_config,
    verify_negotiated,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{ClusterId, NodeId};

/// The name the colocated client dials (SEAM-12 `kms.local`); never an identity here.
const DIALLED: &str = "kms.local";

// ---------------------------------------------------------------------------------------------------------------
// handshake plumbing

/// Which side failed the handshake first, and how.
#[derive(Debug)]
#[allow(
    dead_code,
    reason = "the payloads are read through Debug in failure messages"
)]
enum Fail {
    Client(rustls::Error),
    Server(rustls::Error),
    Stalled,
}

fn transfer(from: &mut rustls::Connection, to: &mut rustls::Connection) {
    let mut buf = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut buf).unwrap();
    }
    let mut rd = buf.as_slice();
    while !rd.is_empty() {
        to.read_tls(&mut rd).unwrap();
    }
}

fn handshake(c: &mut rustls::Connection, s: &mut rustls::Connection) -> Result<(), Fail> {
    for _ in 0..16 {
        transfer(c, s);
        s.process_new_packets().map_err(Fail::Server)?;
        transfer(s, c);
        c.process_new_packets().map_err(Fail::Client)?;
        if !c.is_handshaking() && !s.is_handshaking() {
            return Ok(());
        }
    }
    Err(Fail::Stalled)
}

/// Connects `client` to `server`, dialling `kms.local`.
fn connect(
    client: ClientConfig,
    server: ServerConfig,
) -> (rustls::Connection, rustls::Connection, Result<(), Fail>) {
    let name = ServerName::try_from(DIALLED).unwrap();
    let mut c = rustls::Connection::Client(ClientConnection::new(Arc::new(client), name).unwrap());
    let mut s = rustls::Connection::Server(ServerConnection::new(Arc::new(server)).unwrap());
    let r = handshake(&mut c, &mut s);
    (c, s, r)
}

/// PRESERVE: the handshake completes, both sides pass the profile check, and application data flows.
fn assert_accepted(client: ClientConfig, server: ServerConfig) {
    let (mut c, mut s, r) = connect(client, server);
    r.unwrap();
    verify_negotiated(&c, TlsProfile::KmsMtlsV1).unwrap();
    verify_negotiated(&s, TlsProfile::KmsMtlsV1).unwrap();
    c.writer().write_all(b"HELLO nvkms/1").unwrap();
    transfer(&mut c, &mut s);
    s.process_new_packets().unwrap();
    let mut got = [0u8; 13];
    s.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"HELLO nvkms/1");
}

/// DENY: the client refuses the server certificate with exactly `want`.
fn assert_refused(client: ClientConfig, server: ServerConfig, want: CertificateError, case: &str) {
    let (_, _, r) = connect(client, server);
    match r {
        Err(Fail::Client(rustls::Error::InvalidCertificate(got))) => {
            assert_eq!(got, want, "{case}: wrong refusal");
        }
        other => panic!("{case}: expected the client to refuse with {want:?}, got {other:?}"),
    }
}

fn pkcs8(doc: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(doc.to_vec()))
}

fn roots(anchor: CertificateDer<'static>) -> Arc<RootCertStore> {
    let mut r = RootCertStore::empty();
    r.add(anchor).unwrap();
    Arc::new(r)
}

/// The issue time of the test leaves: the system clock, because the handshake's certificate check runs on rustls's
/// own system time provider, so a leaf must be valid on that clock (test code; nothing here is a trusted-time
/// decision).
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

fn node_a() -> NodeId {
    NodeId::from_bytes([
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x08, 9, 10, 11, 12, 13, 14, 15, 16,
    ])
    .unwrap()
}

fn node_b() -> NodeId {
    NodeId::from_bytes([
        0x21, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x08, 9, 10, 11, 12, 13, 14, 15, 17,
    ])
    .unwrap()
}

// ---------------------------------------------------------------------------------------------------------------
// development-root PKI

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> (Tmp, PathBuf) {
    static N: AtomicU32 = AtomicU32::new(0);
    let base = std::env::temp_dir().join(format!(
        "nvstx-kms-uri-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let dir = base.join("dev-identity");
    (Tmp(base), dir)
}

/// A leaf from `root` for `(node, role)` issued at `at`, with its PKCS#8 key (the key made with aws-lc-rs, as a role's
/// key store holds it, and its proof of possession over the ruled message).
fn dev_leaf(
    root: &DevRoot,
    node: &NodeId,
    role: ServiceRole,
    at: u64,
) -> (DevLeaf, PrivateKeyDer<'static>) {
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
            IssueTime(at),
        )
        .unwrap();
    (leaf, pkcs8(doc.as_ref()))
}

/// One development root with the client side ready: a `storage` client leaf for node A, the pinned-URI client
/// expecting `role/kms` on node A.
struct DevBed {
    _tmp: Tmp,
    root: DevRoot,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
}

impl DevBed {
    fn new(tag: &str) -> Self {
        let (t, dir) = tmp(tag);
        let root = DevRoot::create(&dir, IssueTime(now_s())).unwrap();
        let (client, client_key) = dev_leaf(&root, &node_a(), ServiceRole::Storage, now_s());
        Self {
            _tmp: t,
            root,
            client_chain: vec![client.cert_der],
            client_key,
        }
    }

    fn expected_kms_uri(&self, node: &NodeId) -> String {
        dev_svc_uri(self.root.trust_domain(), node, ServiceRole::Kms).unwrap()
    }

    /// The pinned-URI client: pins this root, expects role `kms` on node A.
    fn client(&self) -> ClientConfig {
        kms_client_config_pinned_uri(
            self.root.certificate(),
            &self.expected_kms_uri(&node_a()),
            self.client_chain.clone(),
            self.client_key.clone_key(),
        )
        .unwrap()
    }

    /// A KMS server presenting `leaf` (chain `[leaf]`), trusting this root's client leaves.
    fn server(&self, leaf: DevLeaf, key: PrivateKeyDer<'static>) -> ServerConfig {
        kms_server_config(vec![leaf.cert_der], key, roots(self.root.certificate())).unwrap()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// rcgen PKI for SAN shapes the development root never writes

struct CaBed {
    ca_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: Vec<u8>,
}

/// What the leaf carries besides its key.
struct LeafSpec {
    sans: Vec<SanType>,
    eku: Vec<ExtendedKeyUsagePurpose>,
    expired: bool,
}

impl LeafSpec {
    fn with(sans: Vec<SanType>) -> Self {
        Self {
            sans,
            eku: vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
            expired: false,
        }
    }
}

fn uri(s: &str) -> SanType {
    SanType::URI(Ia5String::try_from(s.to_owned()).unwrap())
}

fn dns(s: &str) -> SanType {
    SanType::DnsName(Ia5String::try_from(s.to_owned()).unwrap())
}

impl CaBed {
    /// A P-384 CA (the §3.12 issuing-CA curve) with a P-256 client leaf.
    fn new() -> Self {
        Self::named("nv-stx test kms ca")
    }

    /// As [`CaBed::new`], with the CA's common name `cn`.
    fn named(cn: &str) -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_der = ca_params.self_signed(&ca_key).unwrap().der().clone();
        let issuer = Issuer::new(ca_params, ca_key);
        let mut bed = Self {
            ca_der,
            issuer,
            client_chain: Vec::new(),
            client_key: Vec::new(),
        };
        let storage = dev_svc_uri("dev-t1", &node_a(), ServiceRole::Storage).unwrap();
        let (chain, key) = bed.leaf(LeafSpec::with(vec![uri(&storage)]));
        bed.client_chain = chain;
        bed.client_key = key;
        bed
    }

    /// A P-256 leaf `[leaf, CA]` and its PKCS#8 key.
    fn leaf(&self, spec: LeafSpec) -> (Vec<CertificateDer<'static>>, Vec<u8>) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = spec.eku;
        p.subject_alt_names = spec.sans;
        if spec.expired {
            p.not_before = rcgen::date_time_ymd(2020, 1, 1);
            p.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }
        let cert = p.signed_by(&key, &self.issuer).unwrap();
        (
            vec![cert.der().clone(), self.ca_der.clone()],
            key.serialize_der(),
        )
    }

    fn client(&self, expected: &str) -> ClientConfig {
        kms_client_config_pinned_uri(
            self.ca_der.clone(),
            expected,
            self.client_chain.clone(),
            pkcs8(&self.client_key),
        )
        .unwrap()
    }

    fn server(&self, spec: LeafSpec) -> ServerConfig {
        let (chain, key) = self.leaf(spec);
        kms_server_config(chain, pkcs8(&key), roots(self.ca_der.clone())).unwrap()
    }
}

/// The expected KMS URI of the rcgen bed: domain `dev-t1`, node A, its development cluster.
fn ca_kms_uri() -> String {
    dev_svc_uri("dev-t1", &node_a(), ServiceRole::Kms).unwrap()
}

// ---------------------------------------------------------------------------------------------------------------
// tests

/// The development root issues for role `kms` (the colocated development KMS's leaf), so no root change is needed.
#[test]
fn the_dev_root_issues_kms_leaves() {
    assert!(DEV_ROOT_ROLES.contains(&ServiceRole::Kms));
}

/// ALLOW: a development-root `kms` leaf for node A, URI SAN only, dialled as `kms.local`, is accepted by the
/// pinned-URI client. The DNS-name client refuses the same leaf (the defect this constructor exists for).
#[test]
fn a_dev_root_kms_leaf_for_the_expected_node_is_accepted() {
    let bed = DevBed::new("allow");
    let (leaf, key) = dev_leaf(&bed.root, &node_a(), ServiceRole::Kms, now_s());
    assert_eq!(leaf.uri, bed.expected_kms_uri(&node_a()));
    assert_accepted(bed.client(), bed.server(leaf.clone(), key.clone_key()));

    // the client keeps kms_client_config's settings
    let cfg = bed.client();
    assert!(!cfg.enable_early_data);

    // the DNS-name verifier of kms_client_config refuses the very same leaf for kms.local
    let dns_client = kms_client_config(
        roots(bed.root.certificate()),
        bed.client_chain.clone(),
        bed.client_key.clone_key(),
    )
    .unwrap();
    let (_, _, r) = connect(dns_client, bed.server(leaf, key));
    assert!(
        matches!(
            r,
            Err(Fail::Client(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
            )))
        ),
        "the DNS-name client must refuse a URI-only leaf for kms.local: {r:?}"
    );
}

/// DENY: a leaf of another role (`storage`) or for another node, from the pinned root, is refused; PRESERVE: the
/// expected `kms` leaf on the same root is accepted.
#[test]
fn a_wrong_role_or_a_wrong_node_is_refused() {
    let bed = DevBed::new("role-node");
    let (storage, key) = dev_leaf(&bed.root, &node_a(), ServiceRole::Storage, now_s());
    assert_refused(
        bed.client(),
        bed.server(storage, key),
        CertificateError::NotValidForName,
        "role storage",
    );
    let (other_node, key) = dev_leaf(&bed.root, &node_b(), ServiceRole::Kms, now_s());
    assert_refused(
        bed.client(),
        bed.server(other_node, key),
        CertificateError::NotValidForName,
        "kms on another node",
    );
    let (ok, key) = dev_leaf(&bed.root, &node_a(), ServiceRole::Kms, now_s());
    assert_accepted(bed.client(), bed.server(ok, key));
}

/// DENY: a `kms` leaf from another development root (another entry, another trust domain) is refused at the chain,
/// whether the client expects its own domain's URI or the other root's, and whether or not the server sends the other
/// root along; PRESERVE: the pinned root's leaf.
///
/// Every development root has the same subject (`CN=nv-stx development root`), so webpki finds the pinned anchor by
/// name and the leaf's signature then fails under the pinned key: `BadSignature`, not `UnknownIssuer`.
#[test]
fn a_leaf_of_an_unpinned_root_is_refused() {
    let bed = DevBed::new("pinned");
    let (_t, other_dir) = tmp("other");
    let other = DevRoot::create(&other_dir, IssueTime(now_s())).unwrap();
    assert_ne!(other.trust_domain(), bed.root.trust_domain());
    let (foreign, key) = dev_leaf(&other, &node_a(), ServiceRole::Kms, now_s());

    assert_refused(
        bed.client(),
        bed.server(foreign.clone(), key.clone_key()),
        CertificateError::BadSignature,
        "other root, own expected URI",
    );
    // the server sends the other root as an intermediate: the chain still has to end at the pinned root
    let with_other_root = kms_server_config(
        vec![foreign.cert_der.clone(), other.certificate()],
        key.clone_key(),
        roots(bed.root.certificate()),
    )
    .unwrap();
    let (_, _, r) = connect(bed.client(), with_other_root);
    assert!(
        matches!(r, Err(Fail::Client(rustls::Error::InvalidCertificate(_)))),
        "other root sent along: {r:?}"
    );
    // the other root's own URI as the expectation: the pin still refuses
    let expects_foreign = kms_client_config_pinned_uri(
        bed.root.certificate(),
        &foreign.uri,
        bed.client_chain.clone(),
        bed.client_key.clone_key(),
    )
    .unwrap();
    assert_refused(
        expects_foreign,
        bed.server(foreign, key),
        CertificateError::BadSignature,
        "other root, its own URI expected",
    );
    let (ok, key) = dev_leaf(&bed.root, &node_a(), ServiceRole::Kms, now_s());
    assert_accepted(bed.client(), bed.server(ok, key));
}

/// DENY: a leaf outside its validity (issued two days ago, 24 h lifetime) is refused as expired; PRESERVE: one issued
/// now.
#[test]
fn an_expired_kms_leaf_is_refused() {
    let bed = DevBed::new("expired");
    let (old, key) = dev_leaf(&bed.root, &node_a(), ServiceRole::Kms, now_s() - 2 * 86_400);
    assert_refused(
        bed.client(),
        bed.server(old, key),
        CertificateError::Expired,
        "expired kms leaf",
    );
    let (ok, key) = dev_leaf(&bed.root, &node_a(), ServiceRole::Kms, now_s());
    assert_accepted(bed.client(), bed.server(ok, key));
}

/// ALLOW: a DNS SAN `kms.local` beside the right URI is accepted (a DNS SAN is neither required nor refused).
/// DENY: a DNS SAN `kms.local` alone, or beside the wrong URI, is refused; so are two URI SANs (even when one is the
/// expected URI) and a leaf with no SAN at all.
#[test]
fn san_shapes_dns_alone_is_never_enough_and_exactly_one_uri() {
    let bed = CaBed::new();
    let want = ca_kms_uri();
    let storage = dev_svc_uri("dev-t1", &node_a(), ServiceRole::Storage).unwrap();

    assert_accepted(
        bed.client(&want),
        bed.server(LeafSpec::with(vec![uri(&want)])),
    );
    assert_accepted(
        bed.client(&want),
        bed.server(LeafSpec::with(vec![dns(DIALLED), uri(&want)])),
    );

    let cases: [(&str, Vec<SanType>); 5] = [
        ("DNS kms.local only", vec![dns(DIALLED)]),
        (
            "DNS kms.local and the wrong URI",
            vec![dns(DIALLED), uri(&storage)],
        ),
        (
            "two URIs, the expected first",
            vec![uri(&want), uri(&storage)],
        ),
        (
            "two URIs, the expected second",
            vec![uri(&storage), uri(&want)],
        ),
        ("the expected URI twice", vec![uri(&want), uri(&want)]),
    ];
    for (case, sans) in cases {
        assert_refused(
            bed.client(&want),
            bed.server(LeafSpec::with(sans)),
            CertificateError::NotValidForName,
            case,
        );
    }
    assert_refused(
        bed.client(&want),
        bed.server(LeafSpec::with(Vec::new())),
        CertificateError::NotValidForName,
        "no SAN",
    );
}

/// DENY: under the pinned root, a `kms` URI of another trust domain or another cluster, and a non-`nvstx` spelling of
/// the identity, are refused (byte-for-byte comparison); PRESERVE: the exact URI.
#[test]
fn another_trust_domain_or_cluster_under_the_pinned_root_is_refused() {
    let bed = CaBed::new();
    let want = ca_kms_uri();
    let other_domain = dev_svc_uri("dev-t2", &node_a(), ServiceRole::Kms).unwrap();
    let other_cluster = format!(
        "nvstx://dev-t1/{}/node/{}/role/kms",
        ClusterId::from_bytes([0x31; 16]).unwrap(),
        node_a()
    );
    assert_ne!(other_cluster, want);
    let prod = want.replacen("dev-t1", "prod", 1);
    let upper = want.replacen("nvstx://", "NVSTX://", 1);
    let suffixed = format!("{want}/q/x");
    for (case, presented) in [
        ("another trust domain", other_domain.as_str()),
        ("another cluster", other_cluster.as_str()),
        ("prod for a dev expectation", prod.as_str()),
        ("an uppercase scheme", upper.as_str()),
        ("a qualifier appended", suffixed.as_str()),
    ] {
        assert_refused(
            bed.client(&want),
            bed.server(LeafSpec::with(vec![uri(presented)])),
            CertificateError::NotValidForName,
            case,
        );
    }
    assert_accepted(
        bed.client(&want),
        bed.server(LeafSpec::with(vec![uri(&want)])),
    );
}

/// DENY: the right URI from an unpinned CA (another subject, so webpki finds no issuer), a clientAuth-only leaf (no
/// serverAuth) and an expired leaf with the right URI under the pinned root; PRESERVE: the serverAuth leaf.
#[test]
fn server_auth_usage_and_validity_are_required() {
    let bed = CaBed::new();
    let want = ca_kms_uri();
    let unpinned = CaBed::named("nv-stx unpinned ca");
    let (chain, key) = unpinned.leaf(LeafSpec::with(vec![uri(&want)]));
    let leaf_only = kms_server_config(
        chain.get(..1).unwrap().to_vec(),
        pkcs8(&key),
        roots(unpinned.ca_der.clone()),
    )
    .unwrap();
    assert_refused(
        bed.client(&want),
        leaf_only,
        CertificateError::UnknownIssuer,
        "unpinned CA, leaf only",
    );
    // with the unpinned CA sent along the path still cannot end at the pinned root (webpki reports the CA's missing
    // serverAuth EKU first, since it checks the EKU of every certificate it tries in the path)
    let (_, _, r) = connect(
        bed.client(&want),
        unpinned.server(LeafSpec::with(vec![uri(&want)])),
    );
    assert!(
        matches!(r, Err(Fail::Client(rustls::Error::InvalidCertificate(_)))),
        "unpinned CA sent along: {r:?}"
    );
    let mut client_only = LeafSpec::with(vec![uri(&want)]);
    client_only.eku = vec![ExtendedKeyUsagePurpose::ClientAuth];
    assert_refused(
        bed.client(&want),
        bed.server(client_only),
        CertificateError::InvalidPurpose,
        "clientAuth only",
    );
    let mut expired = LeafSpec::with(vec![uri(&want)]);
    expired.expired = true;
    assert_refused(
        bed.client(&want),
        bed.server(expired),
        CertificateError::Expired,
        "expired",
    );
    assert_accepted(
        bed.client(&want),
        bed.server(LeafSpec::with(vec![uri(&want)])),
    );
}

/// DENY: the constructor refuses an expectation that is not a §3.12 identity URI or names another role, and a pinned
/// root that is not a certificate; PRESERVE: a `role/kms` URI and a real root build a client.
#[test]
fn the_constructor_refuses_an_unusable_pin_or_expectation() {
    let bed = CaBed::new();
    let build = |root: CertificateDer<'static>, expected: &str| {
        kms_client_config_pinned_uri(
            root,
            expected,
            bed.client_chain.clone(),
            pkcs8(&bed.client_key),
        )
    };
    let storage = dev_svc_uri("dev-t1", &node_a(), ServiceRole::Storage).unwrap();
    assert!(matches!(
        build(bed.ca_der.clone(), &storage),
        Err(TlsConfigError::Identity(IdCode::RoleMismatch))
    ));
    for bad in ["kms.local", "", "nvstx://dev-t1/kms", "NVSTX://dev-t1/x"] {
        assert!(
            matches!(
                build(bed.ca_der.clone(), bad),
                Err(TlsConfigError::Identity(IdCode::TrustDomainMismatch))
            ),
            "{bad:?}"
        );
    }
    assert!(matches!(
        build(CertificateDer::from(vec![0x30, 0x00]), &ca_kms_uri()),
        Err(TlsConfigError::Identity(IdCode::CertChainInvalid))
    ));
    assert!(build(bed.ca_der.clone(), &ca_kms_uri()).is_ok());
}
