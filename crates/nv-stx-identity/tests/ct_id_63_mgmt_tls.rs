//! CT-ID-63 (SEAM-13 0.21): the `mgmt` certificate profile (§3.12) and the `mgmt-tls-v1` client pin (§3.13;
//! INV-ID-54, INV-ID-21, INV-ID-30, INV-ID-14). Unit level, in memory.
//!
//! Oracles independent of the code under test:
//! * `x509-parser` parses every profile field (the issuer is rcgen);
//! * `rustls-webpki` verifies the chain, with no nv-stx code in the path;
//! * real rustls handshakes against a server fixture built from SEAM-12's `tls.mgmt` row values. The production
//!   `ServerConfig` is SEAM-12's `nv-stx-net::tls::server_config` (WP-D0-05 S4); only its certificate is under test.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code; clippy.toml's allow-in-tests covers only #[test] bodies

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, Error, HandshakeKind, NamedGroup,
    ProtocolVersion, ServerConfig, ServerConnection,
};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::X509Certificate;

use nv_stx_identity::cert::{
    CertError, IssueTime, MGMT_LEAF_LIFETIME_S, MgmtChain, MgmtSan, SKEW_S, issue_mgmt_chain,
};
use nv_stx_identity::keystore::{FileKeyStore, KeyStoreError, ServiceKeyStore, key_path};
use nv_stx_identity::node::{ActivatedIdentity, MK_KEY_NAME, activate};
use nv_stx_identity::tls::TlsConfigError;
use nv_stx_identity::tls::mgmt::{
    KeyStoreTlsKey, MGMT_ALPN, MGMT_KX_GROUPS, MgmtPin, mgmt_certified_key, mgmt_client_config,
    mgmt_crypto_provider,
};
use nv_stx_types::id::NodeId;

const MGMT_NAME: &str = "card.mgmt.example";

/// A fresh, not yet existing directory path for one test.
fn fresh(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-ct-id-63-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    d
}

/// An activated card: its store, identity and one issued `mgmt` chain.
struct Card {
    _dir: PathBuf,
    store: Arc<FileKeyStore>,
    id: ActivatedIdentity,
    node_id: NodeId,
    chain: MgmtChain,
    now: u64,
}

fn now() -> u64 {
    UnixTime::now().as_secs()
}

fn sans() -> Vec<MgmtSan> {
    vec![
        MgmtSan::Dns(MGMT_NAME.into()),
        MgmtSan::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
    ]
}

fn card(tag: &str) -> Card {
    let dir = fresh(tag);
    let store = Arc::new(FileKeyStore::create(&dir).unwrap());
    let id = activate(store.as_ref()).unwrap();
    let node_id = NodeId::from_bytes(id.node_id).unwrap();
    let now = now();
    let chain = issue_mgmt_chain(
        store.as_ref(),
        MK_KEY_NAME,
        "mtk-1",
        &node_id,
        &sans(),
        IssueTime(now),
    )
    .unwrap();
    Card {
        _dir: dir,
        store,
        id,
        node_id,
        chain,
        now,
    }
}

impl Card {
    fn pin(&self) -> MgmtPin {
        MgmtPin {
            node_id: self.node_id,
            fingerprint: self.id.fingerprint,
        }
    }

    fn leaf(&self) -> &CertificateDer<'static> {
        &self.chain.chain[0]
    }

    fn mk_cert(&self) -> &CertificateDer<'static> {
        &self.chain.chain[1]
    }

    fn certified(&self) -> CertifiedKey {
        mgmt_certified_key(self.chain.chain.clone(), self.store.clone(), "mtk-1").unwrap()
    }
}

fn parse<'a>(der: &'a CertificateDer<'_>) -> X509Certificate<'a> {
    let (rest, c) = x509_parser::parse_x509_certificate(der.as_ref()).unwrap();
    assert!(rest.is_empty(), "no trailing bytes");
    c
}

fn ski(c: &X509Certificate<'_>) -> Vec<u8> {
    c.extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
            _ => None,
        })
        .expect("SKI present")
}

fn aki(c: &X509Certificate<'_>) -> Option<Vec<u8>> {
    c.extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(a) => {
                a.key_identifier.as_ref().map(|k| k.0.to_vec())
            }
            _ => None,
        })
}

/// CT-ID-63 profile, PRESERVE: every field of §3.12 "Certificate profile `mgmt`", read by an independent parser.
#[test]
fn ct_id_63_profile_fields_match_section_3_12() {
    let c = card("profile");
    assert_eq!(c.chain.chain.len(), 2, "[MTK leaf, MK certificate]");
    let leaf = parse(c.leaf());
    let mk = parse(c.mk_cert());
    let node_text = c.node_id.to_text();

    // MK certificate: self-signed, CA pathLen 0 (critical), keyCertSign (critical), no EKU, the MK key itself.
    assert_eq!(mk.version().0, 2, "X.509 v3");
    assert_eq!(mk.subject().to_string(), format!("CN=mk.{node_text}"));
    assert_eq!(mk.issuer(), mk.subject());
    let bc = mk.basic_constraints().unwrap().expect("basicConstraints");
    assert!(bc.critical && bc.value.ca && bc.value.path_len_constraint == Some(0));
    let ku = mk.key_usage().unwrap().expect("keyUsage");
    assert!(ku.critical && ku.value.key_cert_sign() && !ku.value.digital_signature());
    assert!(mk.extended_key_usage().unwrap().is_none(), "no EKU on MK");
    assert_eq!(
        mk.public_key().raw,
        c.id.mk_spki_der.as_slice(),
        "MK's own key"
    );
    assert_eq!(
        mk.validity().not_before.timestamp(),
        (c.now - SKEW_S) as i64
    );
    assert_eq!(mk.validity().not_after.timestamp(), 253_402_300_799);

    // MTK leaf: MK-issued, CA false (critical), digitalSignature, serverAuth only, the given SANs, AKI = MK SKI.
    assert_eq!(leaf.version().0, 2);
    assert_eq!(leaf.subject().to_string(), format!("CN=mgmt.{node_text}"));
    assert_eq!(leaf.issuer(), mk.subject());
    let bc = leaf.basic_constraints().unwrap().expect("basicConstraints");
    assert!(bc.critical && !bc.value.ca);
    let ku = leaf.key_usage().unwrap().expect("keyUsage");
    assert!(ku.value.digital_signature() && !ku.value.key_cert_sign());
    let eku = leaf.extended_key_usage().unwrap().expect("EKU").value;
    assert!(eku.server_auth && !eku.client_auth && !eku.any && eku.other.is_empty());
    let san = leaf.subject_alternative_name().unwrap().expect("SAN").value;
    assert_eq!(
        san.general_names,
        [
            GeneralName::DNSName(MGMT_NAME),
            GeneralName::IPAddress(&[192, 0, 2, 7]),
        ]
    );
    assert_eq!(aki(&leaf), Some(ski(&mk)), "AKI names the MK certificate");
    assert_ne!(ski(&leaf), ski(&mk));
    assert_eq!(
        leaf.public_key().raw,
        c.store.public_key_spki("mtk-1").unwrap().as_slice(),
        "the leaf carries the store's MTK"
    );
    assert_eq!(
        leaf.validity().not_before.timestamp(),
        (c.now - SKEW_S) as i64
    );
    assert_eq!(
        leaf.validity().not_after.timestamp(),
        (c.now + MGMT_LEAF_LIFETIME_S) as i64
    );
    assert_eq!(c.chain.not_after, c.now + MGMT_LEAF_LIFETIME_S);

    // Serials: 16 bytes, top bit clear; distinct per certificate.
    for cert in [&mk, &leaf] {
        let s = cert.raw_serial();
        assert_eq!(s.len(), 16, "16-byte serial");
        assert_eq!(s[0] & 0x80, 0, "top bit cleared");
    }
    assert_ne!(mk.raw_serial(), leaf.raw_serial());

    // INV-ID-14: MTK lives in the store as a 0600 file; the chain holds public material only.
    let mode = fs::metadata(key_path(&c.store, "mtk-1"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

fn webpki_verify(
    leaf: &CertificateDer<'_>,
    anchor_cert: &CertificateDer<'_>,
    at: u64,
    server: bool,
) -> Result<(), webpki::Error> {
    let anchor = webpki::anchor_from_trusted_cert(anchor_cert).unwrap();
    let ee = webpki::EndEntityCert::try_from(leaf).unwrap();
    let usage = if server {
        webpki::KeyUsage::server_auth()
    } else {
        webpki::KeyUsage::client_auth()
    };
    ee.verify_for_usage(
        &[webpki::aws_lc_rs::ECDSA_P256_SHA256],
        &[anchor],
        &[],
        UnixTime::since_unix_epoch(Duration::from_secs(at)),
        usage,
        None,
        None,
    )
    .map(|_| ())
}

/// CT-ID-63 chain: webpki (independent of the issuer) accepts the leaf under MK, and only within its profile.
#[test]
fn ct_id_63_webpki_verifies_the_chain_both_halves() {
    let c = card("webpki");
    let other = card("webpki-other");
    // PRESERVE: at issue time, at the skew edge and at the last valid second.
    for at in [c.now, c.now - SKEW_S, c.now + MGMT_LEAF_LIFETIME_S] {
        webpki_verify(c.leaf(), c.mk_cert(), at, true).unwrap();
    }
    // DENY: before notBefore, after notAfter, a client-auth use, and another node's MK as anchor.
    assert!(matches!(
        webpki_verify(c.leaf(), c.mk_cert(), c.now - SKEW_S - 1, true),
        Err(webpki::Error::CertNotValidYet { .. })
    ));
    assert!(matches!(
        webpki_verify(
            c.leaf(),
            c.mk_cert(),
            c.now + MGMT_LEAF_LIFETIME_S + 1,
            true
        ),
        Err(webpki::Error::CertExpired { .. })
    ));
    assert!(
        webpki_verify(c.leaf(), c.mk_cert(), c.now, false).is_err(),
        "serverAuth only"
    );
    assert!(webpki_verify(c.leaf(), other.mk_cert(), c.now, true).is_err());
}

/// A server fixture with SEAM-12's `tls.mgmt` versions, groups and ALPN, which issues tickets so that the client's
/// resumption capability is observable; the production `tls.mgmt` server declines resumption since SEAM-12 0.5
/// (CT-NET-47, `ct_net_47_tls_mgmt_server_*` below). Early data is offered (`max_early_data_size` > 0) only so the
/// client-side refusal is observable.
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

fn server(ck: CertifiedKey, early_data: bool) -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(mgmt_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(Arc::new(ck))));
    cfg.alpn_protocols = MGMT_ALPN.iter().map(|p| p.to_vec()).collect();
    cfg.max_early_data_size = if early_data { 16_384 } else { 0 };
    Arc::new(cfg)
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

/// Runs the handshake to completion or to the first error; then flushes post-handshake messages (tickets).
fn handshake(c: &mut rustls::Connection, s: &mut rustls::Connection) -> Result<(), Error> {
    for _ in 0..16 {
        transfer(c, s);
        s.process_new_packets()?;
        transfer(s, c);
        c.process_new_packets()?;
        if !c.is_handshaking() && !s.is_handshaking() {
            transfer(s, c);
            c.process_new_packets()?;
            return Ok(());
        }
    }
    Err(Error::General("handshake made no progress".into()))
}

fn connect(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> (rustls::Connection, rustls::Connection, Result<(), Error>) {
    let name = ServerName::try_from(MGMT_NAME).unwrap();
    let mut c =
        rustls::Connection::Client(ClientConnection::new(Arc::clone(client), name).unwrap());
    let mut s = rustls::Connection::Server(ServerConnection::new(Arc::clone(server)).unwrap());
    let r = handshake(&mut c, &mut s);
    (c, s, r)
}

/// The certificate error a refused handshake reported; `None` for success or any other kind of failure.
fn invalid_cert(r: Result<(), Error>) -> Option<CertificateError> {
    match r {
        Err(Error::InvalidCertificate(e)) => Some(e),
        _ => None,
    }
}

/// CT-ID-63 handshake, PRESERVE: the pinned client completes TLS 1.3 with ALPN h2 and the hybrid group, data flows,
/// a classical-only client still connects, and a second connection resumes.
#[test]
fn ct_id_63_pinned_client_connects_and_resumes() {
    let c = card("hs");
    let srv = server(c.certified(), false);
    let client = Arc::new(mgmt_client_config(c.pin()).unwrap());
    let (mut cc, mut sc, r) = connect(&client, &srv);
    r.unwrap();
    assert_eq!(cc.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(cc.alpn_protocol(), Some(&b"h2"[..]));
    assert_eq!(
        cc.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768),
        "hybrid preferred"
    );
    assert_eq!(cc.handshake_kind(), Some(HandshakeKind::Full));
    // Application data both ways.
    use std::io::{Read, Write};
    cc.writer().write_all(b"GET /v1/me").unwrap();
    transfer(&mut cc, &mut sc);
    sc.process_new_packets().unwrap();
    let mut got = [0u8; 10];
    sc.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"GET /v1/me");
    sc.writer().write_all(b"200").unwrap();
    transfer(&mut sc, &mut cc);
    cc.process_new_packets().unwrap();
    let mut back = [0u8; 3];
    cc.reader().read_exact(&mut back).unwrap();
    assert_eq!(&back, b"200");

    // Resumption is allowed (§3.13): the same client config resumes against the same server.
    let (cc2, _sc2, r2) = connect(&client, &srv);
    r2.unwrap();
    assert_eq!(cc2.handshake_kind(), Some(HandshakeKind::Resumed));

    // Classical permitted: a client offering only X25519 connects (the pin, not the group, authenticates).
    let mut p: CryptoProvider = mgmt_crypto_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    let classical = with_provider(p, c.pin());
    let (cc3, _sc3, r3) = connect(&Arc::new(classical), &srv);
    r3.unwrap();
    assert_eq!(
        cc3.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519)
    );
}

/// A client config like `mgmt_client_config(pin)` but over `provider` (a test-only variation of the groups).
fn with_provider(provider: CryptoProvider, pin: MgmtPin) -> ClientConfig {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(
            nv_stx_identity::tls::mgmt::MgmtPinVerifier::new(pin),
        ))
        .with_no_client_auth();
    cfg.alpn_protocols = MGMT_ALPN.iter().map(|p| p.to_vec()).collect();
    cfg
}

/// CT-ID-63, the operator's copy of the MK certificate (WP-D0-05 PR-1, `nv-stxctl --ca-file`): ALLOW, the pin it
/// names equals the activation's (NodeId, fingerprint), computed independently by `activate`, and connects to its
/// card; DENY, card B's certificate names a pin card A's chain fails, and a leaf (CN `mgmt.`) or garbage names none.
#[test]
fn ct_id_63_pin_from_the_mk_certificate_both_halves() {
    let a = card("file-a");
    let b = card("file-b");
    let from_a = MgmtPin::from_mk_certificate(&a.chain.chain[1]).unwrap();
    assert_eq!(from_a, a.pin(), "the file names the activation's own pin");
    let srv = server(a.certified(), false);
    let (_c, _s, ok) = connect(&Arc::new(mgmt_client_config(from_a).unwrap()), &srv);
    ok.unwrap();
    let from_b = MgmtPin::from_mk_certificate(&b.chain.chain[1]).unwrap();
    assert_ne!(from_b, from_a);
    let (_c, _s, r) = connect(&Arc::new(mgmt_client_config(from_b).unwrap()), &srv);
    assert_eq!(
        invalid_cert(r),
        Some(CertificateError::ApplicationVerificationFailure),
        "another card's certificate never authenticates this card"
    );
    assert!(matches!(
        MgmtPin::from_mk_certificate(&a.chain.chain[0]),
        Err(TlsConfigError::ChainShape)
    ));
    assert!(matches!(
        MgmtPin::from_mk_certificate(&CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00])),
        Err(TlsConfigError::ChainShape)
    ));
}

/// CT-ID-63 handshake, DENY: the pin and the chain shape (INV-ID-54).
#[test]
fn ct_id_63_pin_and_chain_shape_deny() {
    let a = card("deny-a");
    let b = card("deny-b");
    let srv = server(a.certified(), false);

    // PRESERVE pair: a's own pin connects.
    connect(&Arc::new(mgmt_client_config(a.pin()).unwrap()), &srv)
        .2
        .unwrap();

    // Another node's fingerprint with a's NodeId.
    let wrong_fp = MgmtPin {
        node_id: a.node_id,
        fingerprint: b.id.fingerprint,
    };
    let r = connect(&Arc::new(mgmt_client_config(wrong_fp).unwrap()), &srv).2;
    assert_eq!(
        invalid_cert(r),
        Some(CertificateError::ApplicationVerificationFailure)
    );

    // a's fingerprint with another NodeId: the digest binds the NodeId.
    let wrong_node = MgmtPin {
        node_id: b.node_id,
        fingerprint: a.id.fingerprint,
    };
    let r = connect(&Arc::new(mgmt_client_config(wrong_node).unwrap()), &srv).2;
    assert_eq!(
        invalid_cert(r),
        Some(CertificateError::ApplicationVerificationFailure)
    );

    // A chain of one ([leaf]) and of three ([leaf, MK, MK]) is refused before any key is looked at.
    let key = || Arc::new(KeyStoreTlsKey::new(a.store.clone(), "mtk-1").unwrap());
    let one = server(CertifiedKey::new(vec![a.leaf().clone()], key()), false);
    let three = server(
        CertifiedKey::new(
            vec![a.leaf().clone(), a.mk_cert().clone(), a.mk_cert().clone()],
            key(),
        ),
        false,
    );
    let client = Arc::new(mgmt_client_config(a.pin()).unwrap());
    assert_eq!(
        invalid_cert(connect(&client, &one).2),
        Some(CertificateError::UnknownIssuer)
    );
    assert_eq!(
        invalid_cert(connect(&client, &three).2),
        Some(CertificateError::UnknownIssuer)
    );

    // b's leaf (signed by b's MK) presented under a's MK certificate: the pin matches, the leaf does not verify.
    let mixed = server(
        CertifiedKey::new(
            vec![b.leaf().clone(), a.mk_cert().clone()],
            Arc::new(KeyStoreTlsKey::new(b.store.clone(), "mtk-1").unwrap()),
        ),
        false,
    );
    let e = invalid_cert(connect(&client, &mixed).2);
    assert!(
        matches!(
            e,
            Some(CertificateError::UnknownIssuer | CertificateError::BadSignature)
        ),
        "{e:?}"
    );
}

/// CT-ID-63 handshake, DENY: only SEAM-12's `tls.mgmt` groups; early data is never sent (INV-ID-21).
#[test]
fn ct_id_63_groups_and_early_data() {
    let c = card("groups");
    assert_eq!(
        MGMT_KX_GROUPS.iter().map(|g| g.name()).collect::<Vec<_>>(),
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1
        ],
        "exactly SEAM-12 tls.mgmt, in order"
    );
    let srv = server(c.certified(), true);
    // DENY: a client that offers only secp384r1 shares no group with mgmt-tls-v1.
    let mut p = mgmt_crypto_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::SECP384R1];
    let only384 = with_provider(p, c.pin());
    assert!(connect(&Arc::new(only384), &srv).2.is_err());

    // INV-ID-21: the client config never sends early data, even when a resumed server would accept it.
    let client = Arc::new(mgmt_client_config(c.pin()).unwrap());
    assert!(!client.enable_early_data);
    connect(&client, &srv).2.unwrap();
    let name = ServerName::try_from(MGMT_NAME).unwrap();
    let mut cc = ClientConnection::new(Arc::clone(&client), name).unwrap();
    assert!(
        cc.early_data().is_none(),
        "no 0-RTT writer on a resumable connection"
    );
    let mut cc = rustls::Connection::Client(cc);
    let mut sc = rustls::Connection::Server(ServerConnection::new(Arc::clone(&srv)).unwrap());
    handshake(&mut cc, &mut sc).unwrap();
    assert_eq!(cc.handshake_kind(), Some(HandshakeKind::Resumed));
    if let rustls::Connection::Client(c) = &cc {
        assert!(!c.is_early_data_accepted());
    }
}

/// CT-ID-63 custody: the CertifiedKey holds the store's MTK only, and every issuance has its own key.
#[test]
fn ct_id_63_key_custody() {
    let c = card("custody");
    let other = card("custody-other");
    // DENY: a chain whose leaf is another store's MTK, and a wrong chain length.
    assert!(matches!(
        mgmt_certified_key(other.chain.chain.clone(), c.store.clone(), "mtk-1"),
        Err(TlsConfigError::Rustls(_))
    ));
    assert!(matches!(
        mgmt_certified_key(vec![c.leaf().clone()], c.store.clone(), "mtk-1"),
        Err(TlsConfigError::ChainShape)
    ));
    assert!(matches!(
        mgmt_certified_key(c.chain.chain.clone(), c.store.clone(), "absent"),
        Err(TlsConfigError::KeyStore(KeyStoreError::NotFound))
    ));
    // PRESERVE: the right pair.
    c.certified();
    // One key per issuance: the same MTK name again is refused and the existing key is unchanged.
    let before = c.store.public_key_spki("mtk-1").unwrap();
    let again = issue_mgmt_chain(
        c.store.as_ref(),
        MK_KEY_NAME,
        "mtk-1",
        &c.node_id,
        &sans(),
        IssueTime(c.now),
    );
    assert!(matches!(
        again,
        Err(CertError::KeyStore(KeyStoreError::Exists))
    ));
    assert_eq!(c.store.public_key_spki("mtk-1").unwrap(), before);
    // A renewal under a new name gets a fresh key.
    let renewed = issue_mgmt_chain(
        c.store.as_ref(),
        MK_KEY_NAME,
        "mtk-2",
        &c.node_id,
        &sans(),
        IssueTime(c.now),
    )
    .unwrap();
    assert_ne!(parse(&renewed.chain[0]).public_key().raw, before.as_slice());
    // An issue time before the skew window cannot be encoded.
    assert!(matches!(
        issue_mgmt_chain(
            c.store.as_ref(),
            MK_KEY_NAME,
            "mtk-3",
            &c.node_id,
            &sans(),
            IssueTime(10)
        ),
        Err(CertError::TimeOutOfRange)
    ));
}

// ---- SEAM-12 CT-NET-47: the production tls.mgmt server (nv_stx_net::tls::server_config) with this seam's client ----

/// The card's `mgmt` chain as a SEAM-12 `NodeCertSource`; `None` models a listener without a usable identity.
#[derive(Debug)]
struct MgmtSource(Option<Arc<CertifiedKey>>);

impl nv_stx_net::tls::NodeCertSource for MgmtSource {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        self.0.clone()
    }
}

fn net_server(source: MgmtSource) -> Arc<ServerConfig> {
    Arc::new(
        nv_stx_net::tls::server_config(
            nv_stx_net::tls::TlsPolicyId::Mgmt,
            nv_stx_net::tls::ServerIdentity::Node(Arc::new(source)),
        )
        .unwrap(),
    )
}

/// Connects by IP address (no SNI, as pinned clients do) and returns what the client saw: on a server refusal, the
/// server's alert.
fn connect_by_ip(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> (ClientConnection, Result<(), Error>) {
    let name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)).into());
    let mut c =
        rustls::Connection::Client(ClientConnection::new(Arc::clone(client), name).unwrap());
    let mut s = rustls::Connection::Server(ServerConnection::new(Arc::clone(server)).unwrap());
    let mut r = Err(Error::General("handshake made no progress".into()));
    for _ in 0..16 {
        transfer(&mut c, &mut s);
        if let Err(e) = s.process_new_packets() {
            transfer(&mut s, &mut c);
            r = Err(c.process_new_packets().err().unwrap_or(e));
            break;
        }
        transfer(&mut s, &mut c);
        if let Err(e) = c.process_new_packets() {
            r = Err(e);
            break;
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            transfer(&mut s, &mut c);
            r = c.process_new_packets().map(|_| ());
            break;
        }
    }
    match c {
        rustls::Connection::Client(c) => (c, r),
        rustls::Connection::Server(_) => unreachable!(),
    }
}

/// CT-NET-47 (SEAM-12 0.5, INV-NET-38) PRESERVE: the pinned client with no SNI completes TLS 1.3 with ALPN `h2`
/// against the production `tls.mgmt` server, and a second connection from the same client config is a full handshake
/// that still succeeds under the pin (no resumption on `tls.mgmt`).
#[test]
fn ct_net_47_tls_mgmt_server_serves_the_pin_without_sni_or_resumption() {
    let c = card("net-preserve");
    let srv = net_server(MgmtSource(Some(Arc::new(c.certified()))));
    let client = Arc::new(mgmt_client_config(c.pin()).unwrap());

    let (cc, r) = connect_by_ip(&client, &srv);
    r.unwrap();
    assert_eq!(cc.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(cc.alpn_protocol(), Some(&b"h2"[..]));
    assert_eq!(
        cc.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        cc.peer_certificates().map(<[CertificateDer<'_>]>::len),
        Some(2),
        "[MTK leaf, MK certificate]"
    );
    assert_eq!(cc.handshake_kind(), Some(HandshakeKind::Full));

    // The same client config resumes against a ticket-issuing server (ct_id_63_pinned_client_connects_and_resumes);
    // against tls.mgmt its second connection is full and still verified by the pin.
    let (cc2, r2) = connect_by_ip(&client, &srv);
    r2.unwrap();
    assert_eq!(cc2.handshake_kind(), Some(HandshakeKind::Full));
}

/// CT-NET-47 DENY: a client offering no ALPN, and a server whose source has no certificate, each fail the handshake;
/// with the pinned rustls 0.23.46 the client receives `access_denied` (SEAM-12 §3.6 M0 qualification).
#[test]
fn ct_net_47_tls_mgmt_server_refuses_no_alpn_and_an_empty_source() {
    let c = card("net-deny");
    let srv = net_server(MgmtSource(Some(Arc::new(c.certified()))));
    // PRESERVE pair on the same server.
    let client = Arc::new(mgmt_client_config(c.pin()).unwrap());
    connect_by_ip(&client, &srv).1.unwrap();

    let mut no_alpn = mgmt_client_config(c.pin()).unwrap();
    no_alpn.alpn_protocols.clear();
    let r = connect_by_ip(&Arc::new(no_alpn), &srv).1;
    assert!(
        matches!(
            r,
            Err(Error::AlertReceived(rustls::AlertDescription::AccessDenied))
        ),
        "{r:?}"
    );

    let empty = net_server(MgmtSource(None));
    let r = connect_by_ip(&client, &empty).1;
    assert!(
        matches!(
            r,
            Err(Error::AlertReceived(rustls::AlertDescription::AccessDenied))
        ),
        "{r:?}"
    );
}
