//! In-process tests of the `kms-mtls-v1` / `hybrid-kms@1` TLS profile (WP-M0-10 task 1).
//!
//! Handshakes run between a `rustls` client and server in the same process, pumped through byte
//! buffers (no sockets). Certificates and keys are generated **in memory per test run** with
//! `rcgen` on aws-lc-rs and are never written anywhere. Every refusal (DENY) is paired with a
//! successful handshake (PRESERVE) in the same test, so a refusal can never pass vacuously.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::sync::Arc;

// The `mgmt-tls-v1` reporting variant is test tooling behind feature `mgmt-report` (S0.19, XO condition): its tests
// run under `cargo test -p nv-stx-identity --all-features` (or `--features mgmt-report`).
#[cfg(feature = "mgmt-report")]
use nv_stx_identity::tls::mgmt::{MGMT_KX_GROUPS, mgmt_crypto_provider};
use nv_stx_identity::tls::{
    DowngradeDetail, PeerAuthAlg, TlsProfile, TlsProfileError, kms_client_config,
    kms_crypto_provider, kms_server_config, verify_negotiated,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection,
};

const SERVER_NAME: &str = "kms.test";

/// One test PKI: a P-384 CA and P-256 leaves for a server and a client (SEAM-13 §3.13 M1).
struct Pki {
    roots: Arc<RootCertStore>,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: Vec<u8>,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: Vec<u8>,
}

impl Pki {
    fn new() -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = ca_cert.der().clone();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf = |name: &str| {
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let params = CertificateParams::new(vec![name.to_string()]).unwrap();
            let cert = params.signed_by(&key, &issuer).unwrap();
            (
                vec![cert.der().clone(), ca_der.clone()],
                key.serialize_der(),
            )
        };
        let (server_chain, server_key) = leaf(SERVER_NAME);
        let (client_chain, client_key) = leaf("storage.test");

        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        Pki {
            roots: Arc::new(roots),
            server_chain,
            server_key,
            client_chain,
            client_key,
        }
    }

    fn server_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_key.clone()))
    }

    fn client_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.client_key.clone()))
    }

    fn kms_server(&self) -> ServerConfig {
        kms_server_config(
            self.server_chain.clone(),
            self.server_key(),
            Arc::clone(&self.roots),
        )
        .unwrap()
    }

    fn kms_client(&self) -> ClientConfig {
        kms_client_config(
            Arc::clone(&self.roots),
            self.client_chain.clone(),
            self.client_key(),
        )
        .unwrap()
    }

    /// A server with a custom provider (for negative cases), still requiring client certificates.
    fn custom_server(&self, provider: CryptoProvider, tickets: usize) -> ServerConfig {
        let provider = Arc::new(provider);
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::clone(&self.roots), provider.clone())
                .build()
                .unwrap();
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(self.server_chain.clone(), self.server_key())
            .unwrap();
        cfg.send_tls13_tickets = tickets;
        cfg
    }

    /// A client with a custom provider (for negative cases).
    fn custom_client(&self, provider: CryptoProvider) -> ClientConfig {
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(Arc::clone(&self.roots))
            .with_client_auth_cert(self.client_chain.clone(), self.client_key())
            .unwrap()
    }
}

/// A provider identical to the KMS one except for the listed groups and suites.
fn provider_with(
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    suites: Vec<rustls::SupportedCipherSuite>,
) -> CryptoProvider {
    CryptoProvider {
        kx_groups: groups,
        cipher_suites: suites,
        ..kms_crypto_provider()
    }
}

/// Moves pending TLS records from one side to the other.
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

/// Runs the handshake to completion or to the first error (either side).
fn handshake(
    client: &mut rustls::Connection,
    server: &mut rustls::Connection,
) -> Result<(), String> {
    for _ in 0..16 {
        transfer(client, server);
        server
            .process_new_packets()
            .map_err(|e| format!("server: {e}"))?;
        transfer(server, client);
        client
            .process_new_packets()
            .map_err(|e| format!("client: {e}"))?;
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    Err("handshake made no progress".into())
}

fn connect(
    client: ClientConfig,
    server: ServerConfig,
) -> (rustls::Connection, rustls::Connection, Result<(), String>) {
    let name = ServerName::try_from(SERVER_NAME).unwrap();
    let mut c = rustls::Connection::Client(ClientConnection::new(Arc::new(client), name).unwrap());
    let mut s = rustls::Connection::Server(ServerConnection::new(Arc::new(server)).unwrap());
    let r = handshake(&mut c, &mut s);
    (c, s, r)
}

/// Sends `msg` from client to server after the handshake and returns what the server read.
fn exchange(c: &mut rustls::Connection, s: &mut rustls::Connection, msg: &[u8]) -> Vec<u8> {
    c.writer().write_all(msg).unwrap();
    transfer(c, s);
    s.process_new_packets().unwrap();
    let mut got = vec![0u8; msg.len()];
    s.reader().read_exact(&mut got).unwrap();
    got
}

/// Asserts that a successful KMS session works end to end (the PRESERVE half of every test).
fn assert_kms_session_works(pki: &Pki) {
    let (mut c, mut s, r) = connect(pki.kms_client(), pki.kms_server());
    r.unwrap();
    assert_eq!(exchange(&mut c, &mut s, b"HELLO nvkms/1"), b"HELLO nvkms/1");
    verify_negotiated(&c, TlsProfile::KmsMtlsV1).unwrap();
    verify_negotiated(&s, TlsProfile::KmsMtlsV1).unwrap();
}

#[test]
fn ct_key_05_hybrid_profile_handshake_succeeds() {
    let pki = Pki::new();
    let (mut c, mut s, r) = connect(pki.kms_client(), pki.kms_server());
    r.unwrap();
    assert_eq!(exchange(&mut c, &mut s, b"HELLO nvkms/1"), b"HELLO nvkms/1");
    for side in [&c, &s] {
        let n = verify_negotiated(side, TlsProfile::KmsMtlsV1).unwrap();
        assert_eq!(n.profile, TlsProfile::KmsMtlsV1);
        assert_eq!(n.tls_version, 0x0304);
        assert_eq!(n.cipher_suite, 0x1302);
        assert_eq!(n.kx_group, 0x11EC);
        assert!(n.pq_key_establishment);
        // CT-ID-27: hybrid key exchange is never reported as PQ authentication.
        assert_eq!(n.peer_auth_alg, PeerAuthAlg::EcdsaP256);
        assert!(!n.pq_peer_authentication);
        assert!(!n.resumed);
    }
}

#[test]
fn ct_key_05_classical_only_client_refused() {
    let pki = Pki::new();
    let client = pki.custom_client(provider_with(
        vec![aws_lc_rs::kx_group::X25519],
        vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
    ));
    let (_c, mut s, r) = connect(client, pki.kms_server());
    let err = r.unwrap_err();
    assert!(
        err.starts_with("server:"),
        "the KMS server must refuse: {err}"
    );
    // No application data reaches the server.
    let mut buf = [0u8; 1];
    assert!(s.reader().read(&mut buf).is_err());
    assert_kms_session_works(&pki);
}

#[test]
fn ct_key_05_other_suite_refused() {
    let pki = Pki::new();
    let client = pki.custom_client(provider_with(
        vec![aws_lc_rs::kx_group::X25519MLKEM768],
        vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
    ));
    let (_c, _s, r) = connect(client, pki.kms_server());
    assert!(r.unwrap_err().starts_with("server:"));
    assert_kms_session_works(&pki);
}

#[test]
fn ct_key_05_classical_only_server_refused() {
    let pki = Pki::new();
    let server = pki.custom_server(
        provider_with(
            vec![aws_lc_rs::kx_group::X25519],
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        ),
        0,
    );
    let (c, _s, r) = connect(pki.kms_client(), server);
    assert!(
        r.is_err(),
        "a KMS client must not complete with a classical-only server"
    );
    assert!(c.is_handshaking());
    assert_kms_session_works(&pki);
}

#[test]
fn ct_id_30_verify_negotiated_rejects_downgrade() {
    let pki = Pki::new();
    // Both sides permit only a classical group: the handshake itself succeeds...
    let classical = || {
        provider_with(
            vec![aws_lc_rs::kx_group::X25519],
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        )
    };
    let (c, s, r) = connect(
        pki.custom_client(classical()),
        pki.custom_server(classical(), 0),
    );
    r.unwrap();
    // ...but the post-handshake profile check refuses it on both sides.
    for side in [&c, &s] {
        let err = verify_negotiated(side, TlsProfile::KmsMtlsV1).unwrap_err();
        assert_eq!(err.code(), "ID_PROFILE_DOWNGRADE");
        assert_eq!(
            err,
            TlsProfileError::Downgrade(DowngradeDetail::Mismatch {
                tls_version: u16::from(ProtocolVersion::TLSv1_3),
                cipher_suite: 0x1302,
                kx_group: u16::from(NamedGroup::X25519),
            })
        );
    }
    assert_kms_session_works(&pki);
}

#[test]
fn ct_id_30_verify_negotiated_rejects_unfinished_handshake() {
    let pki = Pki::new();
    let name = ServerName::try_from(SERVER_NAME).unwrap();
    let c = rustls::Connection::Client(
        ClientConnection::new(Arc::new(pki.kms_client()), name).unwrap(),
    );
    let err = verify_negotiated(&c, TlsProfile::KmsMtlsV1).unwrap_err();
    assert_eq!(err, TlsProfileError::Downgrade(DowngradeDetail::Incomplete));
    assert_kms_session_works(&pki);
}

#[test]
fn ct_key_06_no_early_data_no_tickets() {
    let pki = Pki::new();
    let server = pki.kms_server();
    assert_eq!(server.max_early_data_size, 0);
    assert_eq!(server.send_tls13_tickets, 0);
    let client = pki.kms_client();
    assert!(!client.enable_early_data);

    // DENY: a full KMS session with data exchanged delivers no session ticket.
    let (mut c, mut s, r) = connect(client, server);
    r.unwrap();
    assert_eq!(exchange(&mut c, &mut s, b"ping"), b"ping");
    s.writer().write_all(b"pong").unwrap();
    transfer(&mut s, &mut c);
    c.process_new_packets().unwrap();
    let rustls::Connection::Client(cc) = &c else {
        panic!("client side")
    };
    assert_eq!(cc.tls13_tickets_received(), 0);

    // Falsification: a ticket-issuing server is detected by the same counter.
    let ticketing = pki.custom_server(kms_crypto_provider(), 2);
    let plain_client = pki.custom_client(kms_crypto_provider());
    let (mut c2, mut s2, r2) = connect(plain_client, ticketing);
    r2.unwrap();
    assert_eq!(exchange(&mut c2, &mut s2, b"ping"), b"ping");
    s2.writer().write_all(b"pong").unwrap();
    transfer(&mut s2, &mut c2);
    c2.process_new_packets().unwrap();
    let rustls::Connection::Client(cc2) = &c2 else {
        panic!("client side")
    };
    assert!(
        cc2.tls13_tickets_received() >= 1,
        "the counter must see tickets when they are sent"
    );
}

#[test]
fn ct_key_06_tls12_cannot_reach_the_kms_server() {
    let pki = Pki::new();
    match rustls::ALL_VERSIONS
        .iter()
        .find(|v| v.version == ProtocolVersion::TLSv1_2)
    {
        // DENY when TLS 1.2 is compiled in (some other workspace member may enable `tls12`).
        Some(tls12) => {
            let client =
                ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                    .with_protocol_versions(&[*tls12])
                    .unwrap()
                    .with_root_certificates(Arc::clone(&pki.roots))
                    .with_client_auth_cert(pki.client_chain.clone(), pki.client_key())
                    .unwrap();
            let (_c, _s, r) = connect(client, pki.kms_server());
            assert!(r.is_err(), "a TLS 1.2 client must be refused");
        }
        // Without the `tls12` feature no TLS 1.2 configuration can exist at all.
        None => assert!(
            rustls::ALL_VERSIONS
                .iter()
                .all(|v| v.version == ProtocolVersion::TLSv1_3)
        ),
    }
    assert_kms_session_works(&pki);
}

#[test]
fn ct_id_kms_requires_client_certificate() {
    let pki = Pki::new();
    let anonymous = ClientConfig::builder_with_provider(Arc::new(kms_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(Arc::clone(&pki.roots))
        .with_no_client_auth();
    let (_c, _s, r) = connect(anonymous, pki.kms_server());
    assert!(r.unwrap_err().starts_with("server:"), "mTLS is required");
    assert_kms_session_works(&pki);
}

#[test]
fn ct_id_kms_rejects_untrusted_server_chain() {
    let trusted = Pki::new();
    let foreign = Pki::new();
    // The client trusts `trusted`; the server presents a leaf from `foreign`.
    let server = foreign.kms_server();
    let (_c, _s, r) = connect(trusted.kms_client(), server);
    assert!(
        r.unwrap_err().starts_with("client:"),
        "untrusted server chain must be refused"
    );
    assert_kms_session_works(&trusted);
}

#[test]
fn ct_id_kms_rejects_untrusted_client_chain() {
    let trusted = Pki::new();
    let foreign = Pki::new();
    // The server trusts `trusted`; the client presents a leaf from `foreign` (and trusts `trusted`).
    let client = kms_client_config(
        Arc::clone(&trusted.roots),
        foreign.client_chain.clone(),
        foreign.client_key(),
    )
    .unwrap();
    let (_c, _s, r) = connect(client, trusted.kms_server());
    assert!(
        r.unwrap_err().starts_with("server:"),
        "untrusted client chain must be refused"
    );
    assert_kms_session_works(&trusted);
}

#[test]
fn ct_id_27_peer_auth_alg_from_real_certificates() {
    let p256 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let ed = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = |k: &KeyPair| {
        CertificateParams::new(vec!["x.test".to_string()])
            .unwrap()
            .self_signed(k)
            .unwrap()
            .der()
            .clone()
    };
    assert_eq!(
        PeerAuthAlg::from_leaf_certificate(&cert(&p256)),
        PeerAuthAlg::EcdsaP256
    );
    assert_eq!(
        PeerAuthAlg::from_leaf_certificate(&cert(&p384)),
        PeerAuthAlg::EcdsaP384
    );
    assert_eq!(
        PeerAuthAlg::from_leaf_certificate(&cert(&ed)),
        PeerAuthAlg::Unknown
    );
    assert_eq!(
        PeerAuthAlg::from_leaf_certificate(&CertificateDer::from(vec![0x30, 0x00])),
        PeerAuthAlg::Unknown
    );
    for alg in [
        PeerAuthAlg::EcdsaP256,
        PeerAuthAlg::EcdsaP384,
        PeerAuthAlg::Unknown,
    ] {
        assert!(!alg.is_post_quantum());
    }
}

/// A provider on the `mgmt-tls-v1` key-exchange group set (or the listed subset of it, for a client the profile
/// permits), with this file's test PKI: the KMS signature set, because the test CA is P-384 and the `mgmt` profile's
/// own P-256-only chain rules are not what CT-ID-27 checks (they are CT-ID-63's).
#[cfg(feature = "mgmt-report")]
fn mgmt_groups(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> CryptoProvider {
    CryptoProvider {
        kx_groups: groups,
        signature_verification_algorithms: kms_crypto_provider().signature_verification_algorithms,
        ..mgmt_crypto_provider()
    }
}

/// CT-ID-27 (classical half): on `mgmt-tls-v1` (hybrid preferred, classical permitted) a session that negotiated a
/// classical group is reported as classical by both sides (`pq_key_establishment = false`, the group's own code point),
/// and the same session fails the `kms-mtls-v1` check (DENY: classical is never a hybrid pass). PRESERVE: a client
/// offering the whole group set gets X25519MLKEM768 and both sides report hybrid key establishment. Peer
/// authentication is ECDSA and never reported as post-quantum in either case (INV-ID-29).
#[cfg(feature = "mgmt-report")]
#[test]
fn ct_id_27_mgmt_profile_reports_classical_and_hybrid() {
    let pki = Pki::new();
    let server = || pki.custom_server(mgmt_groups(MGMT_KX_GROUPS.to_vec()), 0);

    let (c, s, r) = connect(
        pki.custom_client(mgmt_groups(MGMT_KX_GROUPS.to_vec())),
        server(),
    );
    r.unwrap();
    for side in [&c, &s] {
        let n = verify_negotiated(side, TlsProfile::MgmtTlsV1).unwrap();
        assert_eq!(n.profile, TlsProfile::MgmtTlsV1);
        assert_eq!(n.tls_version, 0x0304);
        assert_eq!(n.kx_group, 0x11EC);
        assert!(n.pq_key_establishment);
        assert_eq!(n.peer_auth_alg, PeerAuthAlg::EcdsaP256);
        assert!(!n.pq_peer_authentication);
    }

    for (group, code) in [
        (aws_lc_rs::kx_group::X25519, 0x001D_u16),
        (aws_lc_rs::kx_group::SECP256R1, 0x0017),
    ] {
        let (c, s, r) = connect(pki.custom_client(mgmt_groups(vec![group])), server());
        r.unwrap();
        for side in [&c, &s] {
            let n = verify_negotiated(side, TlsProfile::MgmtTlsV1).unwrap();
            assert_eq!(n.profile, TlsProfile::MgmtTlsV1);
            assert_eq!(n.tls_version, 0x0304);
            assert_eq!(n.kx_group, code);
            assert!(!n.pq_key_establishment, "classical group {code:#06x}");
            assert_eq!(n.peer_auth_alg, PeerAuthAlg::EcdsaP256);
            assert!(!n.pq_peer_authentication);
            match verify_negotiated(side, TlsProfile::KmsMtlsV1) {
                Err(TlsProfileError::Downgrade(DowngradeDetail::Mismatch { kx_group, .. })) => {
                    assert_eq!(kx_group, code);
                }
                other => panic!("kms-mtls-v1 must refuse a classical session: {other:?}"),
            }
        }
    }
}

/// DENY: a TLS 1.3 session on a classical group outside the `mgmt-tls-v1` set (secp384r1) is not reported as that
/// profile; PRESERVE: X25519 against the same server is.
#[cfg(feature = "mgmt-report")]
#[test]
fn ct_id_27_mgmt_profile_refuses_a_group_outside_its_set() {
    let pki = Pki::new();
    let server = || {
        pki.custom_server(
            mgmt_groups(vec![
                aws_lc_rs::kx_group::SECP384R1,
                aws_lc_rs::kx_group::X25519,
            ]),
            0,
        )
    };
    let (c, _s, r) = connect(
        pki.custom_client(mgmt_groups(vec![aws_lc_rs::kx_group::SECP384R1])),
        server(),
    );
    r.unwrap();
    match verify_negotiated(&c, TlsProfile::MgmtTlsV1) {
        Err(TlsProfileError::Downgrade(DowngradeDetail::Mismatch { kx_group, .. })) => {
            assert_eq!(kx_group, 0x0018);
        }
        other => panic!("secp384r1 is not an mgmt-tls-v1 group: {other:?}"),
    }
    let (c, _s, r) = connect(
        pki.custom_client(mgmt_groups(vec![aws_lc_rs::kx_group::X25519])),
        server(),
    );
    r.unwrap();
    assert_eq!(
        verify_negotiated(&c, TlsProfile::MgmtTlsV1)
            .unwrap()
            .kx_group,
        0x001D
    );
}

#[test]
fn no_key_log_on_either_side() {
    let pki = Pki::new();
    let server = pki.kms_server();
    let client = pki.kms_client();
    for label in [
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
        "SERVER_TRAFFIC_SECRET_0",
        "EXPORTER_SECRET",
    ] {
        assert!(!server.key_log.will_log(label), "{label}");
        assert!(!client.key_log.will_log(label), "{label}");
    }
}
