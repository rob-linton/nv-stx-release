//! The interim `EndpointIdentity` (SEAM-13 §3.18; P4 of the product data path). ALLOW: the issued leaf loads and
//! serves a TLS 1.3 handshake through SEAM-12's `tls.s3` configuration for its alias. Each DENY departs from that case
//! by one input: a leaf under another CA, a CA that is not the pinned one, a leaf for another namespace's alias, an
//! expired leaf, and a key-store key that is not the leaf's. An unknown SNI gets no certificate.
#![cfg(feature = "endpoint")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "support/cluster_pki.rs"]
mod pki;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_identity::endpoint::{EndpointResolver, EndpointSource};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::service_identity::LoadError;
use nv_stx_identity::trust::cert_spki_sha256;
use nv_stx_net::tls::{CertResolver, ServerIdentity, TlsPolicyId, server_config};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection};

const ALIAS: &str = "ns-a.s3.example.test";
const OTHER: &str = "ns-b.s3.example.test";
const KEY: &str = "endpoint-ns-a";
const NOW_S: u64 = 1_800_000_000;

/// The injected time; the handshake's client reads it through [`Fixed`], never the system clock.
fn now_s() -> u64 {
    NOW_S
}

/// The test client's clock: always [`NOW_S`].
#[derive(Debug)]
struct Fixed;

impl TimeProvider for Fixed {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(NOW_S)))
    }
}

/// One endpoint CA, one key store holding the endpoint key, and the files `EndpointSource` names.
struct World {
    ca: pki::Ca,
    store_dir: PathBuf,
    dir: PathBuf,
    spki: Vec<u8>,
}

impl World {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nvstx-endpoint-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let now = now_s();
        let ca = pki::new_endpoint_ca(now - 86_400, now + 86_400 * 30).unwrap();
        let store_dir = dir.join("keys");
        let store = FileKeyStore::create(&store_dir).unwrap();
        let spki = store.generate(KEY).unwrap();
        Self {
            ca,
            store_dir,
            dir,
            spki,
        }
    }

    fn leaf(&self, issuer: &pki::Ca, alias: &str, nb: u64, na: u64) -> Vec<u8> {
        issuer
            .issue_endpoint_leaf(pki::p256_point(&self.spki).unwrap(), alias, nb, na)
            .unwrap()
    }

    /// Writes `ca` and `leaf` and returns the source pinned to `pin`.
    fn source(&self, ca: &[u8], pin: [u8; 32], leaf: &[u8], key: &str) -> EndpointSource {
        let ca_path = self.dir.join("endpoint-ca.pem");
        let chain_path = self.dir.join("endpoint-chain.pem");
        fs::write(&ca_path, pki::cert_pem(ca)).unwrap();
        fs::write(&chain_path, pki::cert_pem(leaf)).unwrap();
        EndpointSource {
            endpoint_ca_spki_sha256: pin,
            endpoint_ca: ca_path,
            endpoint_cert_chain: chain_path,
            key_store: self.store_dir.clone(),
            endpoint_key_name: key.to_owned(),
            endpoint_alias: ALIAS.to_owned(),
        }
    }

    fn pin(&self) -> [u8; 32] {
        cert_spki_sha256(self.ca.cert_der()).unwrap()
    }

    fn good(&self) -> EndpointSource {
        let now = now_s();
        let leaf = self.leaf(&self.ca, ALIAS, now - 300, now + 86_400);
        self.source(self.ca.cert_der(), self.pin(), &leaf, KEY)
    }
}

fn now_ms() -> u64 {
    now_s() * 1000
}

/// Runs a TLS handshake in memory: a client trusting `ca` dials `sni`; Ok when both sides complete.
fn handshake(resolver: EndpointResolver, ca: &[u8], sni: &str) -> Result<(), rustls::Error> {
    let server_cfg = server_config(
        TlsPolicyId::S3,
        ServerIdentity::Endpoints(Arc::new(resolver)),
    )
    .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec())).unwrap();
    let mut client_cfg = ClientConfig::builder_with_details(
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        Arc::new(Fixed),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut client = ClientConnection::new(
        Arc::new(client_cfg),
        ServerName::try_from(sni.to_owned()).unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(Arc::new(server_cfg)).unwrap();
    for _ in 0..10 {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets()?;
        }
        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    Err(rustls::Error::General("handshake did not finish".into()))
}

fn refusal(src: &EndpointSource) -> LoadError {
    EndpointResolver::load(src, now_ms()).unwrap_err()
}

/// ALLOW: the issued leaf loads, answers its alias only, and serves a TLS 1.3 handshake for it.
#[test]
fn allow_the_issued_leaf_serves_tls_for_its_alias() {
    let w = World::new("allow");
    let r = EndpointResolver::load(&w.good(), now_ms()).unwrap();
    assert_eq!(r.alias(), ALIAS);
    assert!(r.resolve(ALIAS).is_some());
    assert!(r.resolve(OTHER).is_none(), "another alias gets nothing");
    assert!(
        format!("{r:?}").contains(ALIAS),
        "Debug shows the alias only"
    );
    handshake(r, w.ca.cert_der(), ALIAS).unwrap();
}

/// DENY (SEAM-12 INV-NET-25): a client dialling another alias gets no certificate; the handshake fails.
#[test]
fn deny_an_unknown_sni_in_the_handshake() {
    let w = World::new("sni");
    let r = EndpointResolver::load(&w.good(), now_ms()).unwrap();
    assert!(handshake(r, w.ca.cert_der(), OTHER).is_err());
}

/// DENY: a leaf issued by another CA does not verify to the pinned endpoint CA.
#[test]
fn deny_a_leaf_not_chained_to_the_endpoint_ca() {
    let w = World::new("other-ca");
    let now = now_s();
    let rogue = pki::new_endpoint_ca(now - 3600, now + 86_400).unwrap();
    let leaf = w.leaf(&rogue, ALIAS, now - 300, now + 86_400);
    let e = refusal(&w.source(w.ca.cert_der(), w.pin(), &leaf, KEY));
    assert_eq!(
        (e.input, e.code),
        ("endpoint_cert_chain", IdCode::CertChainInvalid)
    );
}

/// DENY: a CA file holding another CA than the pinned one, even with a leaf that chains to it.
#[test]
fn deny_an_endpoint_ca_that_is_not_the_pinned_one() {
    let w = World::new("pin");
    let now = now_s();
    let rogue = pki::new_endpoint_ca(now - 3600, now + 86_400).unwrap();
    let leaf = w.leaf(&rogue, ALIAS, now - 300, now + 86_400);
    let e = refusal(&w.source(rogue.cert_der(), w.pin(), &leaf, KEY));
    assert_eq!(e.input, "endpoint_ca");
}

/// DENY: a leaf for another namespace's alias, under the right CA, is refused for this alias.
#[test]
fn deny_a_leaf_for_another_namespace() {
    let w = World::new("other-ns");
    let now = now_s();
    let leaf = w.leaf(&w.ca, OTHER, now - 300, now + 86_400);
    let e = refusal(&w.source(w.ca.cert_der(), w.pin(), &leaf, KEY));
    assert_eq!(e.input, "endpoint_cert_chain");
    assert!(e.reason.contains("alias"), "{e}");
}

/// DENY: a leaf expired at the injected time; the same leaf is accepted inside its window (ALLOW).
#[test]
fn deny_an_expired_leaf_at_the_injected_time() {
    let w = World::new("expired");
    let now = now_s();
    let leaf = w.leaf(&w.ca, ALIAS, now - 7200, now - 3600);
    let src = w.source(w.ca.cert_der(), w.pin(), &leaf, KEY);
    let e = refusal(&src);
    assert_eq!(e.input, "endpoint_cert_chain");
    assert!(EndpointResolver::load(&src, (now - 5400) * 1000).is_ok());
}

/// DENY: the store's named key is not the leaf's; a missing key name is refused too.
#[test]
fn deny_a_key_store_key_that_is_not_the_leafs() {
    let w = World::new("key");
    let store = FileKeyStore::open(&w.store_dir).unwrap();
    store.generate("endpoint-other").unwrap();
    let now = now_s();
    let leaf = w.leaf(&w.ca, ALIAS, now - 300, now + 86_400);
    let e = refusal(&w.source(w.ca.cert_der(), w.pin(), &leaf, "endpoint-other"));
    assert_eq!(
        (e.input, e.code),
        ("key_store", IdCode::KeyPossessionFailed)
    );
    let e = refusal(&w.source(w.ca.cert_der(), w.pin(), &leaf, "absent"));
    assert_eq!(e.input, "key_store");
}

/// DENY: an alias that is not a lowercase DNS name (uppercase, wildcard) is refused before any file is trusted.
#[test]
fn deny_an_alias_that_is_not_a_lowercase_dns_name() {
    let w = World::new("alias");
    for bad in ["NS-A.s3.example.test", "*.s3.example.test", "", "a..b"] {
        let mut src = w.good();
        src.endpoint_alias = bad.to_owned();
        assert_eq!(refusal(&src).input, "endpoint_alias", "{bad:?}");
    }
}
