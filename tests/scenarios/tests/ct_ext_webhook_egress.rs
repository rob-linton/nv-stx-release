//! S4.23 slice 2 piece A: the broker's `https-webhook-v1` egress (`nv_stx_extension::broker::egress::WebhookEgress`,
//! host method 0x0011 of SEAM-16 §3.24, SEAM-12 E-12) against a real TLS 1.3 sink in this process.
//!
//! Oracles independent of the code under test: rcgen issues the sink's CA and leaf; the sink is a plain rustls server
//! that records the bytes it receives; the signature is checked with the signer's receiver half (`webhook::verify`,
//! itself held to the independent Python reference by `ct_ext_webhook_v1`). The egress policy here admits loopback
//! only (production refuses it, a unit test in the crate shows that): everything else is the production path.
//!
//! - ALLOW: a destination of the binding's namespace gets one POST to its path, with the body byte for byte, the three
//!   signature headers, a signature that verifies under the destination's key, and the grant owned by the binding.
//! - DENY: a 302 is answered as 302 and never followed (the sink sees one connection); a destination of another
//!   namespace is refused before any dial (the sink sees none); a server whose certificate does not chain to the
//!   operator's anchors gets no request (the TLS handshake fails, `EXT_DEPENDENCY_UNAVAILABLE`).

#![allow(clippy::unwrap_used)] // test harness; SEAM-01 §3.11

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_extension::broker::egress::{
    Egress, EgressNet, PROFILE_HTTPS_WEBHOOK_V1, WebhookDestination, WebhookDestinations,
    WebhookEgress,
};
use nv_stx_extension::broker::webhook::{self, WebhookHeaders};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_net::egress::{EgressOwner, EgressPermit, EgressPolicy, Resolve, ResolvedDestination};
use nv_stx_net::error::{EgressDenial, NetError};
use nv_stx_net::tls::{ClientTlsPolicy, client_config};
use nv_stx_types::generation::ConfigGeneration;
use nv_stx_types::id::{BindingId, NamespaceId};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const KEY: &[u8] = b"webhook-signing-key-0123456789ab";
const NOW_S: u64 = 1_800_000_000;

/// Admits loopback only, and records the owner each dial was asked for.
struct LoopbackOnly(Mutex<Vec<EgressOwner>>);

impl EgressPolicy for LoopbackOnly {
    fn authorize(
        &self,
        owner: &EgressOwner,
        dest: &ResolvedDestination,
    ) -> Result<EgressPermit, NetError> {
        self.0.lock().unwrap().push(*owner);
        if dest.addr().ip().is_loopback() {
            Ok(EgressPermit::for_resolved(dest))
        } else {
            Err(NetError::EgressDenied {
                reason: EgressDenial::Forbidden,
            })
        }
    }
}

struct NoResolve;

impl Resolve for NoResolve {
    fn resolve(&self, _name: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Err(std::io::Error::other("literal destinations only"))
    }
}

/// A CA and a leaf for `127.0.0.1` (an IP SAN) signed by it.
struct Pki {
    ca: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

fn pki() -> Pki {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    Pki {
        ca: ca.der().clone(),
        leaf: leaf.der().clone(),
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    }
}

/// One TLS 1.3 sink on loopback that answers `status` (with a `Location` on a 3xx) to the first request, and records
/// what it received; `None` when the handshake failed.
fn sink(p: &Pki, status: &'static str) -> (SocketAddr, TcpListener, Receiver<Option<Vec<u8>>>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![p.leaf.clone()], p.key.clone_key())
            .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = channel();
    let accept = l.try_clone().unwrap();
    std::thread::spawn(move || {
        let Ok((tcp, _)) = accept.accept() else {
            return;
        };
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut got = Vec::new();
        let mut b = [0u8; 1];
        while !got.ends_with(b"\r\n\r\n") {
            match tls.read(&mut b) {
                Ok(1) => got.push(b[0]),
                _ => {
                    let _ = tx.send(None);
                    return;
                }
            }
        }
        let head = String::from_utf8_lossy(&got).to_ascii_lowercase();
        let len: usize = head
            .split("\r\n")
            .find_map(|h| h.strip_prefix("content-length: "))
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        tls.read_exact(&mut body).unwrap();
        got.extend_from_slice(&body);
        let answer = format!(
            "HTTP/1.1 {status}\r\nLocation: https://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = tls.write_all(answer.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
        let _ = tx.send(Some(got));
    });
    (addr, l, rx)
}

fn ns(n: u8) -> NamespaceId {
    let mut b = [0u8; 16];
    b[15] = n;
    NamespaceId::from_bytes(b).unwrap()
}

fn binding() -> BindingId {
    BindingId::from_bytes([0x42; 16]).unwrap()
}

/// The egress of `binding()` in namespace 1, trusting `anchor`, with `dests` as `(name, namespace, url)`.
fn egress(
    anchor: &CertificateDer<'static>,
    dests: &[(&str, u8, String)],
    policy: Arc<LoopbackOnly>,
) -> WebhookEgress {
    let items = dests
        .iter()
        .map(|(n, s, u)| WebhookDestination::new(n, ns(*s), u, KEY.to_vec()).unwrap())
        .collect();
    let set = WebhookDestinations::new(ConfigGeneration::new(1).unwrap(), items).unwrap();
    let tls = client_config(ClientTlsPolicy::External, std::slice::from_ref(anchor)).unwrap();
    WebhookEgress::new(
        Arc::new(set),
        binding(),
        ns(1),
        EgressNet {
            policy,
            resolver: Arc::new(NoResolve),
            tls: Some(Arc::new(tls)),
            now_s: Arc::new(|| NOW_S),
            io_timeout: Duration::from_secs(5),
        },
    )
}

/// The value of header `name` (lower case) in `head`; a missing header fails the test.
fn header<'a>(head: &'a str, name: &str) -> &'a str {
    head.split("\r\n")
        .find_map(|h| {
            let (k, v) = h.split_once(": ")?;
            k.eq_ignore_ascii_case(name).then_some(v)
        })
        .unwrap()
}

fn policy() -> Arc<LoopbackOnly> {
    Arc::new(LoopbackOnly(Mutex::new(Vec::new())))
}

#[test]
fn a_destination_of_the_namespace_gets_one_signed_post() {
    let p = pki();
    let (addr, _l, rx) = sink(&p, "204 No Content");
    let pol = policy();
    let e = egress(
        &p.ca,
        &[("ops-hook", 1, format!("https://{addr}/in/nv"))],
        Arc::clone(&pol),
    );
    let body = br#"{"specversion":"1.0","id":"0a0b","type":"com.nv-stx.object.committed"}"#;
    assert_eq!(
        e.request(PROFILE_HTTPS_WEBHOOK_V1, "ops-hook", "0a0b", body, soon()),
        Ok(204)
    );
    let got = rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
    let split = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&got[..split]).unwrap();
    let sent = &got[split + 4..];
    assert!(head.starts_with("POST /in/nv HTTP/1.1\r\n"), "{head}");
    assert_eq!(header(head, "host"), addr.to_string());
    assert_eq!(header(head, "content-type"), "application/json");
    assert_eq!(sent, body, "the body is sent byte for byte");
    let h = WebhookHeaders {
        id: header(head, webhook::HEADER_ID).to_owned(),
        timestamp: header(head, webhook::HEADER_TIMESTAMP).to_owned(),
        signature: header(head, webhook::HEADER_SIGNATURE).to_owned(),
    };
    assert_eq!(
        (h.id.as_str(), h.timestamp.as_str()),
        ("0a0b", "1800000000")
    );
    // the receiver's check, under the destination's key: the signature is over exactly the bytes sent
    assert_eq!(webhook::verify(KEY, &h, sent, NOW_S), Ok(()));
    assert_eq!(
        webhook::verify(b"another-key-another-key-xx", &h, sent, NOW_S),
        Err(webhook::WebhookError::Signature)
    );
    // SEAM-12 INV-NET-28: the dial was asked for under the binding's own grant
    assert_eq!(
        pol.0.lock().unwrap().as_slice(),
        &[EgressOwner::Binding(binding())]
    );
}

/// DENY (SEAM-16 §3.24, SEAM-12 INV-NET-28): a redirect is the answer, never followed.
#[test]
fn a_redirect_is_answered_and_never_followed() {
    let p = pki();
    let (addr, l, rx) = sink(&p, "302 Found");
    let e = egress(
        &p.ca,
        &[("ops-hook", 1, format!("https://{addr}/in"))],
        policy(),
    );
    assert_eq!(
        e.request(PROFILE_HTTPS_WEBHOOK_V1, "ops-hook", "ev-1", b"{}", soon()),
        Ok(302)
    );
    assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap().is_some());
    // nothing dialled again: the listener has no second connection waiting
    l.set_nonblocking(true).unwrap();
    assert!(l.accept().is_err(), "a second connection was made");
}

/// DENY (SEAM-16 INV-EXT-15): a destination of another namespace is refused as if it did not exist, and nothing is
/// dialled.
#[test]
fn another_namespaces_destination_is_never_dialled() {
    let p = pki();
    let (addr, l, _rx) = sink(&p, "204 No Content");
    let pol = policy();
    let e = egress(
        &p.ca,
        &[("theirs", 2, format!("https://{addr}/in"))],
        Arc::clone(&pol),
    );
    assert_eq!(
        e.request(PROFILE_HTTPS_WEBHOOK_V1, "theirs", "ev-1", b"{}", soon()),
        Err(ExtError::CapabilityDenied)
    );
    assert!(
        pol.0.lock().unwrap().is_empty(),
        "the policy was never asked"
    );
    l.set_nonblocking(true).unwrap();
    assert!(l.accept().is_err(), "a connection was made");
}

/// DENY: a server whose certificate does not chain to the operator's anchors gets no request: the handshake fails and
/// the call is `EXT_DEPENDENCY_UNAVAILABLE`.
#[test]
fn a_server_outside_the_anchors_gets_no_request() {
    let p = pki();
    let other = pki();
    let (addr, _l, rx) = sink(&p, "204 No Content");
    let e = egress(
        &other.ca,
        &[("ops-hook", 1, format!("https://{addr}/in"))],
        policy(),
    );
    assert_eq!(
        e.request(PROFILE_HTTPS_WEBHOOK_V1, "ops-hook", "ev-1", b"{}", soon()),
        Err(ExtError::DependencyUnavailable)
    );
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), None);
}

/// S4.23 piece B (review M1 of piece A), DENY: a destination that accepts the connection and never answers ends the
/// request at its deadline (`EXT_DEPENDENCY_UNAVAILABLE`), not after the 5 s I/O timeout of this egress.
#[test]
fn a_silent_destination_ends_at_the_deadline() {
    let p = pki();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    // accepts and holds the connection, sending nothing
    let held = std::thread::spawn(move || l.accept().map(|(s, _)| s));
    let e = egress(
        &p.ca,
        &[("ops-hook", 1, format!("https://{addr}/in"))],
        policy(),
    );
    let start = Instant::now();
    assert_eq!(
        e.request(
            PROFILE_HTTPS_WEBHOOK_V1,
            "ops-hook",
            "ev-1",
            b"{}",
            start + Duration::from_millis(300)
        ),
        Err(ExtError::DependencyUnavailable)
    );
    let took = start.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
    drop(held.join().unwrap());
}

/// A deadline no test here reaches but the silent one.
fn soon() -> Instant {
    Instant::now() + Duration::from_secs(10)
}
