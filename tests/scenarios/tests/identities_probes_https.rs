//! WP-D1-09 tasks 2 and 3 over real HTTPS: the management client (`nv_stx_scenarios::mgmt::HttpsClient`) against a
//! loopback TLS server, so the probes' and the identity steps' real adapter is exercised, not only their doubles.
//!
//! - the readiness probe sends the session token as a bearer and reads `/v1/readiness`;
//! - the agent's concealed 404 for an unrouted path (no identity route is registered on main) makes the identity run
//!   `Unsupported` after one request, with nothing created and so nothing to tear down;
//! - a server whose certificate the given CA did not sign is unreachable (per SEAM-01 §3.20, `NoData`), never healthy.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code; SEAM-01 §3.11

use nv_stx_scenarios::identity::{SyntheticIdentities, create};
use nv_stx_scenarios::mgmt::{Endpoint, HttpsClient, Secret};
use nv_stx_scenarios::probes::{AgentReadiness, gate};
use nv_stx_scenarios::s3load::{http1, tls};
use nv_stx_testkit::evidence::{HealthProbe, Outcome, ProbeRecord, ProbeResult};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const TOKEN: &str = "nvx1a_LOOPBACKSESSIONTOKEN0123456789";

/// A CA and a leaf for 127.0.0.1 it signed.
fn pki() -> (
    CertificateDer<'static>,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_der = ca_params.self_signed(&ca_key).unwrap().der().clone();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    (
        ca_der.clone(),
        vec![leaf.der().clone(), ca_der],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

/// What the server saw of one request.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    target: String,
    authorization: Option<String>,
    idempotency_key: Option<String>,
    body: Vec<u8>,
}

/// A one-request-per-connection HTTPS server answering `answer(method, target)`.
async fn serve(
    answer: fn(&str, &str) -> (u16, String),
) -> (u16, CertificateDer<'static>, Arc<Mutex<Vec<Seen>>>) {
    let (ca, chain, key) = pki();
    let acceptor = TlsAcceptor::from(tls::server(chain, key).unwrap());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let log = log.clone();
            tokio::spawn(async move {
                let Ok(s) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut r = BufReader::new(s);
                let Ok(Some(raw)) = http1::read_head(&mut r).await else {
                    return;
                };
                let h = http1::parse_request(&raw).unwrap();
                let len: usize =
                    http1::header(&h.headers, "content-length").map_or(0, |v| v.parse().unwrap());
                let mut body = vec![0; len];
                r.read_exact(&mut body).await.unwrap();
                log.lock().unwrap().push(Seen {
                    method: h.method.clone(),
                    target: h.target.clone(),
                    authorization: http1::header(&h.headers, "authorization").map(str::to_owned),
                    idempotency_key: http1::header(&h.headers, "idempotency-key")
                        .map(str::to_owned),
                    body,
                });
                let (status, b) = answer(&h.method, &h.target);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                    b.len()
                );
                let mut s = r.into_inner();
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (port, ca, seen)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn client(port: u16, ca: CertificateDer<'static>) -> HttpsClient {
    HttpsClient::new(
        Endpoint::parse(&format!("https://127.0.0.1:{port}")).unwrap(),
        tls::client(vec![ca]).unwrap(),
        Secret::new(TOKEN.into()).unwrap(),
    )
}

fn agent(method: &str, target: &str) -> (u16, String) {
    match (method, target) {
        ("GET", "/v1/readiness") => (
            200,
            r#"{"management":{"ready":true,"listeners":["agent.mgmt"]},"data":{"ready":false,"state":"unconfigured","reasons":[]}}"#
                .into(),
        ),
        // the agent's answer to a verified caller on a path with no registry row (SEAM-17 INV-MGT-05)
        _ => (
            404,
            r#"{"type":"about:blank","title":"Not Found","status":404,"code":"not_found"}"#.into(),
        ),
    }
}

#[test]
fn the_readiness_probe_sends_the_bearer_and_is_healthy() {
    rt().block_on(async {
        let (port, ca, seen) = serve(agent).await;
        let p = AgentReadiness {
            client: client(port, ca),
            require_data: false,
            timeout: Duration::from_secs(10),
        };
        let r = p.probe().await;
        assert_eq!(r, ProbeResult::Healthy {});
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            (seen[0].method.as_str(), seen[0].target.as_str()),
            ("GET", "/v1/readiness")
        );
        assert_eq!(
            seen[0].authorization.as_deref(),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        // data readiness required: the same agent is unhealthy
        let p = AgentReadiness {
            require_data: true,
            ..p
        };
        assert!(matches!(p.probe().await, ProbeResult::Unhealthy { .. }));
    });
}

#[test]
fn the_agents_concealed_404_makes_the_identities_unsupported() {
    rt().block_on(async {
        let (port, ca, seen) = serve(agent).await;
        let c = client(port, ca);
        let plan = SyntheticIdentities::new(7, "it1").unwrap();
        let mut saved = 0;
        let r = create(&plan, &c, &mut |_: &[_]| {
            saved += 1;
            Ok(())
        })
        .await;
        assert_eq!(r.outcome(), Outcome::Unsupported);
        assert!(r.created.is_empty() && r.credentials.is_empty());
        assert_eq!(saved, 0);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(
            (seen[0].method.as_str(), seen[0].target.as_str()),
            ("POST", "/v1/tenants")
        );
        assert_eq!(
            seen[0].authorization.as_deref(),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        assert_eq!(
            seen[0].idempotency_key.as_deref(),
            Some("scn-it1-0000000000000007-tenant")
        );
        let body: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
        assert_eq!(body["name"], plan.tenant);
    });
}

#[test]
fn a_server_the_ca_did_not_sign_is_unreachable() {
    rt().block_on(async {
        let (port, _ca, seen) = serve(agent).await;
        let (other_ca, _, _) = pki();
        let p = AgentReadiness {
            client: client(port, other_ca),
            require_data: false,
            timeout: Duration::from_secs(10),
        };
        let r = p.probe().await;
        assert!(
            matches!(&r, ProbeResult::Unreachable { transport } if transport.contains("TLS")),
            "{r:?}"
        );
        assert!(seen.lock().unwrap().is_empty());
        let rec = ProbeRecord {
            name: p.name().to_owned(),
            result: r,
        };
        assert_eq!(gate(&[rec]), Some(Outcome::NoData));
    });
}
