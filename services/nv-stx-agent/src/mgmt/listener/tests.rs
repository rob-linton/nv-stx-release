//! `agent.mgmt` over real TLS (WP-D0-05 PR-1). The client side uses only SEAM-13's `mgmt_client_config` with the pin
//! read from the written CA file (`MgmtPin::from_mk_certificate`), never this module's code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use rustls::pki_types::UnixTime;

use nv_stx_errors::map::problem::is_request_id;
use nv_stx_identity::cert::pem_certificates;
use nv_stx_identity::tls::mgmt::{MgmtPin, mgmt_client_config};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use super::*;
use crate::mgmt::identity::{self, NodeIdentity};

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    TmpDir(std::env::temp_dir().join(format!(
        "nvstx-agent-mgmt-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )))
}

static N: AtomicU32 = AtomicU32::new(0);

fn node(d: &TmpDir) -> NodeIdentity {
    let now = UnixTime::now().as_secs();
    let lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7443);
    // harness: a journal flock copied into another test's child can read as held briefly (Store::open_settled)
    for _ in 0..500 {
        match identity::start(&d.0, &identity::sans(&[lo]), now) {
            Err(identity::IdentityError::Journal(s)) if s.contains("another writer") => {
                std::thread::sleep(Duration::from_millis(20));
            }
            r => return r.unwrap(),
        }
    }
    panic!("harness: the journal stayed locked (NO DATA)");
}

fn file_pin(id: &NodeIdentity) -> MgmtPin {
    let certs = pem_certificates(&std::fs::read(&id.ca_file).unwrap()).unwrap();
    MgmtPin::from_mk_certificate(&certs[0]).unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Starts the listener on an ephemeral loopback port (test only) and returns its address.
async fn listen(id: &NodeIdentity) -> SocketAddr {
    let l = bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let addr = l.local_addr().unwrap();
    let cfg = tls_config(Arc::clone(&id.certified)).unwrap();
    tokio::spawn(serve(vec![l], cfg, host(id)));
    addr
}

/// The node realm's session host over the identity's own journal.
fn host(id: &NodeIdentity) -> Arc<ClaimHost> {
    let j: Arc<std::sync::Mutex<dyn crate::bootstrap_store::Journal>> = id.journal.clone();
    Arc::new(ClaimHost::open(j, id.node_id, 1_762_400_000_000).unwrap().0)
}

/// One request over a client built from `pin` with `alpn`; the whole response, or the handshake error.
async fn request(
    addr: SocketAddr,
    pin: MgmtPin,
    alpn: &[&[u8]],
    req: &[u8],
) -> Result<Vec<u8>, io::Error> {
    let mut cfg = mgmt_client_config(pin).unwrap();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = TcpStream::connect(addr).await?;
    let name = ServerName::IpAddress(addr.ip().into());
    let mut tls = TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await?;
    tls.write_all(req).await?;
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    Ok(out)
}

const GET_HEALTH: &[u8] =
    b"GET /v1/health HTTP/1.1\r\nHost: node\r\nAccept: application/json\r\n\r\n";

/// ALLOW: the pin from the node's own CA file completes TLS 1.3, and an unauthenticated `GET /v1/health` is the
/// SEAM-17 §3.8 401 problem with no pass/fail body (CT-MGT-70).
/// DENY: another node's pin, and a client offering only `h2`, never complete a handshake.
#[test]
fn pinned_tls_then_401_and_foreign_pin_or_h2_refused() {
    let (da, db) = (tmp("a"), tmp("b"));
    let (a, b) = (node(&da), node(&db));
    rt().block_on(async {
        let addr = listen(&a).await;
        let resp = request(addr, file_pin(&a), &[b"http/1.1"], GET_HEALTH)
            .await
            .unwrap();
        let text = String::from_utf8(resp).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 401 "), "{head}");
        assert!(head.contains("content-type: application/problem+json"));
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(v["status"], 401);
        assert_eq!(v["code"], "unauthenticated");
        assert_eq!(v["detail_code"], "AUZ_TOKEN_INVALID");
        assert_eq!(v["type"], "urn:nv-stx:problem:unauthenticated");
        assert!(is_request_id(v["request_id"].as_str().unwrap()));
        assert!(
            !body.contains("\"pass\"") && !body.contains("\"fail\""),
            "no health verdict"
        );

        let foreign = request(addr, file_pin(&b), &[b"http/1.1"], GET_HEALTH).await;
        let e = foreign.expect_err("another node's pin must not connect");
        assert!(e.to_string().contains("certificate"), "{e}");

        let h2 = request(addr, file_pin(&a), &[b"h2"], GET_HEALTH).await;
        assert!(h2.is_err(), "h2 only: no application protocol in common");
    });
}

/// DENY: a request that is not HTTP/1.x gets nothing rendered; the connection just closes.
#[test]
fn a_malformed_request_is_closed_without_a_response() {
    let d = tmp("bad");
    let a = node(&d);
    rt().block_on(async {
        let addr = listen(&a).await;
        let resp = request(addr, file_pin(&a), &[b"http/1.1"], b"HELLO\r\n\r\n")
            .await
            .unwrap();
        assert!(resp.is_empty());
    });
}

#[test]
fn request_line_accepts_only_http_1() {
    assert_eq!(
        request_line(b"GET /v1/health HTTP/1.1\r\nHost: x"),
        Some(("GET", "/v1/health"))
    );
    assert_eq!(
        request_line(b"POST /v1/auth/sessions HTTP/1.0"),
        Some(("POST", "/v1/auth/sessions"))
    );
    for bad in [
        &b"GET /v1/health HTTP/2"[..],
        b"get /v1/health HTTP/1.1",
        b"GET v1/health HTTP/1.1",
        b"GET /v1/health",
        b"GET  /v1/health HTTP/1.1",
        b"\xff /x HTTP/1.1",
    ] {
        assert_eq!(request_line(bad), None, "{bad:?}");
    }
}

#[test]
fn bind_failures_carry_their_net_codes() {
    assert_eq!(
        bind_code(&io::Error::from(io::ErrorKind::AddrInUse)),
        Some(net::NET_BIND_PORT_IN_USE)
    );
    assert_eq!(
        bind_code(&io::Error::from(io::ErrorKind::AddrNotAvailable)),
        Some(net::NET_BIND_ADDRESS_ABSENT)
    );
}
