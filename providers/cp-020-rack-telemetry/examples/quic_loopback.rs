//! WP-M0-14 task 1 smoke prototype: the pinned QUIC / WebTransport stack (quinn + web-transport-quinn, SEAM-18
//! OD-TEL-06, XO option (B)) on loopback. Test tooling (MASTER_PLAN §9.2.19); selection note
//! `PLANS/implementation/notes/WP-M0-14-quic-stack-selection.md`.
//!
//! It proves the pin works on this host's target, not that the stack is qualified: qualification (card session,
//! datagram size over the real path, browsers, close codes) is the M0 probe list P-10..P-13 and P-30 in the WP-M0-14
//! design note. Run with `cargo run -p nv-stx-cp-020-rack-telemetry --features quic --example quic_loopback`; it
//! prints one JSON line and exits non-zero on the first failed check.
//!
//! Checks, all on 127.0.0.1 with SNI `localhost` (SEAM-12 INV-NET-01: no wildcard bind; this tooling binds through
//! quinn directly because `nv_stx_net::bind::Binder` does not exist yet):
//! - a: the QUIC handshake completes with rustls on the aws-lc-rs provider, TLS 1.3 only;
//! - b: the negotiated ALPN is `h3`;
//! - c: a 1,100-byte QUIC DATAGRAM (the NVTF limit, SEAM-18 §3.21) is echoed intact on a raw connection;
//! - d: that connection reports `max_datagram_size() >= 1100`;
//! - e: a WebTransport session (HTTP/3 extended CONNECT) is accepted; the client sends a ticket placeholder as the
//!   first message on its first bidirectional stream and the server reads it before any datagram (SEAM-12 OD-NET-22
//!   (a): never in the URL); a 1,100-byte session datagram travels client to server and back intact;
//! - f: a client offering only ALPN `h2` is refused (paired negative of b);
//! - g: the server's TLS config refuses early data (`max_early_data_size == 0`, SEAM-12 INV-NET-06).

#![forbid(unsafe_code)]
#![allow(clippy::print_stdout)] // a command-line probe reports its result line on stdout (SEAM-01 §3.11)

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use web_transport_quinn::proto::ConnectRequest;

type Error = Box<dyn std::error::Error + Send + Sync>;

const ALPN_H3: &[u8] = b"h3";
const NVTF_MAX: usize = 1_100;
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
/// Placeholder bytes standing in for the SEAM-18 session ticket (test value; no real credential).
const TICKET: &[u8] = b"nvstx-test-ticket-placeholder";
const SESSION_PATH: &str = "https://localhost/v1/telemetry/session";

fn fail(what: &str) -> Error {
    format!("check failed: {what}").into()
}

fn main() -> Result<(), Error> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run())
}

struct Material {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

/// A throwaway self-signed certificate made in memory for this run (rcgen on aws-lc-rs); nothing is written to disk.
fn material() -> Result<Material, Error> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
    Ok(Material {
        cert: cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
    })
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn server_tls(m: &Material) -> Result<rustls::ServerConfig, Error> {
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![m.cert.clone()],
            PrivateKeyDer::Pkcs8(m.key.clone_key()),
        )?;
    tls.alpn_protocols = vec![ALPN_H3.to_vec()];
    // SEAM-12 INV-NET-06: no 0-RTT on any listener, QUIC included.
    tls.max_early_data_size = 0;
    Ok(tls)
}

fn client_config(m: &Material, alpn: &[u8]) -> Result<quinn::ClientConfig, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(m.cert.clone())?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    Ok(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls)?,
    )))
}

async fn timed<T>(
    what: &str,
    f: impl std::future::Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    tokio::time::timeout(STEP_TIMEOUT, f)
        .await
        .map_err(|_| fail(&format!("{what}: timed out")))?
}

fn alpn_of(conn: &quinn::Connection) -> Option<Vec<u8>> {
    conn.handshake_data()?
        .downcast::<HandshakeData>()
        .ok()?
        .protocol
}

fn pattern(len: usize, seed: u8) -> Bytes {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap_or(0) ^ seed)
        .collect::<Vec<u8>>()
        .into()
}

async fn run() -> Result<(), Error> {
    let m = material()?;
    let tls = server_tls(&m)?;
    let early_data_refused = tls.max_early_data_size == 0;
    if !early_data_refused {
        return Err(fail("g: server TLS allows early data"));
    }
    let server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let loopback: SocketAddr = "127.0.0.1:0".parse()?;
    let server = quinn::Endpoint::server(server_config, loopback)?;
    let server_addr = server.local_addr()?;
    let server_task = tokio::spawn(serve(server));

    let mut client = quinn::Endpoint::client(loopback)?;
    client.set_default_client_config(client_config(&m, ALPN_H3)?);

    // a, b, c, d: raw QUIC connection with datagrams.
    let conn = timed("a: handshake", async {
        Ok(client.connect(server_addr, "localhost")?.await?)
    })
    .await?;
    if alpn_of(&conn).as_deref() != Some(ALPN_H3) {
        return Err(fail("b: negotiated ALPN is not h3"));
    }
    let max_dgram = conn
        .max_datagram_size()
        .ok_or_else(|| fail("d: peer does not accept datagrams"))?;
    if max_dgram < NVTF_MAX {
        return Err(fail(&format!(
            "d: max_datagram_size {max_dgram} < {NVTF_MAX}"
        )));
    }
    let payload = pattern(NVTF_MAX, 0);
    conn.send_datagram(payload.clone())?;
    let echoed = timed("c: datagram echo", async {
        Ok(conn.read_datagram().await?)
    })
    .await?;
    if echoed != payload {
        return Err(fail("c: echoed datagram differs"));
    }
    conn.close(0u32.into(), b"done");

    // e: WebTransport session, ticket on the first bidi stream, then a session datagram round trip.
    let conn = timed("e: handshake", async {
        Ok(client.connect(server_addr, "localhost")?.await?)
    })
    .await?;
    let session_max = timed("e: webtransport", webtransport_client(conn)).await?;

    // f: ALPN h2 only must be refused.
    client.set_default_client_config(client_config(&m, b"h2")?);
    let refused =
        match tokio::time::timeout(STEP_TIMEOUT, client.connect(server_addr, "localhost")?).await {
            Ok(Ok(_)) => false,
            Ok(Err(_)) => true,
            Err(_) => return Err(fail("f: handshake neither completed nor failed")),
        };
    if !refused {
        return Err(fail("f: a client without ALPN h3 was accepted"));
    }

    let server_result = timed("server task", async { server_task.await? }).await?;
    client.wait_idle().await;
    println!(
        "{{\"result\":\"pass\",\"stack\":\"quinn 0.11.12 + web-transport-quinn 0.13.2 (rustls aws-lc-rs)\",\
         \"checks\":{{\"a_handshake_tls13_aws_lc_rs\":true,\"b_alpn_h3\":true,\"c_datagram_1100\":true,\
         \"d_max_datagram_size\":{max_dgram},\"e_webtransport_ticket_first_bidi_and_datagram_1100\":true,\
         \"e_session_max_datagram_size\":{session_max},\"f_alpn_h2_refused\":true,\
         \"g_early_data_refused\":{early_data_refused}}},\"server\":\"{server_result}\"}}"
    );
    Ok(())
}

/// Client half of check e. Returns the session's `max_datagram_size()`.
async fn webtransport_client(conn: quinn::Connection) -> Result<usize, Error> {
    let url: url::Url = SESSION_PATH.parse()?;
    let session = web_transport_quinn::Session::connect(conn, ConnectRequest::new(url)).await?;
    // SEAM-12 OD-NET-22: default (a), the ticket is the first message on the first bidirectional stream, before any
    // datagram.
    let (mut send, mut recv) = session.open_bi().await?;
    send.write_all(TICKET).await?;
    send.finish()?;
    let ack = recv.read_to_end(4_096).await?;
    let mut expected = b"ticket-ok:".to_vec();
    expected.extend_from_slice(TICKET);
    if ack != expected {
        return Err(fail(
            "e: server did not echo the ticket it read from the first bidi stream",
        ));
    }
    let session_max = session.max_datagram_size();
    if session_max < NVTF_MAX {
        return Err(fail(&format!(
            "e: session max_datagram_size {session_max} < {NVTF_MAX}"
        )));
    }
    let payload = pattern(NVTF_MAX, 0x5a);
    session.send_datagram(payload.clone())?;
    let back = session.read_datagram().await?;
    if back != payload {
        return Err(fail("e: session datagram differs"));
    }
    session.close(0, b"done");
    Ok(session_max)
}

/// Server side: the raw datagram echo, then the WebTransport session, then the refused handshake.
async fn serve(server: quinn::Endpoint) -> Result<String, Error> {
    // raw QUIC: echo one datagram
    let incoming = server
        .accept()
        .await
        .ok_or_else(|| fail("server: endpoint closed"))?;
    let conn = incoming.await?;
    let d = conn.read_datagram().await?;
    conn.send_datagram(d)?;
    let _ = conn.closed().await;

    // WebTransport: accept the CONNECT for the expected path only, take the ticket, then echo one datagram
    let incoming = server
        .accept()
        .await
        .ok_or_else(|| fail("server: endpoint closed"))?;
    let conn = incoming.await?;
    let request = web_transport_quinn::Request::accept(conn).await?;
    if request.connect().url.path() != "/v1/telemetry/session" {
        request.reject(http::StatusCode::NOT_FOUND).await?;
        return Err(fail("server: unexpected session path"));
    }
    let session = request.ok().await?;
    let (mut send, mut recv) = session.accept_bi().await?;
    let ticket = recv.read_to_end(4_096).await?;
    if ticket != TICKET {
        send.write_all(b"ticket-bad").await?;
        send.finish()?;
        return Err(fail("server: first bidi stream did not carry the ticket"));
    }
    // Echo exactly what was read, so the client can verify the bytes travelled on this stream.
    let mut ack = b"ticket-ok:".to_vec();
    ack.extend_from_slice(&ticket);
    send.write_all(&ack).await?;
    send.finish()?;
    let d = session.read_datagram().await?;
    session.send_datagram(d)?;
    let _ = session.closed().await;

    // f: the third handshake must fail on the server too
    let incoming = server
        .accept()
        .await
        .ok_or_else(|| fail("server: endpoint closed"))?;
    let third = incoming.await;
    Ok(if third.is_err() {
        "refused_alpn_h2".to_owned()
    } else {
        "accepted_alpn_h2".to_owned()
    })
}
