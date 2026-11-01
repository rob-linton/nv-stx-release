//! WP-M0-14 probe P-10 (design note `:211`): the native 30 Hz fast-channel client that the core-only `nv-stxctl`
//! would carry under SEAM-18 OD-TEL-16, built alone so that its stripped size is an upper bound on what it adds to
//! `nv-stxctl`. Test tooling on the pinned stack (SEAM-18 OD-TEL-06 option (B)); never a product runtime.
//!
//! It is a client only, with no server code, so the size it reports is the client's:
//! - QUIC with TLS 1.3 only on the aws-lc-rs provider (SEAM-01 INV-WS-52), ALPN `h3`, no 0-RTT (SEAM-12 INV-NET-06);
//!   the server certificate is pinned as the only root;
//! - a WebTransport session to `/v1/telemetry/racks/fast` with `client_kind = native` semantics (no Origin), the
//!   ticket in a `hello` on the first bidirectional stream, never in the URL (SEAM-12 OD-NET-22 (a); SEAM-18 §3.22,
//!   INV-TEL-29), then `hello-ack`;
//! - each datagram decoded as an NVTF frame with `nv_stx_telemetry::live::frames::NvtfFrame` (SEAM-18 §3.17).
//!
//! `fast_client_probe --addr 127.0.0.1:<port> --cert-der-hex <hex> [--frames N]` reads the session ticket as one hex
//! line on stdin (an S5 value: never on argv, never printed, SEAM-18 INV-TEL-07). It prints one JSON line, then:
//! - `nv-stx-fastclient-done` (exit 0): the session was accepted and N frames decoded with none malformed;
//! - `nv-stx-fastclient-fail:<what>` (exit 1): the session was refused (with the close code) or a frame was malformed;
//! - `nv-stx-fastclient-unhealthy:<why>` (exit 2, NO DATA): a bad argument, no ticket, or no server reached.
//!
//! The paired loopback check runs it against `session_ceiling_probe --serve wt`: the right ticket must decode frames
//! AND a wrong ticket must be refused with close `0x0101`.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout)] // a command-line probe reports its result lines on stdout (SEAM-01 §3.11)

use std::io::BufRead;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_telemetry::live::frames::NvtfFrame;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};
use web_transport_quinn::proto::ConnectRequest;

type Error = Box<dyn std::error::Error + Send + Sync>;

const ALPN_H3: &[u8] = b"h3";
const MAX_HELLO: usize = 4_096;
const FRAMES_DEFAULT: u64 = 90; // three seconds at 30 Hz
const FRAMES_CAP: u64 = 100_000;
const SESSION_WAIT: Duration = Duration::from_secs(5);
const RUN_WAIT: Duration = Duration::from_secs(10);

/// Why a run ended without `done`.
#[derive(Debug, PartialEq, Eq)]
enum Stop {
    /// Exit 1: the product path said no.
    Fail(String),
    /// Exit 2: no data about the product path.
    Unhealthy(String),
}

#[derive(Debug, PartialEq, Eq)]
struct Args {
    addr: SocketAddr,
    cert: Vec<u8>,
    frames: u64,
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i.saturating_add(2))?, 16).ok())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_args(args: &[String]) -> Result<Args, Stop> {
    let value = |name: &str| -> Option<&str> {
        let i = args.iter().position(|a| a == name)?;
        args.get(i.saturating_add(1)).map(String::as_str)
    };
    let bad = |what: &str| Stop::Unhealthy(format!("arg-{what}"));
    let addr: SocketAddr = value("--addr")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| bad("addr"))?;
    // SEAM-12 INV-NET-01: the probe dials loopback only
    if !addr.ip().is_loopback() {
        return Err(bad("addr-not-loopback"));
    }
    let cert = value("--cert-der-hex")
        .and_then(unhex)
        .ok_or_else(|| bad("cert"))?;
    let frames = match value("--frames") {
        None => FRAMES_DEFAULT,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=FRAMES_CAP).contains(n))
            .ok_or_else(|| bad("frames"))?,
    };
    Ok(Args { addr, cert, frames })
}

fn client_config(cert: &[u8]) -> Result<quinn::ClientConfig, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(cert.to_vec()))?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_H3.to_vec()];
    tls.enable_early_data = false; // SEAM-12 INV-NET-06: no 0-RTT
    Ok(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls)?,
    )))
}

fn close_code(e: &web_transport_quinn::SessionError) -> Option<u32> {
    match e {
        web_transport_quinn::SessionError::WebTransportError(
            web_transport_quinn::WebTransportError::Closed(code, _),
        ) => Some(*code),
        _ => None,
    }
}

/// Frame counts of one session.
#[derive(Debug, Default)]
struct Tally {
    ok: u64,
    bad: u64,
    close: Option<u32>,
}

async fn session(a: &Args, ticket: &[u8], t: &mut Tally) -> Result<(), Stop> {
    let unhealthy = |w: &str| Stop::Unhealthy(w.to_owned());
    let cfg = client_config(&a.cert).map_err(|_| unhealthy("tls-config"))?;
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().map_err(|_| unhealthy("bind"))?)
        .map_err(|_| unhealthy("bind"))?;
    ep.set_default_client_config(cfg);
    let conn = tokio::time::timeout(
        SESSION_WAIT,
        ep.connect(a.addr, "localhost")
            .map_err(|_| unhealthy("connect"))?,
    )
    .await
    .map_err(|_| unhealthy("connect-timeout"))?
    .map_err(|_| unhealthy("connect"))?;
    let url: url::Url = "https://localhost/v1/telemetry/racks/fast"
        .parse()
        .map_err(|_| unhealthy("url"))?;
    let s = web_transport_quinn::Session::connect(conn, ConnectRequest::new(url))
        .await
        .map_err(|_| unhealthy("session"))?;
    // the ticket is the first message on the first bidirectional stream (SEAM-12 OD-NET-22 option (a))
    let hello = json!({"type": "hello", "ticket": hex(ticket), "schemas": ["nvtf.1"],
                       "require_unreliable": true});
    let refused = |e: &web_transport_quinn::SessionError, t: &mut Tally| {
        t.close = close_code(e);
        Stop::Fail(format!("refused:{:#06x}", t.close.unwrap_or(0)))
    };
    let (mut send, mut recv) = match s.open_bi().await {
        Ok(p) => p,
        Err(e) => return Err(refused(&e, t)),
    };
    if send.write_all(hello.to_string().as_bytes()).await.is_err() || send.finish().is_err() {
        let e = s.closed().await;
        return Err(refused(&e, t));
    }
    let ack = match tokio::time::timeout(SESSION_WAIT, recv.read_to_end(MAX_HELLO)).await {
        Ok(Ok(b)) => serde_json::from_slice::<Value>(&b).ok(),
        _ => None,
    };
    if ack
        .as_ref()
        .and_then(|v| v.get("type"))
        .and_then(Value::as_str)
        != Some("hello-ack")
    {
        let e = tokio::time::timeout(Duration::from_secs(2), s.closed()).await;
        return Err(match e {
            Ok(e) => refused(&e, t),
            Err(_) => Stop::Fail("no-hello-ack".to_owned()),
        });
    }
    while t.ok < a.frames {
        match s.read_datagram().await {
            Ok(d) => match NvtfFrame::decode(&d) {
                Ok(_) => t.ok = t.ok.saturating_add(1),
                Err(_) => t.bad = t.bad.saturating_add(1),
            },
            Err(e) => return Err(refused(&e, t)),
        }
        if t.bad > 0 {
            break;
        }
    }
    s.close(0, b"done");
    if t.bad > 0 {
        return Err(Stop::Fail("malformed-frame".to_owned()));
    }
    Ok(())
}

fn run(args: &[String]) -> (Result<(), Stop>, Tally) {
    let mut t = Tally::default();
    let a = match parse_args(args) {
        Ok(a) => a,
        Err(s) => return (Err(s), t),
    };
    // the ticket arrives on stdin, never on argv (SEAM-18 INV-TEL-07)
    let ticket = std::io::stdin()
        .lock()
        .lines()
        .next()
        .and_then(Result::ok)
        .and_then(|l| unhex(l.trim()));
    let Some(ticket) = ticket else {
        return (Err(Stop::Unhealthy("no-ticket".to_owned())), t);
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return (Err(Stop::Unhealthy("runtime".to_owned())), t),
    };
    let r = rt.block_on(async {
        match tokio::time::timeout(RUN_WAIT, session(&a, &ticket, &mut t)).await {
            Ok(r) => r,
            Err(_) if t.ok == 0 => Err(Stop::Unhealthy("no-frames-in-time".to_owned())),
            Err(_) => Err(Stop::Fail("frames-stopped".to_owned())),
        }
    });
    (r, t)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (r, t) = run(&args);
    let outcome = match &r {
        Ok(()) => "done".to_owned(),
        Err(Stop::Fail(w)) => format!("fail:{w}"),
        Err(Stop::Unhealthy(w)) => format!("unhealthy:{w}"),
    };
    println!(
        "{}",
        json!({"probe": "P-10 fast client", "frames_ok": t.ok, "frames_bad": t.bad,
               "close_code": t.close, "outcome": outcome})
    );
    match r {
        Ok(()) => {
            println!("nv-stx-fastclient-done");
            ExitCode::SUCCESS
        }
        Err(Stop::Fail(w)) => {
            println!("nv-stx-fastclient-fail:{w}");
            ExitCode::from(1)
        }
        Err(Stop::Unhealthy(w)) => {
            println!("nv-stx-fastclient-unhealthy:{w}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn hex_round_trips_and_rejects_bad_input() {
        assert_eq!(
            unhex(&hex(&[0x00, 0xab, 0xff])),
            Some(vec![0x00, 0xab, 0xff])
        );
        assert_eq!(unhex("abc"), None); // odd length
        assert_eq!(unhex("zz"), None); // not hex
        assert_eq!(unhex(""), None); // empty
    }

    #[test]
    fn args_accept_a_loopback_target_and_default_frames() {
        let a = parse_args(&args(&[
            "--addr",
            "127.0.0.1:4433",
            "--cert-der-hex",
            "3082",
        ]))
        .expect("valid arguments");
        assert_eq!(a.addr, "127.0.0.1:4433".parse().expect("addr"));
        assert_eq!(a.cert, vec![0x30, 0x82]);
        assert_eq!(a.frames, FRAMES_DEFAULT);
    }

    #[test]
    fn args_refuse_a_non_loopback_target_a_bad_cert_and_out_of_range_frames() {
        let base = ["--addr", "127.0.0.1:4433", "--cert-der-hex", "3082"];
        assert_eq!(
            parse_args(&args(&[
                "--addr",
                "10.0.0.1:4433",
                "--cert-der-hex",
                "3082"
            ])),
            Err(Stop::Unhealthy("arg-addr-not-loopback".to_owned()))
        );
        assert_eq!(
            parse_args(&args(&[
                "--addr",
                "127.0.0.1:4433",
                "--cert-der-hex",
                "xyz"
            ])),
            Err(Stop::Unhealthy("arg-cert".to_owned()))
        );
        for f in ["0", "100001", "many"] {
            let mut v = args(&base);
            v.extend(args(&["--frames", f]));
            assert_eq!(
                parse_args(&v),
                Err(Stop::Unhealthy("arg-frames".to_owned())),
                "{f}"
            );
        }
        assert_eq!(
            parse_args(&args(&["--cert-der-hex", "3082"])),
            Err(Stop::Unhealthy("arg-addr".to_owned()))
        );
    }
}
