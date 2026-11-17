//! The client's DENY halves (another method, a non-loopback host, another path never yield a client; a redirect, an
//! encoding, an oversized or a late answer is refused) and its ALLOW half (a fake export on an in-test `TcpListener`
//! is read, and the request the fake receives is exactly `GET /metrics`).

use super::*;

use std::io::BufRead as _;
use std::net::{Ipv6Addr, TcpListener};
use std::sync::mpsc;
use std::thread::JoinHandle;

/// A fake export on an ephemeral loopback port: it accepts one connection, reads the request head, answers `answer`
/// and sends the request line it received back through the handle.
fn fake(answer: Vec<u8>) -> (u16, JoinHandle<String>) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut r = std::io::BufReader::new(s.try_clone().unwrap());
        let mut first = String::new();
        r.read_line(&mut first).unwrap();
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        let mut s = s;
        let _ = s.write_all(&answer);
        first
    });
    (port, h)
}

fn client(port: u16) -> DtsClient {
    DtsClient::new("GET", IpAddr::V4(Ipv4Addr::LOCALHOST), port, "/metrics").unwrap()
}

/// DENY: every method but GET, every non-loopback host and every other path is refused at construction.
#[test]
fn deny_another_method_host_or_path_never_yields_a_client() {
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for m in [
        "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "get", "GET ", "",
    ] {
        assert_eq!(
            DtsClient::new(m, lo, DTS_PORT, DTS_PATH),
            Err(ClientRefusal::Method),
            "{m:?}"
        );
    }
    for h in [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 100, 2)),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    ] {
        assert_eq!(
            DtsClient::new("GET", h, DTS_PORT, DTS_PATH),
            Err(ClientRefusal::Host),
            "{h}"
        );
    }
    for p in [
        "/",
        "/metrics/",
        "/metrics?x=1",
        "/api/v1/write",
        "/config",
        "metrics",
        "/METRICS",
        "",
    ] {
        assert_eq!(
            DtsClient::new("GET", lo, DTS_PORT, p),
            Err(ClientRefusal::Path),
            "{p:?}"
        );
    }
}

/// ALLOW: the production client and a loopback test client; the request bytes are `GET /metrics` and nothing else
/// varies but the port.
#[test]
fn allow_the_production_client_reads_only_get_metrics_on_loopback() {
    let c = DtsClient::dts();
    assert_eq!(c.addr(), SocketAddr::from((Ipv4Addr::LOCALHOST, 9100)));
    let req = String::from_utf8(c.request()).unwrap();
    assert!(req.starts_with("GET /metrics HTTP/1.0\r\n"), "{req}");
    assert!(req.contains("\r\nHost: 127.0.0.1:9100\r\n"));
    assert!(req.ends_with("\r\n\r\n"));
    assert!(
        DtsClient::new("GET", IpAddr::V6(Ipv6Addr::LOCALHOST), 1, DTS_PATH).is_ok(),
        "::1 is loopback"
    );
    // bounds only tighten
    let b = c.with_bounds(usize::MAX, Duration::from_secs(3600));
    assert_eq!((b.max_response, b.deadline), (MAX_RESPONSE, READ_DEADLINE));
}

/// ALLOW: a fake export answers 200 and its body comes back; the fake saw exactly `GET /metrics HTTP/1.0`.
#[test]
fn allow_a_fake_export_is_read() {
    let body = "# TYPE x_total counter\nx_total 3\n";
    let (port, h) = fake(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    );
    assert_eq!(client(port).get().unwrap(), body);
    assert_eq!(h.join().unwrap(), "GET /metrics HTTP/1.0\r\n");
}

/// DENY: a redirect is never followed, an encoded or chunked body is refused, and a truncated one too.
#[test]
fn deny_redirects_encodings_and_truncation() {
    let cases: [(&str, FetchError); 5] = [
        (
            "HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/metrics\r\n\r\n",
            FetchError::Status(302),
        ),
        ("HTTP/1.1 500 Oops\r\n\r\n", FetchError::Status(500)),
        (
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nxx",
            FetchError::Malformed("content_encoding"),
        ),
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
            FetchError::Malformed("transfer_encoding"),
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
            FetchError::Malformed("truncated"),
        ),
    ];
    for (answer, want) in cases {
        let (port, h) = fake(answer.as_bytes().to_vec());
        assert_eq!(client(port).get(), Err(want), "{answer:?}");
        h.join().unwrap();
    }
}

/// DENY: an answer past the size bound is refused, never truncated into a reading.
#[test]
fn deny_an_oversized_answer() {
    let mut answer = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    answer.extend(std::iter::repeat_n(b'x', 8 * 1024));
    let (port, h) = fake(answer);
    assert_eq!(
        client(port).with_bounds(4 * 1024, READ_DEADLINE).get(),
        Err(FetchError::TooLarge)
    );
    h.join().unwrap();
}

/// DENY: an export that never answers is a timeout within the deadline, not a hang.
#[test]
fn deny_a_silent_export_times_out() {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel::<()>();
    let h = std::thread::spawn(move || {
        let (_s, _) = l.accept().unwrap();
        let _ = rx.recv_timeout(Duration::from_secs(10));
    });
    let start = Instant::now();
    assert_eq!(
        client(port)
            .with_bounds(MAX_RESPONSE, Duration::from_millis(300))
            .get(),
        Err(FetchError::Timeout)
    );
    assert!(start.elapsed() < Duration::from_secs(3));
    tx.send(()).unwrap();
    h.join().unwrap();
}

/// An export that is not listening is a connect failure with its kind, which is the report's reason.
#[test]
fn a_closed_port_is_a_connect_failure() {
    let port = {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let e = client(port).get().unwrap_err();
    assert_eq!(
        e,
        FetchError::Connect(std::io::ErrorKind::ConnectionRefused)
    );
    assert_eq!(e.to_string(), "connect: connection refused");
}
