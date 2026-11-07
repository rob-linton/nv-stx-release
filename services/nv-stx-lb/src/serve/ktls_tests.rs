//! Operator q44 R-C: the kTLS switch after the `lb.s3` handshake. DENY: a connection the lb may not hand to the kernel
//! (kTLS not offered, or no secret extraction) stays on rustls and still serves. ALLOW: with both, the traffic keys
//! go to the kernel where it has the `tls` ULP (else the connection stays on rustls: `Unavailable`), and a request and
//! its response cross byte-exact either way. A request pipelined right behind the client's Finished is never lost:
//! rustls was handed no byte of it, so the kernel decrypts it. The close is close_notify then a FIN on both paths
//! (RFC 8446 §6.1; on kTLS [`close_notify`]'s `sendmsg`), and a close_notify the socket can no longer send is an
//! error, never a panic.

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::super::gate::{Gate, Limits};
use super::super::respond::handshake;
use super::super::tests::{acceptor_with, connector, name};
use super::*;

/// One handshake through `respond::handshake` (the lb's own path), then `switch` with `allowed` (the product passes
/// `ktls::offered()`, and builds the configuration with secret extraction exactly when it is); the client sends
/// `request` right behind its Finished and reads `reply` back, then reads to the end.
struct Trip {
    /// How the switch ended.
    how: Switch,
    /// What the server read.
    got: Vec<u8>,
    /// What the client read back.
    back: Vec<u8>,
    /// The server's shutdown (close_notify, then the FIN).
    closed: Result<(), ErrorKind>,
    /// The client's end of the stream: `Ok(0)` is a clean EOF, which rustls reports only after the server's
    /// close_notify (a bare FIN is `UnexpectedEof`).
    eof: Result<usize, ErrorKind>,
}

fn round_trip(extract: bool, allowed: bool, request: &'static [u8], reply: &'static [u8]) -> Trip {
    crate::session::tests::rt().block_on(async move {
        let (acceptor, issuer) = acceptor_with(extract);
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (tcp, peer) = l.accept().await.expect("accept");
            let limits = Limits::s3();
            let gate = Gate::new(limits);
            let _permit = gate.admit(peer.ip()).expect("admitted");
            let Ok(mut tls) = handshake(tcp, acceptor, gate, limits).await else {
                panic!("the handshake");
            };
            tls.flush().await.expect("flush the tickets");
            let (mut s, how) = switch(tls, allowed).expect("switch");
            let mut got = vec![0u8; request.len()];
            s.read_exact(&mut got).await.expect("the request");
            s.write_all(reply).await.expect("the reply");
            s.flush().await.expect("flush");
            let closed = s.shutdown().await.map_err(|e| e.kind());
            (how, got, closed)
        });
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let mut c = connector(&issuer)
            .connect(name(), tcp)
            .await
            .expect("client handshake");
        c.write_all(request).await.expect("send");
        c.flush().await.expect("flush");
        let mut back = vec![0u8; reply.len()];
        tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut back))
            .await
            .expect("in time")
            .expect("the reply");
        let mut rest = Vec::new();
        let eof = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut rest))
            .await
            .expect("the end in time")
            .map_err(|e| e.kind());
        let (how, got, closed) = server.await.expect("server");
        Trip {
            how,
            got,
            back,
            closed,
            eof,
        }
    })
}

const REQUEST: &[u8] = b"GET /bucket/key HTTP/1.1\r\nHost: bed.s3.local\r\n\r\n";
const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

// DENY: not offered (`NVSTX_KTLS=0`, which also builds the configuration without secret extraction, serve.rs): rustls
// keeps the connection, nothing is extracted, and it still serves byte-exact, with or without extraction configured
#[test]
fn a_connection_the_lb_may_not_hand_over_stays_on_rustls() {
    for extract in [false, true] {
        let t = round_trip(extract, false, REQUEST, REPLY);
        assert_eq!(t.how, Switch::NotOffered, "extract {extract}");
        assert_eq!(
            (t.got.as_slice(), t.back.as_slice()),
            (REQUEST, REPLY),
            "extract {extract}"
        );
        assert_eq!((t.closed, t.eof), (Ok(()), Ok(0)), "extract {extract}");
    }
}

// ALLOW: offered with secret extraction: the keys go to the kernel where it has the `tls` ULP, and the request
// pipelined behind the client's Finished and the reply both cross byte-exact, then the client reads a clean EOF (the
// kernel sent close_notify); without the ULP the connection stays on rustls (`Unavailable`) and still serves
#[test]
fn an_offered_connection_moves_to_the_kernel_and_serves_byte_exact() {
    let t = round_trip(true, true, REQUEST, REPLY);
    assert!(
        matches!(t.how, Switch::Kernel | Switch::Unavailable),
        "{:?}",
        t.how
    );
    assert_eq!((t.got.as_slice(), t.back.as_slice()), (REQUEST, REPLY));
    assert_eq!(
        (t.closed, t.eof),
        (Ok(()), Ok(0)),
        "close_notify, then the FIN ({:?})",
        t.how
    );
}

// DENY: a close_notify the socket cannot send is an error the caller gets back, never a panic or a SIGPIPE: a
// listening TCP socket (EPIPE; `MSG_NOSIGNAL`, else this test process would die of SIGPIPE) and a descriptor that is no
// socket (ENOTSOCK). Each descriptor stays the caller's and is closed by its own drop. (A kTLS socket whose write side
// is already shut accepts a second alert on this kernel, which is why the stream sends it at most once.)
#[test]
fn a_close_notify_the_socket_cannot_send_is_an_error_not_a_panic() {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let e = close_notify(listener.as_fd()).expect_err("a listening socket sends nothing");
    assert_eq!(e.raw_os_error(), Some(libc::EPIPE), "{e}");
    let file = std::fs::File::open("/dev/null").expect("open");
    let e = close_notify(file.as_fd()).expect_err("no socket");
    assert_eq!(e.raw_os_error(), Some(libc::ENOTSOCK), "{e}");
    drop((listener, file));
}
