//! One `lb.s3` connection of the S3 front end (WP-D0-16 P5-3d-2, plan D2): the handshake as #608 does it, then a
//! keep-alive loop of one head at a time. Each head is read in the head phase (its held-bytes bound, SEAM-07 §3.3
//! 0.5), within the idle deadline before its first byte (60 s; then close, nothing rendered) and the head deadline
//! from that byte (30 s); each request gets its own `RequestId` and its own answer ([`super::Pipeline::answer`]).
//! The connection closes after a response that is not keep-alive (a body not read to its end or chunked,
//! `Connection: close`, a head that did not parse), after [`Limits::requests_per_connection`] requests, or when the client closes.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use nv_stx_errors::Deadline;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_s3::op::SourceAddr;
use nv_stx_types::id::{IdEntropy, RequestKind};
use rustls::HandshakeKind;
use tokio::io::{AsyncBufRead, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroize as _;

use super::warn_gate::WarnGate;
use super::{ConnFacts, Pipeline, Streamed, render};
use crate::serve::LB_S3_NAME;
use crate::serve::gate::{ConnPermit, Gate, Limits};
use crate::serve::respond::{
    self, GET_BODY_SEND_LIMIT, HEAD_MAX, Head, Outcome, SEND_BUFFER_LIMIT, SendBuffer, Tls, drain,
    head_outcome, read_head,
};

/// Whether a request head is a GET, the one answer that streams an object body (its send buffer is raised).
fn is_get(head: &[u8]) -> bool {
    head.starts_with(b"GET ")
}

/// R-E (XO ruling (a), 8 November 2026): runs one request's answer with rustls's send buffer at
/// [`GET_BODY_SEND_LIMIT`] when it is a GET, and sets it back to [`SEND_BUFFER_LIMIT`] when the answer returns, after
/// a body written whole, a GET that failed, or a client gone mid-body alike (each is a return of `answer`); any other
/// request runs at [`SEND_BUFFER_LIMIT`] untouched.
async fn with_get_send_buffer<S: SendBuffer, T>(
    conn: &mut S,
    get: bool,
    answer: impl AsyncFnOnce(&mut S) -> T,
) -> T {
    if get {
        conn.set_send_buffer(GET_BODY_SEND_LIMIT);
    }
    let out = answer(conn).await;
    if get {
        conn.set_send_buffer(SEND_BUFFER_LIMIT);
    }
    out
}

/// How a front-end connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnOutcome {
    /// Before any request: the gate, the first record or the handshake ([`Outcome`]).
    Handshake(Outcome),
    /// The handshake completed without an SNI, which nv-stx-net's resolver refuses: closed, nothing rendered.
    NoSni,
    /// After `requests` answered requests (possibly none), for `why`.
    Closed {
        /// The requests answered.
        requests: usize,
        /// Why the connection closed.
        why: &'static str,
    },
}

/// Writes one WARN-or-above line: through `limit` (SEAM-18: rate-limited, with a suppressed count) when anyone could
/// have raised it, unlimited (`None`) on a connection that served a request whose SigV4 verified.
fn limited(limit: Option<&WarnGate>, emit: impl FnOnce()) {
    match limit {
        Some(g) => g.warn(emit),
        None => emit(),
    }
}

impl ConnOutcome {
    /// Logs the outcome (SEAM-18 fields; never the peer, the SNI or a request byte). `limit`: the budget for a
    /// connection that served no verified request (#1199 review M1), `None` for one that did.
    pub(crate) fn log(self, limit: Option<&WarnGate>) {
        match self {
            ConnOutcome::Handshake(o) => o.log(),
            // any TLS client can leave out the SNI, once per handshake (#1199 review M3)
            ConnOutcome::NoSni => limited(limit, || {
                tracing::error!(
                    listener = LB_S3_NAME,
                    outcome = "no_sni",
                    "lb.s3 handshake completed without SNI; closed with no response"
                );
            }),
            // a close the client did not ask for (T1-37 r5: client-side `transport` refusals with a silent lb log); an
            // unsigned client can cause one at connection rate, so its line is rate-limited (SEAM-18, warn_gate)
            // a client that ended its connection during a streamed GET's body (DLIO drops its prefetched GETs at an
            // epoch end): the client's choice, not a server fault (XO, 12 November 2026)
            ConnOutcome::Closed { requests, why } if why == CLIENT_ABORTED => tracing::info!(
                listener = LB_S3_NAME,
                outcome = why,
                requests,
                "lb.s3 connection aborted: the client ended it during a streamed GET's body"
            ),
            ConnOutcome::Closed { requests, why } if abnormal(why) => limited(limit, || {
                tracing::warn!(
                    listener = LB_S3_NAME,
                    outcome = why,
                    requests,
                    "lb.s3 connection closed by the lb or the transport"
                );
            }),
            ConnOutcome::Closed { requests, why } => tracing::debug!(
                listener = LB_S3_NAME,
                outcome = why,
                requests,
                "lb.s3 connection"
            ),
        }
    }
}

/// A close that neither the client nor the keep-alive rules chose: the transport failed, a write or the head timed
/// out, a stream aborted, or the lb could not go on. `client_closed`, `client_eof`, `idle_timeout`, `request_cap` and
/// `not_keep_alive` are ordinary ends; `head_held_bytes` is a refusal by design (SEAM-07 §3.3).
fn abnormal(why: &str) -> bool {
    matches!(
        why,
        "transport"
            | "write_failed"
            | "head_timeout"
            | "stream_aborted"
            | "head_phase_lost"
            | "request_id_unavailable"
    )
}

/// The outcome of a connection whose client ended it during a streamed GET's body ([`ConnOutcome::log`]: INFO).
const CLIENT_ABORTED: &str = "client_aborted";

/// The outcome of a streamed GET aborted after its head: `client_aborted` when the client ended the connection, else
/// `stream_aborted` (storage's side lost, a client stalled past the idle bound: abnormal, a WARN).
fn aborted_why(client_gone: bool) -> &'static str {
    if client_gone {
        CLIENT_ABORTED
    } else {
        "stream_aborted"
    }
}

/// The client address as CP-021 takes it.
pub(crate) fn source_of(peer: SocketAddr) -> SourceAddr {
    match peer {
        SocketAddr::V4(a) => SourceAddr::V4(a.ip().octets(), a.port()),
        SocketAddr::V6(a) => SourceAddr::V6(a.ip().octets(), a.port()),
    }
}

/// Waits for the next request's first byte. `Ok(false)`: the client closed.
async fn first_byte(tls: &mut Tls) -> std::io::Result<bool> {
    std::future::poll_fn(|cx| {
        Pin::new(&mut *tls)
            .poll_fill_buf(cx)
            .map_ok(|b| !b.is_empty())
    })
    .await
}

/// `close_notify`, then the drain, as #608 closes.
async fn close(tls: Tls, limits: Limits) {
    let mut tls = tls;
    let _ = tokio::time::timeout(limits.respond, tls.shutdown()).await;
    if let Some(tcp) = tls.take(|s| s.into_inner().0.into_inner()) {
        drain(tcp, limits).await;
    }
}

/// One connection of the S3 front end, its outcome logged ([`ConnOutcome::log`]). `permit` holds its place in the gate
/// until the end.
#[allow(
    clippy::too_many_arguments,
    reason = "the accept loop's per-connection inputs, as respond::connection takes them, plus the pipeline"
)]
pub(crate) async fn connection<E: IdEntropy, C: MonotonicClock>(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    gate: Arc<Gate>,
    limits: Limits,
    permit: ConnPermit,
    entropy: E,
    pipeline: Arc<Pipeline<C>>,
) -> ConnOutcome {
    let warns = pipeline.warns;
    // #1199 review M1: whether the connection served a request whose SigV4 verified; its WARN lines are then not
    // spent from the anonymous budget
    let mut signed = false;
    let outcome = serve_conn(
        tcp,
        peer,
        acceptor,
        gate,
        limits,
        permit,
        entropy,
        pipeline,
        &mut signed,
    )
    .await;
    outcome.log((!signed).then_some(warns));
    outcome
}

#[allow(
    clippy::too_many_arguments,
    reason = "connection's inputs, plus whether a verified request was served"
)]
async fn serve_conn<E: IdEntropy, C: MonotonicClock>(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    gate: Arc<Gate>,
    limits: Limits,
    permit: ConnPermit,
    mut entropy: E,
    pipeline: Arc<Pipeline<C>>,
    signed: &mut bool,
) -> ConnOutcome {
    let _permit = permit;
    // boxed, as respond::connection does: the handshake's state is on the heap only while it runs
    let mut tls = match Box::pin(respond::handshake(tcp, acceptor, gate, limits)).await {
        Ok(t) => t,
        Err(o) => return ConnOutcome::Handshake(o),
    };
    // SEAM-07 INV-S3-05: the SNI is read once from the handshake; every request's Host is checked against it
    // (parse_head), and there is no other connection-local namespace
    let (sni, resumed) = match tls.get_mut().map(|s| s.get_ref().1) {
        Some(c) => (
            c.server_name().map(str::to_ascii_lowercase),
            c.handshake_kind() == Some(HandshakeKind::Resumed),
        ),
        None => (None, false),
    };
    let Some(sni) = sni else {
        // SEAM-12 INV-NET-25: nv-stx-net's SniRequired resolver fails such a handshake; defensive close, no fallback
        let _ = tokio::time::timeout(limits.respond, tls.shutdown()).await;
        return ConnOutcome::NoSni;
    };
    let facts = ConnFacts {
        sni,
        source: source_of(peer),
        resumed,
    };
    let mut buf = vec![0u8; HEAD_MAX];
    let mut answered = 0usize;
    loop {
        if answered > 0 {
            // SEAM-07 INV-S3-07: every head is read within the head phase's held-bytes bound, never only the first
            let again = tls.get_mut().is_some_and(|s| s.get_mut().0.head_again());
            if !again {
                close(tls, limits).await;
                return ConnOutcome::Closed {
                    requests: answered,
                    why: "head_phase_lost",
                };
            }
            // SEAM-07 INV-S3-07: §3.3 "Idle keep-alive between requests" bounds the wait for the next first byte, then
            // closes with nothing rendered
            match tokio::time::timeout(limits.idle, first_byte(&mut tls)).await {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => {
                    close(tls, limits).await;
                    return ConnOutcome::Closed {
                        requests: answered,
                        why: "client_closed",
                    };
                }
                Ok(Err(e)) => {
                    return refused_head(tls, answered, &e, (!*signed).then_some(pipeline.warns));
                }
                Err(_) => {
                    close(tls, limits).await;
                    return ConnOutcome::Closed {
                        requests: answered,
                        why: "idle_timeout",
                    };
                }
            }
        }
        // the head deadline runs from the first byte (from the handshake's end for the first request, as #608)
        let started = Instant::now();
        let head = tokio::time::timeout(limits.head, read_head(&mut tls, &mut buf)).await;
        if let Some(s) = tls.get_mut() {
            s.get_mut().0.head_done();
        }
        let len = match head {
            Ok(Ok((Head::Complete | Head::Capped, n))) => n,
            Ok(Ok((Head::Eof, _))) => {
                buf.zeroize();
                close(tls, limits).await;
                return ConnOutcome::Closed {
                    requests: answered,
                    why: "client_closed",
                };
            }
            Ok(Err(e)) => {
                buf.zeroize();
                return refused_head(tls, answered, &e, (!*signed).then_some(pipeline.warns));
            }
            Err(_) => {
                buf.zeroize();
                // an expired head deadline closes the connection (SEAM-07 §3.3, "or close")
                let _ = tokio::time::timeout(limits.respond, tls.shutdown()).await;
                return ConnOutcome::Closed {
                    requests: answered,
                    why: "head_timeout",
                };
            }
        };
        // SEAM-02 INV-DM-24: one RequestId per request from the lb kernel's minter, never a counter or a substitute
        let request_id =
            match nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Lb, RequestKind>(&mut entropy) {
                Ok(id) => id,
                Err(_) => {
                    buf.zeroize();
                    let _ = tokio::time::timeout(limits.respond, tls.shutdown()).await;
                    return ConnOutcome::Closed {
                        requests: answered,
                        why: "request_id_unavailable",
                    };
                }
            };
        let deadline = Deadline::after(started, limits.head);
        // SEAM-07 INV-S3-07: §3.3 "Requests per connection" (0.7) bounds one connection's requests; the last response
        // carries Connection: close
        let last = answered.saturating_add(1) >= limits.requests_per_connection;
        // boxed: one request's future is large, and the connection future must not carry it inline. D37 item C: its
        // steps are timed into a per-request collector while spans are attached (bed_spans, child spans)
        // SEAM-18 INV-TEL-45: the root's trace ID is its RequestId; the root also decides the trace's sampling once
        // (§3.14), and storage honours that from the envelopes
        let root = super::Root {
            id: request_id,
            flags: crate::spans::SPANS.root(&request_id),
        };
        let head = buf.get(..len).unwrap_or_default();
        let (answer, children) = with_get_send_buffer(&mut tls, is_get(head), async |tls| {
            crate::spans::collect(Box::pin(
                pipeline.answer(&facts, head, root, deadline, last, tls),
            ))
            .await
        })
        .await;
        // the head may carry an Authorization value (secret-class, SEAM-08 INV-RPC-19): wiped after its last use. The
        // slice, never the Vec: `Vec::zeroize` also clears it to length 0, and the next head would read into nothing
        buf.as_mut_slice().zeroize();
        answered = answered.saturating_add(1);
        *signed |= answer.stage.authenticated();
        tracing::debug!(
            listener = LB_S3_NAME,
            req = %request_id,
            op = ?answer.op,
            stage = answer.stage.name(),
            status = answer.response.status,
            err.code = answer.code.name(),
            "lb.s3 request"
        );
        // WP-D0-11 PR-4b: the request's span (bed spool only; nothing when no spool is attached)
        crate::spans::SPANS.record_answer(
            &root,
            answer.op,
            started.elapsed(),
            answer.response.status,
            answer.code.name(),
            &children,
        );
        let closing = !answer.keep_alive || last;
        match answer.streamed {
            // a streamed GET stopped after its head: the client must see the body end short of its Content-Length,
            // so the connection is reset (no close_notify that could pass for a clean end) and never reused
            Some(Streamed::Aborted { client_gone }) => {
                if let Some(tcp) = tls.take(|s| s.into_inner().0.into_inner()) {
                    crate::serve::refuse(tcp);
                }
                return ConnOutcome::Closed {
                    requests: answered,
                    why: aborted_why(client_gone),
                };
            }
            // written and flushed by the relay, its head framed with this `closing`
            Some(Streamed::Complete) => {}
            None => {
                let bytes = render::frame(&answer.response, answer.head_only, closing);
                let sent = tokio::time::timeout(limits.respond, async {
                    tls.write_all(&bytes).await?;
                    tls.flush().await
                })
                .await;
                if !matches!(sent, Ok(Ok(()))) {
                    // a client that stops reading causes it: rate-limited (SEAM-18, warn_gate) unless this answer or an
                    // earlier one on the connection was to a verified request (#1199 review M1)
                    let limit = (!*signed).then_some(pipeline.warns);
                    limited(limit, || {
                        tracing::warn!(
                            listener = LB_S3_NAME,
                            req = %request_id,
                            status = answer.response.status,
                            timed_out = sent.is_err(),
                            io.kind = ?sent.as_ref().ok().and_then(|r| r.as_ref().err()).map(std::io::Error::kind),
                            "lb.s3 response write failed"
                        );
                    });
                    return ConnOutcome::Closed {
                        requests: answered,
                        why: "write_failed",
                    };
                }
            }
        }
        if closing {
            close(tls, limits).await;
            return ConnOutcome::Closed {
                requests: answered,
                why: if last {
                    "request_cap"
                } else {
                    "not_keep_alive"
                },
            };
        }
    }
}

/// A head read that failed: the held-bytes refusal closes with no alert (as a refused first record), anything else is
/// the client gone.
fn refused_head(
    tls: Tls,
    answered: usize,
    e: &std::io::Error,
    limit: Option<&WarnGate>,
) -> ConnOutcome {
    if matches!(head_outcome(e), Outcome::HeadRefused(_)) {
        // SEAM-12 INV-NET-18: closed with no alert, nothing rendered (SEAM-07 §3.3)
        if let Some(tcp) = tls.take(|s| s.into_inner().0.into_inner()) {
            crate::serve::refuse(tcp);
        }
        return ConnOutcome::Closed {
            requests: answered,
            why: "head_held_bytes",
        };
    }
    // the client's TCP end between requests without a TLS close_notify (rustls's UnexpectedEof): an ordinary end, as
    // warp's 32 connections at the end of every run on nvstx-bench-x86 (7 November 2026), never a transport failure
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        return ConnOutcome::Closed {
            requests: answered,
            why: "client_eof",
        };
    }
    // any client can cause it (a reset mid-head): rate-limited (SEAM-18, warn_gate) unless the connection served a
    // verified request (#1199 review M1)
    limited(limit, || {
        tracing::warn!(
            listener = LB_S3_NAME,
            requests = answered,
            io.kind = ?e.kind(),
            "lb.s3 head read failed (the transport)"
        );
    });
    ConnOutcome::Closed {
        requests: answered,
        why: "transport",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "test harness")]
mod tests {
    use super::*;

    /// A connection that records every send buffer limit it is given, and whose writes fail once the client is gone.
    #[derive(Default)]
    struct Recorder {
        limits: Vec<usize>,
        client_gone: bool,
    }

    impl SendBuffer for Recorder {
        fn set_send_buffer(&mut self, bytes: usize) {
            self.limits.push(bytes);
        }
    }

    impl Recorder {
        /// One body write: refused once the client is gone, as a reset connection's write is.
        fn write(&mut self) -> std::io::Result<()> {
            if self.client_gone {
                return Err(std::io::ErrorKind::ConnectionReset.into());
            }
            Ok(())
        }
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
    }

    /// R-E (XO ruling (a)): a GET's answer runs at the 1 MiB limit and the connection is back at 16 KiB when it returns:
    /// after a body written whole, after a GET that failed, and after a client gone mid-body. A GET's answer sees the
    /// raised limit while it runs.
    #[test]
    fn a_gets_send_buffer_is_restored_after_the_body_an_error_or_a_client_gone() {
        let rt = rt();
        // the body written whole
        let mut c = Recorder::default();
        let r = rt.block_on(with_get_send_buffer(
            &mut c,
            true,
            async |c: &mut Recorder| {
                assert_eq!(
                    c.limits.last(),
                    Some(&GET_BODY_SEND_LIMIT),
                    "raised while the body streams"
                );
                c.write()
            },
        ));
        assert!(r.is_ok());
        assert_eq!(c.limits, vec![GET_BODY_SEND_LIMIT, SEND_BUFFER_LIMIT]);
        // a GET that fails (a late read error): the answer returns its failure, the limit is restored
        let mut c = Recorder::default();
        let r: Result<(), &str> = rt.block_on(with_get_send_buffer(
            &mut c,
            true,
            async |_: &mut Recorder| Err("late read error"),
        ));
        assert!(r.is_err());
        assert_eq!(c.limits, vec![GET_BODY_SEND_LIMIT, SEND_BUFFER_LIMIT]);
        // a client gone mid-body: the write fails, the answer returns, the limit is restored
        let mut c = Recorder::default();
        let r = rt.block_on(with_get_send_buffer(
            &mut c,
            true,
            async |c: &mut Recorder| {
                c.write()?;
                c.client_gone = true;
                c.write()
            },
        ));
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(c.limits, vec![GET_BODY_SEND_LIMIT, SEND_BUFFER_LIMIT]);
        assert_eq!(c.limits.last(), Some(&SEND_BUFFER_LIMIT));
    }

    /// Any other request leaves the connection's 16 KiB limit untouched (no raise, no set).
    #[test]
    fn only_a_get_raises_the_send_buffer() {
        let rt = rt();
        for head in [
            &b"PUT /b/k HTTP/1.1\r\n"[..],
            b"HEAD /b/k HTTP/1.1\r\n",
            b"DELETE /b/k HTTP/1.1\r\n",
            b"GETX / HTTP/1.1\r\n",
        ] {
            assert!(!is_get(head), "{}", String::from_utf8_lossy(head));
            let mut c = Recorder::default();
            rt.block_on(with_get_send_buffer(
                &mut c,
                is_get(head),
                async |_: &mut Recorder| (),
            ));
            assert!(c.limits.is_empty());
        }
        assert!(is_get(b"GET /b/k HTTP/1.1\r\n"));
        assert_eq!(GET_BODY_SEND_LIMIT, 1024 * 1024);
        assert_eq!(SEND_BUFFER_LIMIT, 16 * 1024);
    }
}

#[cfg(all(test, not(feature = "bed-file-identity")))]
#[allow(clippy::expect_used, reason = "test harness")]
mod abort_outcome_tests {
    use super::*;
    use crate::log::capture::logged;

    /// ALLOW: a connection whose client ended it during a streamed GET's body closes as `client_aborted`, one INFO
    /// line. DENY: any other aborted stream (storage's side lost, a client stalled past the idle bound) still closes as
    /// `stream_aborted`, a WARN.
    #[test]
    fn a_client_abort_closes_at_info_and_any_other_aborted_stream_stays_a_warn() {
        for (client_gone, why, sev) in [
            (true, "client_aborted", "INFO"),
            (false, "stream_aborted", "WARN"),
        ] {
            assert_eq!(aborted_why(client_gone), why);
            let ((), lines) = logged(|| {
                ConnOutcome::Closed {
                    requests: 3,
                    why: aborted_why(client_gone),
                }
                .log(None);
            });
            let r = lines
                .iter()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("a JSON record"))
                .find(|r| r["f"]["outcome"] == why)
                .expect("the connection's close line");
            assert_eq!(r["sev"], sev, "{r}");
        }
    }
}
