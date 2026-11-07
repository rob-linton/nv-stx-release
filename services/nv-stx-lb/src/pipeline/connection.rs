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
use crate::serve::ktls::{self, S3Stream};
use crate::serve::respond::{self, HEAD_MAX, Head, Outcome, drain, head_outcome, read_head};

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

/// The client address as CP-021 takes it.
pub(crate) fn source_of(peer: SocketAddr) -> SourceAddr {
    match peer {
        SocketAddr::V4(a) => SourceAddr::V4(a.ip().octets(), a.port()),
        SocketAddr::V6(a) => SourceAddr::V6(a.ip().octets(), a.port()),
    }
}

/// Waits for the next request's first byte. `Ok(false)`: the client closed.
async fn first_byte(tls: &mut S3Stream) -> std::io::Result<bool> {
    std::future::poll_fn(|cx| {
        Pin::new(&mut *tls)
            .poll_fill_buf(cx)
            .map_ok(|b| !b.is_empty())
    })
    .await
}

/// `close_notify` (on kTLS too, as an alert record, operator q44 R-C), then the drain, as #608 closes.
async fn close(tls: S3Stream, limits: Limits) {
    let mut tls = tls;
    let _ = tokio::time::timeout(limits.respond, tls.shutdown()).await;
    if let Some(tcp) = tls.into_tcp() {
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
    // operator q44 R-C: only a configuration that lets rustls give up its keys may hand the connection over; any other
    // stays on rustls (rustls refuses the extraction only after the connection was taken)
    let ktls_allowed = acceptor.config().enable_secret_extraction && ktls::offered();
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
    // operator q44 R-C: rustls's last handshake records (its TLS 1.3 session tickets) go out first, then the traffic
    // keys move to the kernel's TLS when every precondition holds (`ktls::switch`); otherwise the connection stays on
    // rustls, as before
    let flushed = tokio::time::timeout(limits.respond, tls.flush()).await;
    if !matches!(flushed, Ok(Ok(()))) {
        return ConnOutcome::Closed {
            requests: 0,
            why: "write_failed",
        };
    }
    let mut tls = match ktls::switch(tls, ktls_allowed) {
        Ok((s, how)) => {
            tracing::debug!(
                listener = LB_S3_NAME,
                ktls = how.name(),
                "lb.s3 connection TLS"
            );
            s
        }
        Err(e) => {
            // the keys left rustls and the kernel refused them: the connection was reset
            tracing::warn!(listener = LB_S3_NAME, err = %e, "lb.s3 kTLS refused the traffic keys");
            return ConnOutcome::Closed {
                requests: 0,
                why: "ktls_refused",
            };
        }
    };
    let mut buf = vec![0u8; HEAD_MAX];
    let mut answered = 0usize;
    loop {
        if answered > 0 {
            // SEAM-07 INV-S3-07: every head is read within the head phase's held-bytes bound, never only the first
            let again = tls.head_again();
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
        tls.head_done();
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
        let (answer, children) = crate::bed_spans::collect(Box::pin(pipeline.answer(
            &facts,
            buf.get(..len).unwrap_or_default(),
            request_id,
            deadline,
            last,
            &mut tls,
        )))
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
        crate::bed_spans::SPANS.record_answer(
            &request_id,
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
            Some(Streamed::Aborted) => {
                if let Some(tcp) = tls.into_tcp() {
                    crate::serve::refuse(tcp);
                }
                return ConnOutcome::Closed {
                    requests: answered,
                    why: "stream_aborted",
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
    tls: S3Stream,
    answered: usize,
    e: &std::io::Error,
    limit: Option<&WarnGate>,
) -> ConnOutcome {
    if matches!(head_outcome(e), Outcome::HeadRefused(_)) {
        // SEAM-12 INV-NET-18: closed with no alert, nothing rendered (SEAM-07 §3.3)
        if let Some(tcp) = tls.into_tcp() {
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
