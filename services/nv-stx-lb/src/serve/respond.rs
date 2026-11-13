//! One `lb.s3` connection until P5-3d: TLS (`tls.s3`), a bounded request head, one `503 ServiceUnavailable`, the TLS
//! close (plan P5-3d-0 "Response").
//!
//! Nothing S3-specific is parsed and no provider code is linked (the operator's standing order of 3 November 2026):
//! the head is read only as far as its end-of-head marker, within [`HEAD_MAX`] and the head deadline, and the one
//! request-line check is `HEAD ` (SEAM-07 §3.22: HEAD errors carry no body). The response is SEAM-07's error document
//! (§3.22) for the §3.23 `ServiceUnavailable` row, availability kind `not_ready`, from SEAM-19's registered
//! `DEP_NOT_READY`. After it: `close_notify`, the TCP FIN, then a bounded drain of what the client still sends, so an
//! unread request body never turns the close into a reset that destroys the response (plan §4 L4).
//!
//! Each 503 carries a fresh `RequestId`, minted by the lb kernel (`nv_stx_kernel::ids::mint`, SEAM-01 0.53) from the
//! lb's own CSPRNG ([`Entropy`]): the `x-amz-request-id` header and the body's `<RequestId>` hold the same canonical
//! `rq_` text. No `x-amz-id-2` and an empty `<HostId/>` until the SEAM-13 member secret exists (SEAM-07 0.4 §3.22).

use std::sync::Arc;

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nv_stx_errors::{ErrorCode, adm, dep, net as net_codes, registry};
use nv_stx_types::DomainError;
use nv_stx_types::id::{IdEntropy, RequestId, RequestKind};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroize as _;

use super::LB_S3_NAME;
use super::gate::{ConnPermit, Gate, Limits, Refusal};
use super::hello::{self, HelloRefusal, PREFIX_LEN, Replay, TlsSide, tls_side};

/// SEAM-07 §3.3: the request line and target, at most 16 KiB.
pub(crate) const REQUEST_LINE_MAX: usize = 16 * 1024;
/// SEAM-07 §3.3: the header block, at most 16 KiB.
pub(crate) const HEADER_BLOCK_MAX: usize = 16 * 1024;
/// The largest head read: the request line, the header block and the end-of-head marker. The value of CP-021's
/// `parse_head` bound over its SEAM-07 `DEFAULT_LIMITS` (`providers/cp-021-s3/src/http/head.rs`), restated here so the
/// lb links no provider code.
pub(crate) const HEAD_MAX: usize = REQUEST_LINE_MAX + HEADER_BLOCK_MAX + END_OF_HEAD.len();
/// The end of an HTTP/1.1 head.
const END_OF_HEAD: &[u8; 4] = b"\r\n\r\n";
/// rustls's send buffer per connection (§6 M10): the response is under 1 KiB.
pub(crate) const SEND_BUFFER_LIMIT: usize = 16 * 1024;
/// rustls's send buffer while a GET's response streams (R-E, XO ruling (a), 8 November 2026): one relay window, so a
/// 1 MiB window goes to the socket in one write instead of 64 (one per 16 KiB record). It is raised only for the GET's
/// answer and set back to [`SEND_BUFFER_LIMIT`] when the answer returns, whatever its outcome; bytes reach it only from
/// a streaming GET body, and each streaming body holds one exec session, so the lb holds at most
/// `exec_sessions` (≤ `MAX_EXEC_SESSIONS`: 32 on the card, 48 on a generic host) × 1 MiB in these buffers, whatever the connection count.
#[cfg_attr(
    not(feature = "provider-cp-021"),
    allow(
        dead_code,
        reason = "the S3 front end's GET raises it; CP-021 builds only"
    )
)]
pub(crate) const GET_BODY_SEND_LIMIT: usize = 1024 * 1024;

/// A connection whose TLS send buffer limit can be set (the GET-body raise and its restore).
#[cfg_attr(
    not(feature = "provider-cp-021"),
    allow(
        dead_code,
        reason = "the S3 front end's GET raises it; CP-021 builds only"
    )
)]
pub(crate) trait SendBuffer {
    /// rustls's send buffer limit becomes `bytes`.
    fn set_send_buffer(&mut self, bytes: usize);
}

impl<S> SendBuffer for TlsSide<tokio_rustls::server::TlsStream<Replay<S>>> {
    fn set_send_buffer(&mut self, bytes: usize) {
        if let Some(s) = self.get_mut() {
            s.get_mut().1.set_buffer_limit(Some(bytes));
        }
    }
}
/// The drain's read buffer.
const DRAIN_BUFFER: usize = 16 * 1024;

/// The S3 error code of SEAM-07 §3.23 for the availability kinds, `not_ready` among them (L1298).
pub(crate) const S3_CODE: &str = "ServiceUnavailable";
/// Its HTTP status line.
pub(crate) const STATUS_LINE: &str = "HTTP/1.1 503 Service Unavailable";
/// The registered code a not-ready lb answers with (SEAM-19 §6, kind `not_ready`).
pub(crate) const NOT_READY: ErrorCode = dep::DEP_NOT_READY;

/// How far a head read got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Head {
    /// The end-of-head marker arrived.
    Complete,
    /// [`HEAD_MAX`] bytes arrived without it.
    Capped,
    /// The client closed first.
    Eof,
}

/// Where the head read reports each plaintext take, so the head phase's held-bytes tracker learns of it before
/// rustls reads again (SEAM-07 §3.3, 0.5).
pub(crate) trait HeadSource {
    /// `n` plaintext bytes were taken.
    fn returned(&mut self, n: usize);
}

impl<S> HeadSource for TlsSide<tokio_rustls::server::TlsStream<Replay<S>>> {
    fn returned(&mut self, n: usize) {
        if let Some(s) = self.get_mut() {
            s.get_mut().0.plaintext_returned(n);
        }
    }
}

/// Reads into `buf` (of [`HEAD_MAX`] bytes) until the end-of-head marker, the cap or EOF; returns how far it got and
/// the bytes read. It takes one plaintext chunk at a time and reports each take to `r` ([`HeadSource`]).
///
/// (P5-3d-2, plan D2 "Carry-over") It consumes only through the end-of-head marker: the bytes after it (a pipelined
/// next request) stay unread in the transport for the next head read, and the copies of them that landed in `buf` are
/// wiped there. A one-response connection reads nothing more, so its behaviour is unchanged.
///
/// # Errors
/// The transport's read error.
pub(crate) async fn read_head<R: AsyncBufRead + Unpin + HeadSource>(
    r: &mut R,
    buf: &mut [u8],
) -> std::io::Result<(Head, usize)> {
    let mut len = 0usize;
    loop {
        let Some(free) = buf.get_mut(len..).filter(|f| !f.is_empty()) else {
            return Ok((Head::Capped, len));
        };
        let chunk = r.fill_buf().await?;
        if chunk.is_empty() {
            return Ok((Head::Eof, len));
        }
        let n = chunk.len().min(free.len());
        if let (Some(dst), Some(src)) = (free.get_mut(..n), chunk.get(..n)) {
            dst.copy_from_slice(src);
        }
        // the marker may straddle two reads
        let from = len.saturating_sub(END_OF_HEAD.len().saturating_sub(1));
        let end = len.saturating_add(n);
        let marker_end = buf.get(from..end).and_then(|w| {
            w.windows(END_OF_HEAD.len())
                .position(|x| x == END_OF_HEAD)
                .map(|p| from.saturating_add(p).saturating_add(END_OF_HEAD.len()))
        });
        // SEAM-07 INV-S3-05: the head ends at its marker; a pipelined request's bytes are the next head's, checked on
        // their own, never dropped and never read as part of this one
        let take = marker_end.map_or(n, |m| m.saturating_sub(len));
        if let Some(beyond) = buf.get_mut(len.saturating_add(take)..end) {
            beyond.zeroize();
        }
        r.consume(take);
        r.returned(take);
        len = len.saturating_add(take);
        if marker_end.is_some() {
            return Ok((Head::Complete, len));
        }
    }
}

/// XML text escaping for the fixed message (it holds none of these today; the rule keeps it so).
fn xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The entropy the lb draws its `RequestId`s from: aws-lc-rs's CSPRNG, never zero and never deterministic (SEAM-02
/// INV-DM-24). One per connection; `SystemRandom` holds no state of its own.
pub(crate) struct Entropy(SystemRandom);

impl Entropy {
    pub(crate) fn new() -> Entropy {
        Entropy(SystemRandom::new())
    }
}

impl IdEntropy for Entropy {
    fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
        // an unavailable CSPRNG yields no id: `InvalidId` is the DM code for "no valid id could be drawn" (SEAM-20
        // §3.6 `DM_INVALID_ID`), and the caller answers nothing rather than a substitute id
        self.0.fill(out).map_err(|_| DomainError::InvalidId)
    }
}

/// The SEAM-07 §3.22 error document of the not-ready 503 (L1234): code, the registered message, the request id. The
/// not-ready path parses no request target, so `Resource` is empty (plan §3 SEAM-07 (2)); `HostId` is empty until the
/// SEAM-13 member secret exists (§3.22, 0.4).
pub(crate) fn error_document(request_id: &RequestId) -> String {
    let message = registry::lookup(NOT_READY).map_or("", |e| e.message());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{S3_CODE}</Code><Message>{}</Message><Resource/><RequestId>{request_id}</RequestId><HostId/></Error>",
        xml_text(message)
    )
}

/// The whole not-ready response: the status line, headers and (except for HEAD) the error document.
pub(crate) fn render(head_only: bool, request_id: &RequestId) -> Vec<u8> {
    // the not-ready 503 is a response like any other: counted by status class
    crate::status_count::note(503);
    // SEAM-07 INV-S3-40: every response carries `x-amz-request-id`, the minted RequestId's canonical `rq_` text, the
    // same text as the body's <RequestId> (SEAM-20 INV-ERR-04); §3.22 (0.4): no `x-amz-id-2` and an empty <HostId/>
    // until the SEAM-13 member secret exists, never a value derived from a substitute for it
    let id_header = format!("x-amz-request-id: {request_id}\r\n");
    // SEAM-07 INV-S3-22: an explicit 503 ServiceUnavailable, never a silent success or an empty answer
    if head_only {
        return format!("{STATUS_LINE}\r\n{id_header}Connection: close\r\n\r\n").into_bytes();
    }
    let body = error_document(request_id);
    format!(
        "{STATUS_LINE}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n{id_header}Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// How a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Refused by the gate before any byte was read (TCP reset).
    Refused(Refusal),
    /// The first record was refused before rustls saw it (SEAM-07 §3.3 "ClientHello declared length"): closed with
    /// no alert (TCP reset).
    HelloRefused(HelloRefusal),
    /// The head read was refused by the held-bytes bound (SEAM-07 §3.3 "rustls receive-buffer use before the SigV4
    /// verdict (handshake and head read)", 0.5): closed with no alert (TCP reset), nothing rendered.
    HeadRefused(HelloRefusal),
    /// The handshake did not complete within its deadline.
    HandshakeTimeout,
    /// The handshake failed (no SNI or an unknown one: `access_denied`; no common group, version or protocol).
    HandshakeFailed,
    /// No complete head within the head deadline.
    HeadTimeout,
    /// The client closed (or the transport failed) before a head.
    NoRequest,
    /// No `RequestId` could be minted (the CSPRNG failed): closed with no response, never a fixed or substitute id.
    RequestIdUnavailable(DomainError),
    /// The 503 could not be written within the response deadline.
    WriteFailed,
    /// The 503 was sent and the connection closed.
    Answered {
        /// The request was a HEAD (no body).
        head_only: bool,
        /// The head reached [`HEAD_MAX`] without its end.
        capped: bool,
        /// The id the response carried.
        request_id: RequestId,
    },
}

impl Outcome {
    /// A stable name for the log line.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Outcome::Refused(Refusal::Connections) => "refused_connections",
            Outcome::Refused(Refusal::PerSource) => "refused_per_source",
            Outcome::Refused(Refusal::HandshakeQueue) => "refused_handshake_queue",
            Outcome::HelloRefused(_) => "refused_client_hello",
            Outcome::HeadRefused(_) => "refused_head",
            Outcome::HandshakeTimeout => "handshake_timeout",
            Outcome::HandshakeFailed => "handshake_failed",
            Outcome::HeadTimeout => "head_timeout",
            Outcome::NoRequest => "no_request",
            Outcome::RequestIdUnavailable(_) => "request_id_unavailable",
            Outcome::WriteFailed => "write_failed",
            Outcome::Answered { .. } => "answered_not_ready",
        }
    }

    /// The registered code, when one fits: SEAM-21's for a pre-authentication refusal (never a `NET_*` code, SEAM-12
    /// §3.7), SEAM-12's for the handshake deadline, SEAM-19's for the 503.
    pub(crate) fn code(self) -> Option<ErrorCode> {
        match self {
            Outcome::Refused(_) => Some(adm::ADM_PREAUTH_BUDGET),
            // the ClientHello cap (SEAM-07 §3.3) is a protocol limit, not a budget that runs out under load, so no
            // reason carries a code (ADM_PREAUTH_BUDGET is `overloaded`, a retry signal); nothing is rendered either
            Outcome::HelloRefused(_) | Outcome::HeadRefused(_) => None,
            Outcome::HandshakeTimeout => Some(net_codes::NET_TLS_HANDSHAKE_TIMEOUT),
            Outcome::Answered { .. } => Some(NOT_READY),
            Outcome::RequestIdUnavailable(e) => Some(e.code()),
            Outcome::HandshakeFailed
            | Outcome::HeadTimeout
            | Outcome::NoRequest
            | Outcome::WriteFailed => None,
        }
    }

    /// Logs the outcome (SEAM-18 fields): never the peer address, the SNI or a request byte. An answered connection
    /// names its `req` (the `rq_` text its header carried); a failed mint is an error, every other outcome debug.
    pub(crate) fn log(self) {
        let code = self.code();
        let err_code = code.and_then(ErrorCode::name);
        let err_kind = code
            .and_then(registry::lookup)
            .map(|e| e.kind().public_code());
        match self {
            Outcome::Answered { request_id, .. } => tracing::debug!(
                listener = LB_S3_NAME,
                outcome = self.name(),
                req = %request_id,
                err.code = err_code,
                err.kind = err_kind,
                "lb.s3 connection"
            ),
            Outcome::RequestIdUnavailable(_) => tracing::error!(
                listener = LB_S3_NAME,
                outcome = self.name(),
                err.code = err_code,
                err.kind = err_kind,
                "lb.s3 connection closed without a response: no RequestId could be minted"
            ),
            Outcome::HelloRefused(r) | Outcome::HeadRefused(r) => tracing::debug!(
                listener = LB_S3_NAME,
                outcome = self.name(),
                reason = r.label(),
                "lb.s3 connection"
            ),
            _ => tracing::debug!(
                listener = LB_S3_NAME,
                outcome = self.name(),
                err.code = err_code,
                err.kind = err_kind,
                "lb.s3 connection"
            ),
        }
    }
}

/// The outcome of a failed head read: the held-bytes refusal it carries ([`Outcome::HeadRefused`]), else
/// [`Outcome::NoRequest`] (the client closed or the transport failed).
pub(crate) fn head_outcome(e: &std::io::Error) -> Outcome {
    match hello::handshake_refusal(e) {
        Some(r) => Outcome::HeadRefused(r),
        None => Outcome::NoRequest,
    }
}

/// Reads what the client still sends after the response, within the drain bounds, then closes.
pub(crate) async fn drain(mut tcp: TcpStream, limits: Limits) {
    let mut sink = vec![0u8; DRAIN_BUFFER];
    let mut left = limits.drain_bytes;
    let _ = tokio::time::timeout(limits.drain, async {
        while left > 0 {
            match tcp.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(n) => left = left.saturating_sub(n),
            }
        }
    })
    .await;
}

/// The TLS side of an `lb.s3` connection once its handshake completed: the head phase is open.
pub(crate) type Tls = TlsSide<tokio_rustls::server::TlsStream<Replay<TcpStream>>>;

/// The gate's handshake permit, the first-record check and the TLS handshake, within the handshake deadline (P5-3d-0,
/// shared by the not-ready connection and, from P5-3d-2, the S3 front end's). On success the head phase is open and
/// rustls's send buffer is bounded.
///
/// # Errors
/// The [`Outcome`] of a refused or failed handshake; the connection is already closed.
pub(crate) async fn handshake(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    gate: Arc<Gate>,
    limits: Limits,
) -> Result<Tls, Outcome> {
    // SEAM-12 INV-NET-18: interim lb-local deadlines (SEAM-07 §3.3): the handshake within 10 s of accept, the wait for
    // a handshake permit included
    let handshake = tokio::time::timeout(limits.handshake, async {
        let mut tcp = tcp;
        let slot = match gate.handshake().await {
            Ok(p) => p,
            Err(r) => {
                super::refuse(tcp);
                return Err(Outcome::Refused(r));
            }
        };
        // SEAM-07 INV-S3-07: the first record's headers are checked against §3.3 "ClientHello declared length" (0.4)
        // before any byte reaches rustls, inside the handshake deadline, and replayed to it unchanged
        let mut prefix = [0u8; PREFIX_LEN];
        if tcp.read_exact(&mut prefix).await.is_err() {
            return Err(Outcome::HandshakeFailed);
        }
        if let Err(r) = hello::check(&prefix) {
            // closed with no alert: rustls never sees the connection
            super::refuse(tcp);
            return Err(Outcome::HelloRefused(r));
        }
        let accept = TlsSide::new(tls_side(|| {
            acceptor
                .accept(Replay::new(prefix, tcp).held_below(limits.held_below))
                .into_fallible()
        }));
        let tls = accept.await;
        drop(slot);
        // the error (and its box) is dropped on the TLS side, where rustls allocated it
        tls_side(|| match tls {
            Some(Ok(mut s)) => {
                // rustls reports the handshake complete: the handshake budget ends, and the held-bytes tracker is
                // handed over to the head phase with what it holds
                s.get_mut().0.handshake_done();
                Ok(TlsSide::new(s))
            }
            Some(Err((e, io))) if hello::handshake_refusal(&e).is_some() => {
                // closed with no alert, as a refused first record is (SEAM-07 §3.3)
                super::refuse(io.into_inner());
                Err(Outcome::HelloRefused(
                    hello::handshake_refusal(&e).unwrap_or(HelloRefusal::HandshakeBytes),
                ))
            }
            Some(Err(_)) | None => Err(Outcome::HandshakeFailed),
        })
    })
    .await;
    let mut tls = match handshake {
        Ok(Ok(s)) => s,
        Ok(Err(o)) => return Err(o),
        Err(_) => return Err(Outcome::HandshakeTimeout),
    };
    if let Some(s) = tls.get_mut() {
        s.get_mut().1.set_buffer_limit(Some(SEND_BUFFER_LIMIT));
    }
    Ok(tls)
}

/// One connection: the gate's handshake permit, TLS, the head, the 503 with a freshly minted `RequestId` drawn from
/// `entropy`, the close. `permit` holds the connection's place in the gate until the end.
pub(crate) async fn connection<E: IdEntropy>(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    gate: Arc<Gate>,
    limits: Limits,
    permit: ConnPermit,
    mut entropy: E,
) -> Outcome {
    let _permit = permit;
    // boxed: the handshake's own state (its arguments, the first-record prefix, the accept future's handle) lives on
    // the heap until the handshake ends, never inline beside the head buffer's state in this future
    // (`the_connection_future_holds_no_rustls_state_inline`)
    let mut tls = match Box::pin(handshake(tcp, acceptor, gate, limits)).await {
        Ok(t) => t,
        Err(o) => return o,
    };
    let mut buf = vec![0u8; HEAD_MAX];
    // the head deadline starts when the handshake completes
    let head = tokio::time::timeout(limits.head, read_head(&mut tls, &mut buf)).await;
    // the head is read: the head phase ends (in P5-3d-0 no TLS read follows: writes, flush and shutdown read nothing,
    // and the drain reads the socket after `take`)
    if let Some(s) = tls.get_mut() {
        s.get_mut().0.head_done();
    }
    let head_only = matches!(head, Ok(Ok((Head::Complete | Head::Capped, n))) if buf.get(..n).is_some_and(|h| h.starts_with(b"HEAD ")));
    // the head may carry an Authorization value (secret-class, SEAM-08 INV-RPC-19): the lb's own copy is wiped here
    // (rustls's received-plaintext buffers are its own and are freed unwiped)
    buf.zeroize();
    // SEAM-07 INV-S3-07: the head buffer is freed before the response and the drain allocate theirs, so the two never
    // hold memory at once (§3.3 "Pre-auth memory per connection, lb-owned")
    drop(buf);
    let capped = match head {
        Ok(Ok((Head::Complete, _))) => false,
        Ok(Ok((Head::Capped, _))) => true,
        Ok(Ok((Head::Eof, _))) => {
            let _ = tokio::time::timeout(limits.respond, tls.shutdown()).await;
            return Outcome::NoRequest;
        }
        Ok(Err(e)) => {
            let o = head_outcome(&e);
            if matches!(o, Outcome::HeadRefused(_)) {
                // SEAM-12 INV-NET-18: closed with no alert, nothing rendered, as a refused first record is (SEAM-07
                // §3.3); rustls's state is dropped on the TLS side
                if let Some(tcp) = tls.take(|s| s.into_inner().0.into_inner()) {
                    super::refuse(tcp);
                }
            }
            return o;
        }
        Err(_) => {
            // an expired head deadline closes the connection (SEAM-07 §3.3, "or close")
            let _ = tokio::time::timeout(limits.respond, tls.shutdown()).await;
            return Outcome::HeadTimeout;
        }
    };
    // one RequestId per response, from the lb kernel's minter (SEAM-01 0.53 `[mint.kernel-kinds]` "nv-stx-lb" 0x0016)
    let request_id =
        match nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Lb, RequestKind>(&mut entropy) {
            Ok(id) => id,
            Err(e) => {
                // SEAM-02 INV-DM-24: no fixed or derived id when the mint fails: the connection closes unanswered
                let _ = tokio::time::timeout(limits.respond, tls.shutdown()).await;
                return Outcome::RequestIdUnavailable(e);
            }
        };
    let response = render(head_only, &request_id);
    let sent = tokio::time::timeout(limits.respond, async {
        tls.write_all(&response).await?;
        // close_notify, then the TCP FIN (tokio-rustls shuts the write side after flushing the alert)
        tls.shutdown().await
    })
    .await;
    if !matches!(sent, Ok(Ok(()))) {
        return Outcome::WriteFailed;
    }
    // rustls's connection state is dropped on the TLS side; the socket goes on to the drain
    let Some(tcp) = tls.take(|s| s.into_inner().0.into_inner()) else {
        return Outcome::WriteFailed;
    };
    drain(tcp, limits).await;
    Outcome::Answered {
        head_only,
        capped,
        request_id,
    }
}
