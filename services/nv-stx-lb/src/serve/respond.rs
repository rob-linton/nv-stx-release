//! One `lb.s3` connection until P5-3d: TLS (`tls.s3`), a bounded request head, one `503 ServiceUnavailable`, the TLS
//! close (plan P5-3d-0 "Response").
//!
//! Nothing S3-specific is parsed and no provider code is linked (the operator's standing order of 3 November 2026):
//! the head is read only as far as its end-of-head marker, within [`HEAD_MAX`] and the head deadline, and the one
//! request-line check is `HEAD ` (SEAM-07 §3.22: HEAD errors carry no body). The response is SEAM-07's error document
//! (§3.22) for the §3.23 `ServiceUnavailable` row, availability kind `not_ready`, from SEAM-19's registered
//! `DEP_NOT_READY`. After it: `close_notify`, the TCP FIN, then a bounded drain of what the client still sends, so an
//! unread request body never turns the close into a reset that destroys the response (plan §4 L4).

use std::sync::Arc;

use nv_stx_errors::{ErrorCode, adm, dep, net as net_codes, registry};
use nv_stx_types::id::RequestId;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroize as _;

use super::LB_S3_NAME;
use super::gate::{ConnPermit, Gate, Limits, Refusal};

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
const SEND_BUFFER_LIMIT: usize = 16 * 1024;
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

/// Reads into `buf` (of [`HEAD_MAX`] bytes) until the end-of-head marker, the cap or EOF; returns how far it got and
/// the bytes read.
///
/// # Errors
/// The transport's read error.
pub(crate) async fn read_head<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut [u8],
) -> std::io::Result<(Head, usize)> {
    let mut len = 0usize;
    loop {
        let Some(free) = buf.get_mut(len..).filter(|f| !f.is_empty()) else {
            return Ok((Head::Capped, len));
        };
        let n = r.read(free).await?;
        if n == 0 {
            return Ok((Head::Eof, len));
        }
        // the marker may straddle two reads
        let from = len.saturating_sub(END_OF_HEAD.len().saturating_sub(1));
        len = len.saturating_add(n);
        if buf
            .get(from..len)
            .is_some_and(|w| w.windows(END_OF_HEAD.len()).any(|x| x == END_OF_HEAD))
        {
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

/// The SEAM-07 §3.22 error document of the not-ready 503 (L1234): code, the registered message, the request id. The
/// not-ready path parses no request target and has no member secret, so `Resource` and `HostId` are empty (plan §3
/// SEAM-07 (2)).
pub(crate) fn error_document(request_id: Option<&RequestId>) -> String {
    let message = registry::lookup(NOT_READY).map_or("", |e| e.message());
    let request_id = request_id.map_or_else(
        || "<RequestId/>".to_owned(),
        |r| format!("<RequestId>{r}</RequestId>"),
    );
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{S3_CODE}</Code><Message>{}</Message><Resource/>{request_id}<HostId/></Error>",
        xml_text(message)
    )
}

/// The whole not-ready response: the status line, headers and (except for HEAD) the error document.
pub(crate) fn render(head_only: bool, request_id: Option<&RequestId>) -> Vec<u8> {
    // SEAM-07 INV-S3-40: not met until SEAM-01 0.53 grants nv-stx-lb the kernel's RequestId minter (`nv-stx-kernel::ids`,
    // behind the kernel feature `object`; plan §3 SEAM-01; XO-accepted interim for READY's not-ready 503 only): until
    // then this 503 carries no `x-amz-request-id` and an empty `<RequestId/>`, never a fabricated id (SEAM-02 INV-DM-32)
    let id_header = request_id.map_or_else(String::new, |r| format!("x-amz-request-id: {r}\r\n"));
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
    /// The handshake did not complete within its deadline.
    HandshakeTimeout,
    /// The handshake failed (no SNI or an unknown one: `access_denied`; no common group, version or protocol).
    HandshakeFailed,
    /// No complete head within the head deadline.
    HeadTimeout,
    /// The client closed (or the transport failed) before a head.
    NoRequest,
    /// The 503 could not be written within the response deadline.
    WriteFailed,
    /// The 503 was sent and the connection closed.
    Answered {
        /// The request was a HEAD (no body).
        head_only: bool,
        /// The head reached [`HEAD_MAX`] without its end.
        capped: bool,
    },
}

impl Outcome {
    /// A stable name for the log line.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Outcome::Refused(Refusal::Connections) => "refused_connections",
            Outcome::Refused(Refusal::PerSource) => "refused_per_source",
            Outcome::Refused(Refusal::HandshakeQueue) => "refused_handshake_queue",
            Outcome::HandshakeTimeout => "handshake_timeout",
            Outcome::HandshakeFailed => "handshake_failed",
            Outcome::HeadTimeout => "head_timeout",
            Outcome::NoRequest => "no_request",
            Outcome::WriteFailed => "write_failed",
            Outcome::Answered { .. } => "answered_not_ready",
        }
    }

    /// The registered code, when one fits: SEAM-21's for a pre-authentication refusal (never a `NET_*` code, SEAM-12
    /// §3.7), SEAM-12's for the handshake deadline, SEAM-19's for the 503.
    pub(crate) fn code(self) -> Option<ErrorCode> {
        match self {
            Outcome::Refused(_) => Some(adm::ADM_PREAUTH_BUDGET),
            Outcome::HandshakeTimeout => Some(net_codes::NET_TLS_HANDSHAKE_TIMEOUT),
            Outcome::Answered { .. } => Some(NOT_READY),
            Outcome::HandshakeFailed
            | Outcome::HeadTimeout
            | Outcome::NoRequest
            | Outcome::WriteFailed => None,
        }
    }

    /// Logs the outcome at debug (SEAM-18 fields): never the peer address, the SNI or a request byte.
    pub(crate) fn log(self) {
        let code = self.code();
        tracing::debug!(
            listener = LB_S3_NAME,
            outcome = self.name(),
            err.code = code.and_then(ErrorCode::name),
            err.kind = code
                .and_then(registry::lookup)
                .map(|e| e.kind().public_code()),
            "lb.s3 connection"
        );
    }
}

/// Reads what the client still sends after the response, within the drain bounds, then closes.
async fn drain(mut tcp: TcpStream, limits: Limits) {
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

/// One connection: the gate's handshake permit, TLS, the head, the 503, the close. `permit` holds the connection's
/// place in the gate until the end.
pub(crate) async fn connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    gate: Arc<Gate>,
    limits: Limits,
    permit: ConnPermit,
) -> Outcome {
    let _permit = permit;
    // SEAM-12 INV-NET-18: interim lb-local deadlines (SEAM-07 §3.3): the handshake within 10 s of accept, the wait for
    // a handshake permit included
    let handshake = tokio::time::timeout(limits.handshake, async {
        let slot = match gate.handshake().await {
            Ok(p) => p,
            Err(r) => {
                super::refuse(tcp);
                return Err(Outcome::Refused(r));
            }
        };
        let tls = acceptor.accept(tcp).await;
        drop(slot);
        tls.map_err(|_| Outcome::HandshakeFailed)
    })
    .await;
    let mut tls = match handshake {
        Ok(Ok(s)) => s,
        Ok(Err(o)) => return o,
        Err(_) => return Outcome::HandshakeTimeout,
    };
    tls.get_mut().1.set_buffer_limit(Some(SEND_BUFFER_LIMIT));
    let mut buf = vec![0u8; HEAD_MAX];
    // the head deadline starts when the handshake completes
    let head = tokio::time::timeout(limits.head, read_head(&mut tls, &mut buf)).await;
    let head_only = matches!(head, Ok(Ok((Head::Complete | Head::Capped, n))) if buf.get(..n).is_some_and(|h| h.starts_with(b"HEAD ")));
    // the head may carry an Authorization value (secret-class, SEAM-08 INV-RPC-19): the lb's own copy is wiped here
    // (rustls's received-plaintext buffers are its own and are freed unwiped)
    buf.zeroize();
    let capped = match head {
        Ok(Ok((Head::Complete, _))) => false,
        Ok(Ok((Head::Capped, _))) => true,
        Ok(Ok((Head::Eof, _))) => {
            let _ = tokio::time::timeout(limits.respond, tls.shutdown()).await;
            return Outcome::NoRequest;
        }
        Ok(Err(_)) => return Outcome::NoRequest,
        Err(_) => {
            // an expired head deadline closes the connection (SEAM-07 §3.3, "or close")
            let _ = tokio::time::timeout(limits.respond, tls.shutdown()).await;
            return Outcome::HeadTimeout;
        }
    };
    let response = render(head_only, None);
    let sent = tokio::time::timeout(limits.respond, async {
        tls.write_all(&response).await?;
        // close_notify, then the TCP FIN (tokio-rustls shuts the write side after flushing the alert)
        tls.shutdown().await
    })
    .await;
    if !matches!(sent, Ok(Ok(()))) {
        return Outcome::WriteFailed;
    }
    let (tcp, _) = tls.into_inner();
    drain(tcp, limits).await;
    Outcome::Answered { head_only, capped }
}
