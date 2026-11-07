//! The connection after a request head, counting the body bytes the request read from it (plan D2.5 keep-alive).
//!
//! A connection may serve another request only when the stream is at the next head: the request's body was read to
//! its framed end, no more and no less. [`Counted`] passes reads and writes through to the connection and counts every
//! byte the pipeline consumed after the head; [`Counted::complete`] says whether that is exactly the framed length.

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;

use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

/// The connection, counting the body bytes consumed after the head.
pub(crate) struct Counted<'a, R> {
    inner: &'a mut R,
    consumed: u64,
    expect: Option<u64>,
}

impl<'a, R> Counted<'a, R> {
    /// Wraps the connection, positioned after a request head; no body length is known yet.
    pub(crate) fn new(inner: &'a mut R) -> Self {
        Self {
            inner,
            consumed: 0,
            expect: None,
        }
    }

    /// The body's framed length on the wire, once the head is parsed: `0` for no body, `Content-Length` else. Never
    /// called for a chunked body, whose end this layer does not track.
    pub(crate) fn expect(&mut self, len: u64) {
        self.expect = Some(len);
    }

    /// The body bytes consumed so far.
    pub(crate) fn consumed(&self) -> u64 {
        self.consumed
    }

    /// The body's framed length, once known (`None`: not parsed yet, or chunked).
    pub(crate) fn expected(&self) -> Option<u64> {
        self.expect
    }

    /// The stream is at the next head: a framed length is known and exactly that many bytes were consumed.
    pub(crate) fn complete(&self) -> bool {
        self.expect == Some(self.consumed)
    }

    fn count(&mut self, n: usize) {
        self.consumed = self
            .consumed
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Counted<'_, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut *this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = polled {
            this.count(buf.filled().len().saturating_sub(before));
        }
        polled
    }
}

impl<R: AsyncBufRead + Unpin> AsyncBufRead for Counted<'_, R> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        Pin::new(&mut *self.get_mut().inner).poll_fill_buf(cx)
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        let this = self.get_mut();
        this.count(amt);
        Pin::new(&mut *this.inner).consume(amt);
    }
}

impl<R: AsyncWrite + Unpin> AsyncWrite for Counted<'_, R> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    use super::Counted;

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
    }

    /// Consumed bytes count through both read paths, and only the exact framed length is complete. DENY: a body read
    /// short, read past its end, a known length never read, or no known length (chunked) is not complete. PRESERVE: an
    /// empty body read as nothing, and a body read exactly, are.
    #[test]
    fn only_a_body_read_to_its_framed_end_is_complete() {
        rt().block_on(async {
            // the body (5 bytes), then the next head
            let wire: &[u8] = b"helloGET / HTTP/1.1\r\n\r\n";
            let mut conn = BufReader::new(wire);
            let mut c = Counted::new(&mut conn);
            assert!(!c.complete(), "DENY: no framed length yet");
            c.expect(5);
            assert!(!c.complete(), "DENY: a 5-byte body not read");
            let got = c.fill_buf().await.expect("fill").len();
            assert!(got >= 2);
            c.consume(2);
            assert!(!c.complete(), "DENY: read short");
            let mut rest = [0u8; 3];
            c.read_exact(&mut rest).await.expect("read");
            assert_eq!(&rest, b"llo");
            assert_eq!(c.consumed(), 5);
            assert!(
                c.complete(),
                "PRESERVE: read to its end, through both paths"
            );
            c.consume(1);
            assert!(!c.complete(), "DENY: read past its end");

            let mut empty = BufReader::new(&b"GET / HTTP/1.1\r\n\r\n"[..]);
            let mut c = Counted::new(&mut empty);
            c.expect(0);
            assert!(c.complete(), "PRESERVE: no body, nothing read");
        });
    }

    /// Writes (the interim `100 Continue`) pass through and are never counted as body bytes.
    #[test]
    fn writes_pass_through_uncounted() {
        rt().block_on(async {
            let mut out: Vec<u8> = Vec::new();
            let mut c = Counted::new(&mut out);
            c.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .expect("write");
            c.flush().await.expect("flush");
            assert_eq!(c.consumed(), 0);
            assert_eq!(out, b"HTTP/1.1 100 Continue\r\n\r\n");
        });
    }
}
