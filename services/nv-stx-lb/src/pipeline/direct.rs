//! The cuObject direct-client GET (WP RDMA R1; SEAM-07 §3.20, SEAM-09 TL-05): the lb writes a GET body into the
//! client's RDMA region through the provider's [`DirectClientWriter`], then answers `200` with `x-amz-rdma-reply` and
//! no body. DEVELOPMENT-ONLY, not M0-qualified (SEAM-07 OD-S3-24, OD-S3-29; XO ruling, 7 November 2026): served only
//! when the lb holds a provider. Interim against SEAM-07 §3.20 [ARCH] ("one selected execution worker ... moves payload
//! directly"): the storage worker serves and authorizes the bytes as for any GET, and the lb, not the worker, posts
//! the RDMA writes; the worker-direct path (SEAM-08 `DirectClientTransfer`) is a later slice.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use nv_stx_transport::cuobject::{Descriptor, DirectClientWriter, WriteFuture};
use tokio::io::AsyncWrite;

/// The `x-amz-rdma-reply` value of a completed direct GET (development-only definition: the bytes written, decimal;
/// NVIDIA's documentation says only that the reply "inform[s] the RDMA status").
pub(crate) fn reply(written: u64) -> String {
    written.to_string()
}

/// An [`AsyncWrite`] whose bytes go into the client's region through a [`DirectClientWriter`], at a running offset
/// from 0. Each `poll_write` writes the whole buffer or fails; a write that would leave the region fails with
/// [`io::ErrorKind::InvalidInput`] and never reaches the provider. R4: each write is the child class `rdma.write` of
/// the request (`crate::bed_spans`), from its submit to the provider until its future is ready, so a GET's line counts
/// its RDMA writes and sums their time (the provider's bounce copy, post and reap all fall inside).
pub(crate) struct DirectSink {
    writer: Arc<dyn DirectClientWriter>,
    region: Descriptor,
    offset: u64,
    in_flight: Option<(WriteFuture, usize, crate::bed_spans::Timer)>,
}

impl DirectSink {
    /// A sink into `region` through `writer`.
    pub(crate) fn new(writer: Arc<dyn DirectClientWriter>, region: Descriptor) -> Self {
        Self {
            writer,
            region,
            offset: 0,
            in_flight: None,
        }
    }

    /// The bytes written so far.
    pub(crate) fn written(&self) -> u64 {
        self.offset
    }
}

impl AsyncWrite for DirectSink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.in_flight.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let len = u64::try_from(buf.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
            if !this.region.holds(this.offset, len) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the body does not fit the client's RDMA region",
                )));
            }
            let timer = crate::bed_spans::Timer::start();
            let fut = this.writer.write(&this.region, this.offset, buf.to_vec());
            this.in_flight = Some((fut, buf.len(), timer));
        }
        let Some((fut, _, _)) = this.in_flight.as_mut() else {
            return Poll::Ready(Ok(0));
        };
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(r) => {
                let Some((_, len, timer)) = this.in_flight.take() else {
                    return Poll::Ready(Ok(0));
                };
                timer.end("rdma.write", r.is_ok());
                match r {
                    Ok(()) => {
                        this.offset += len as u64;
                        Poll::Ready(Ok(len))
                    }
                    Err(e) => Poll::Ready(Err(io::Error::other(format!("RDMA write: {e:?}")))),
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::io::AsyncWriteExt;

    use super::*;

    const GOOD: &str =
        "00007f0000001000:00100000:0000abcd:0000:00012a:1:00000000000000000000ffffc0a86201";

    /// Records every write it is asked for.
    pub(crate) struct Recorder(pub(crate) Mutex<Vec<(u64, Vec<u8>)>>);

    impl DirectClientWriter for Recorder {
        fn write(&self, _: &Descriptor, offset: u64, bytes: Vec<u8>) -> WriteFuture {
            self.0.lock().unwrap().push((offset, bytes));
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn the_sink_writes_at_running_offsets_and_never_past_the_region() {
        let rec = Arc::new(Recorder(Mutex::new(Vec::new())));
        let mut region = Descriptor::parse(GOOD.as_bytes()).unwrap();
        region.size = 10;
        let mut sink = DirectSink::new(rec.clone(), region);
        sink.write_all(b"abcd").await.unwrap();
        sink.write_all(b"efgh").await.unwrap();
        assert_eq!(sink.written(), 8);
        // DENY: three more bytes would end past the 10-byte region: refused, and the provider never sees them
        assert!(sink.write_all(b"ijk").await.is_err());
        assert_eq!(
            *rec.0.lock().unwrap(),
            vec![(0, b"abcd".to_vec()), (4, b"efgh".to_vec())]
        );
        assert_eq!(reply(sink.written()), "8");
    }
}
