//! The D36 null sink: an HTTPS server that speaks just enough S3 for the load driver (T1 pre-registration §5: stage C
//! and the in-session driver falsification). It does NOT authenticate: it is a sink, not S3, and binds only where it is
//! told (127.0.0.1 by default in the CLI).
//!
//! - `PUT /<bucket>/<key>`: reads and discards the body, answers 200 with the body's true MD5 ETag.
//! - `GET /<bucket>/<key>`: serves the generator's bytes for the key's `(seed, index)` at the configured size.
//! - `HEAD /health`: 200, the harness probe.
//! - Faults (one-shot, 1-based over all requests of that kind): `flip_get` flips one byte in the middle of that GET
//!   body; `bad_etag_put` answers that PUT with a wrong ETag.
//! - `close_after_put` (every PUT): answers with `Connection: close` and closes the connection, as nv-stx-lb does
//!   after any request with a body (its plan D2.5, SEAM-07 §3.2).

use super::{data as gen_data, http1};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufStream};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Copy, Default)]
pub struct Faults {
    pub flip_get: Option<u64>,
    pub bad_etag_put: Option<u64>,
    pub close_after_put: bool,
}

#[derive(Debug, Default)]
pub struct Stats {
    pub puts: AtomicU64,
    pub gets: AtomicU64,
    pub probes: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
}

pub struct Sink {
    pub size: u64,
    pub faults: Faults,
    pub stats: Arc<Stats>,
    /// The server TLS config from [`super::tls::server`]; not optional, like the driver's.
    pub tls: Arc<rustls::ServerConfig>,
    /// The bytes GET serves (`--content`); it must match the driver's, or every GET is a digest mismatch.
    pub content: gen_data::Content,
}

/// Serves until the listener fails; each connection on its own task.
pub async fn serve(l: TcpListener, s: Arc<Sink>) -> std::io::Result<()> {
    loop {
        let (tcp, _) = l.accept().await?;
        let s = s.clone();
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            let r = match tokio_rustls::TlsAcceptor::from(s.tls.clone())
                .accept(tcp)
                .await
            {
                Ok(t) => conn(BufStream::with_capacity(1 << 20, 1 << 20, t), &s).await,
                Err(_) => Ok(()), // a failed handshake is the client's verdict, not a sink error
            };
            drop(r);
        });
    }
}

async fn respond<W: AsyncWrite + Unpin>(
    w: &mut W,
    status: &str,
    headers: Vec<(String, String)>,
) -> std::io::Result<()> {
    http1::write_head(w, &format!("HTTP/1.1 {status}"), &headers).await
}

async fn conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut c: BufStream<S>,
    s: &Sink,
) -> std::io::Result<()> {
    while let Some(raw) = http1::read_head(&mut c).await? {
        let req = http1::parse_request(&raw)?;
        let key = req
            .target
            .splitn(3, '/')
            .nth(2)
            .unwrap_or_default()
            .to_owned();
        match req.method.as_str() {
            "HEAD" if req.target == "/health" => {
                s.stats.probes.fetch_add(1, Ordering::Relaxed);
                respond(
                    &mut c,
                    "200 OK",
                    vec![("content-length".into(), "0".into())],
                )
                .await?;
            }
            "PUT" => {
                use md5::Digest;
                let n = s.stats.puts.fetch_add(1, Ordering::Relaxed) + 1;
                let fr = http1::framing(&req.headers, false)?;
                let mut h = md5::Md5::new();
                let got =
                    http1::read_body(&mut c, fr, s.size.max(1 << 30), |b| h.update(b)).await?;
                s.stats.bytes_in.fetch_add(got, Ordering::Relaxed);
                let mut etag = gen_data::hex(&h.finalize());
                if s.faults.bad_etag_put == Some(n) {
                    // the last hex digit changed: a well-formed ETag that is not this body's MD5
                    let last = if etag.ends_with('0') { '1' } else { '0' };
                    etag.pop();
                    etag.push(last);
                }
                let mut headers = vec![
                    ("etag".into(), format!("\"{etag}\"")),
                    ("content-length".into(), "0".into()),
                ];
                if s.faults.close_after_put {
                    headers.push(("connection".into(), "close".into()));
                }
                respond(&mut c, "200 OK", headers).await?;
                if s.faults.close_after_put {
                    c.flush().await?;
                    return c.shutdown().await;
                }
            }
            "GET" => {
                let n = s.stats.gets.fetch_add(1, Ordering::Relaxed) + 1;
                let Some((seed, i)) = gen_data::parse_key(&key) else {
                    respond(
                        &mut c,
                        "404 Not Found",
                        vec![("content-length".into(), "0".into())],
                    )
                    .await?;
                    continue;
                };
                // a suffix range (`bytes=-N`, the driver's `--range-tail`) is served as a 206 of the last N bytes
                let tail = http1::header(&req.headers, "range")
                    .and_then(|v| v.strip_prefix("bytes=-"))
                    .and_then(|n| n.parse::<u64>().ok())
                    .map(|n| n.min(s.size));
                let (status, from) = match tail {
                    Some(n) => ("206 Partial Content", s.size - n),
                    None => ("200 OK", 0),
                };
                respond(
                    &mut c,
                    status,
                    vec![("content-length".into(), (s.size - from).to_string())],
                )
                .await?;
                let flip_at = (s.faults.flip_get == Some(n)).then_some(from + (s.size - from) / 2);
                let mut buf = vec![0u8; 1 << 20];
                let mut off = from;
                while off < s.size {
                    let k = (s.size - off).min(buf.len() as u64) as usize;
                    gen_data::fill_as(s.content, seed, i, off, &mut buf[..k]);
                    if let Some(f) = flip_at
                        && (off..off + k as u64).contains(&f)
                    {
                        buf[(f - off) as usize] ^= 0xff;
                    }
                    c.write_all(&buf[..k]).await?;
                    off += k as u64;
                }
                s.stats
                    .bytes_out
                    .fetch_add(s.size - from, Ordering::Relaxed);
            }
            _ => {
                respond(
                    &mut c,
                    "400 Bad Request",
                    vec![("content-length".into(), "0".into())],
                )
                .await?
            }
        }
        c.flush().await?;
    }
    Ok(())
}
