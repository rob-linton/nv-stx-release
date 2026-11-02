//! The D36 T1 S3 load driver (pre-registration `tests/benchmarks/d36-raw-s3/t1/PREREGISTRATION.md`).
//!
//! `concurrency` connections each issue requests in turn on one keep-alive connection, signed by [`crate::sigv4`]
//! with `UNSIGNED-PAYLOAD`, always over verified TLS. Operations are assigned
//! to windows by completion time; the warm-up is discarded. Bytes are credited only by [`super::count`]:
//! - a PUT is acknowledged on 200 with the exact MD5 ETag, and credited only after its read-back matches. Every
//!   object at ≤ 64 MiB is read back; above that, a seeded 10 % sample of at least 64;
//! - a GET is credited only for a body whose length and streamed SHA-256 match the generator's.

use super::count::{Refusal, Tally, check_get, check_put};
use super::{data as gen_data, http1};
use crate::sigv4::{Credentials, Payload, Request, SigningParams, UriMode, sign};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufStream};
use tokio::net::TcpStream;

/// The body block size: at most this much of an object is held at once.
pub const BLOCK: usize = 1 << 20;
/// Objects at or below this size are all read back after a PUT run.
pub const READBACK_ALL_MAX: u64 = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Timed PUTs of objects 0, 1, 2, … (each written once), then read-back.
    Put,
    /// Timed GETs of objects `k % objects` (written beforehand by `Populate`).
    Get,
    /// Untimed PUTs of objects 0..`objects`, each verified, for a later `Get` run.
    Populate,
}

/// What the driver connects to and how.
#[derive(Clone)]
pub struct Target {
    pub addr: SocketAddr,
    /// The `Host` header and the TLS server name.
    pub host: String,
    /// The client TLS config from [`super::tls::client`]: verifies the server against the given CAs only. Not optional:
    /// the driver has no plain-HTTP or no-verify path (SEAM-01 INV-WS-53).
    pub tls: Arc<rustls::ClientConfig>,
    pub bucket: String,
    pub region: String,
    pub creds: Credentials,
    /// The health probe's path: `/health` for nv-stx and the null sink, `/minio/health/cluster` (503 until write
    /// quorum) for the MinIO arm (T1 Addendum 2). It must start with `/` and hold only visible ASCII, because it goes into the request line.
    pub health_path: String,
}

#[derive(Clone)]
pub struct Config {
    pub mode: Mode,
    pub size: u64,
    pub seed: u64,
    pub concurrency: usize,
    /// Population size for `Get`, object count for `Populate`.
    pub objects: u64,
    /// Stop after this many operations (deterministic tests); `None` runs by time.
    pub limit: Option<u64>,
    pub warmup: Duration,
    pub windows: u32,
    pub window: Duration,
    /// The object bytes (`--content`): PUT writes them, GET and the read-back expect them. `Random` is the T1
    /// workload; `Compressible` is T2-delta's.
    pub content: gen_data::Content,
}

/// One window's figures.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Window {
    pub index: u32,
    pub tally: Tally,
    /// PUT: bytes acknowledged before read-back (credited bytes may be lower after read-back).
    pub acked_bytes: u64,
    pub gb_per_s: f64,
    /// The window's wall-clock bounds, in unix seconds. The bed aligns host samples with them (the profiling kit's
    /// `kit-cpu --from/--to` and the windows-bg writer). They are derived from one monotonic clock and one wall-clock
    /// reading taken together at the start, so a clock step during the run cannot reorder or stretch windows.
    pub t_start_unix: f64,
    pub t_end_unix: f64,
    pub p50_ms: f64,
    pub p99_ms: f64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    pub windows: Vec<Window>,
    pub total: Tally,
    pub warmup_ops: u64,
    pub readback_checked: u64,
    pub readback_failed: u64,
    /// A read-back mismatch or missing object: the run is a product failure, never a pass.
    pub product_failure: bool,
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type Conn = BufStream<Box<dyn Io>>;

/// `YYYYMMDDTHHMMSSZ` for `t` (UTC).
pub fn amz_date(t: SystemTime) -> String {
    let s = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = ((s / 86_400) as i64, s % 86_400);
    // civil-from-days (H. Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

async fn connect(t: &Target) -> Result<Conn, String> {
    let tcp = TcpStream::connect(t.addr)
        .await
        .map_err(|e| format!("connect {}: {e}", t.addr))?;
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(t.host.clone())
        .map_err(|e| format!("server name: {e}"))?;
    let s = tokio_rustls::TlsConnector::from(t.tls.clone())
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS handshake with {}: {e}", t.host))?;
    let io: Box<dyn Io> = Box::new(s);
    Ok(BufStream::with_capacity(BLOCK, BLOCK, io))
}

fn signed_head(
    t: &Target,
    method: &str,
    key: &str,
    len: Option<u64>,
) -> Result<(String, Vec<(String, String)>), String> {
    let path = format!("/{}/{key}", t.bucket);
    let mut headers = vec![("host".to_owned(), t.host.clone())];
    if let Some(n) = len {
        headers.push(("content-length".into(), n.to_string()));
    }
    // x-amz-date is the S3 client's own wall clock by definition (SigV4): this test client decides nothing with it,
    // the server judges the skew. Trusted time (SEAM-06) is a product runtime concern; same reasoning as
    // nv-stx-testkit's `SystemClock`.
    #[allow(clippy::disallowed_methods)]
    let date = amz_date(SystemTime::now());
    let p = SigningParams {
        region: &t.region,
        service: "s3",
        amz_date: &date,
        uri_mode: UriMode::S3,
        content_sha256_header: true,
        omit_session_token: false,
    };
    let s = sign(
        &Request {
            method,
            path: &path,
            query: "",
            headers: &headers,
            payload: Payload::Unsigned,
        },
        &p,
        &t.creds,
    )
    .map_err(|e| format!("sign: {e:?}"))?;
    headers.extend(s.added_headers);
    headers.push(("authorization".into(), s.authorization_header));
    Ok((format!("{method} {path} HTTP/1.1"), headers))
}

async fn put(
    c: &mut Conn,
    t: &Target,
    content: gen_data::Content,
    seed: u64,
    i: u64,
    size: u64,
) -> Result<(), Refusal> {
    use md5::Digest;
    let tr = |e: String| Refusal::Transport(e);
    let (first, headers) =
        signed_head(t, "PUT", &gen_data::key(seed, i), Some(size)).map_err(tr)?;
    http1::write_head(c, &first, &headers)
        .await
        .map_err(|e| tr(e.to_string()))?;
    let mut h = md5::Md5::new();
    let mut buf = vec![0u8; BLOCK];
    let mut off = 0u64;
    while off < size {
        let n = (size - off).min(BLOCK as u64) as usize;
        gen_data::fill_as(content, seed, i, off, &mut buf[..n]);
        h.update(&buf[..n]);
        c.write_all(&buf[..n])
            .await
            .map_err(|e| tr(e.to_string()))?;
        off += n as u64;
    }
    c.flush().await.map_err(|e| tr(e.to_string()))?;
    let want = gen_data::hex(&h.finalize());
    let head = http1::read_head(c)
        .await
        .map_err(|e| tr(e.to_string()))?
        .ok_or_else(|| tr("connection closed".into()))?;
    let r = http1::parse_response(&head).map_err(|e| tr(e.to_string()))?;
    let fr = http1::framing(&r.headers, false).map_err(|e| tr(e.to_string()))?;
    http1::read_body(c, fr, 64 << 10, |_| {})
        .await
        .map_err(|e| tr(e.to_string()))?;
    check_put(r.status, http1::header(&r.headers, "etag"), &want)
}

async fn get(
    c: &mut Conn,
    t: &Target,
    seed: u64,
    i: u64,
    size: u64,
    want: &[u8; 32],
) -> Result<(), Refusal> {
    let tr = |e: String| Refusal::Transport(e);
    let (first, headers) = signed_head(t, "GET", &gen_data::key(seed, i), None).map_err(tr)?;
    http1::write_head(c, &first, &headers)
        .await
        .map_err(|e| tr(e.to_string()))?;
    c.flush().await.map_err(|e| tr(e.to_string()))?;
    let head = http1::read_head(c)
        .await
        .map_err(|e| tr(e.to_string()))?
        .ok_or_else(|| tr("connection closed".into()))?;
    let r = http1::parse_response(&head).map_err(|e| tr(e.to_string()))?;
    let fr = http1::framing(&r.headers, false).map_err(|e| tr(e.to_string()))?;
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    // a body longer than the object is a transport error here, never truncated into a match
    let n = http1::read_body(c, fr, size.max(64 << 10), |b| ctx.update(b))
        .await
        .map_err(|e| tr(e.to_string()))?;
    let mut got = [0u8; 32];
    got.copy_from_slice(ctx.finish().as_ref());
    check_get(r.status, n, size, &got, want)
}

/// The harness probe: `HEAD /health` on a fresh connection; the status, or why it failed. A run whose probe fails
/// before or after is NO DATA, never a result (T1 pre-registration §7).
pub async fn probe(t: &Target) -> Result<u16, String> {
    // the path is placed in the request line, which write_head does not check: refuse anything that could split it
    let p = &t.health_path;
    if !p.starts_with('/') || !p.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "health path {p:?} must start with / and hold only visible ASCII"
        ));
    }
    let mut c = connect(t).await?;
    http1::write_head(
        &mut c,
        &format!("HEAD {p} HTTP/1.1"),
        &[("host".to_owned(), t.host.clone())],
    )
    .await
    .map_err(|e| e.to_string())?;
    c.flush().await.map_err(|e| e.to_string())?;
    let head = http1::read_head(&mut c)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("connection closed before a response")?;
    Ok(http1::parse_response(&head)
        .map_err(|e| e.to_string())?
        .status)
}

struct Op {
    i: u64,
    start: Instant,
    end: Instant,
    outcome: Result<(), Refusal>,
}

/// Runs one driver session and returns its report.
pub async fn run(t: Target, cfg: Config) -> Result<Report, String> {
    if cfg.concurrency == 0 || cfg.size == 0 {
        return Err("concurrency and size must be at least 1".into());
    }
    if cfg.mode == Mode::Get && cfg.objects == 0 {
        return Err("GET needs a populated object count".into());
    }
    // expected digests for GET are computed before any timing, never inside a window
    let expected: Arc<BTreeMap<u64, [u8; 32]>> = Arc::new(if cfg.mode == Mode::Get {
        (0..cfg.objects)
            .map(|i| (i, gen_data::sha256_as(cfg.content, cfg.seed, i, cfg.size)))
            .collect()
    } else {
        BTreeMap::new()
    });
    let limit = match cfg.mode {
        Mode::Populate => Some(cfg.objects),
        _ => cfg.limit,
    };
    let t0 = Instant::now();
    // The wall clock is read once, beside t0, only to label window bounds for the bed's host samples (`Window::
    // t_start_unix`). Nothing here is decided by it; durations all come from Instant.
    #[allow(clippy::disallowed_methods)]
    let unix0 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64());
    let unix = |t: Instant| unix0 + (t - t0).as_secs_f64();
    let timed = cfg.mode != Mode::Populate && limit.is_none();
    let deadline = timed.then(|| t0 + cfg.warmup + cfg.window * cfg.windows);
    let next = Arc::new(AtomicU64::new(0));
    let ops = Arc::new(Mutex::new(Vec::new()));
    let t = Arc::new(t);
    let mut tasks = Vec::new();
    for _ in 0..cfg.concurrency {
        let (t, next, ops, expected, cfg) = (
            t.clone(),
            next.clone(),
            ops.clone(),
            expected.clone(),
            cfg.clone(),
        );
        tasks.push(tokio::spawn(async move {
            let mut conn: Option<Conn> = None;
            loop {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    break;
                }
                let k = next.fetch_add(1, Ordering::Relaxed);
                if limit.is_some_and(|l| k >= l) {
                    break;
                }
                let i = if cfg.mode == Mode::Get {
                    k % cfg.objects
                } else {
                    k
                };
                let start = Instant::now();
                let outcome = match &mut conn {
                    Some(c) => Ok(c),
                    None => connect(&t).await.map(|c| conn.insert(c)),
                };
                let outcome = match outcome {
                    Err(e) => Err(Refusal::Transport(e)),
                    Ok(c) => match cfg.mode {
                        Mode::Put | Mode::Populate => {
                            put(c, &t, cfg.content, cfg.seed, i, cfg.size).await
                        }
                        Mode::Get => get(c, &t, cfg.seed, i, cfg.size, &expected[&i]).await,
                    },
                };
                if matches!(outcome, Err(Refusal::Transport(_))) {
                    conn = None;
                }
                let end = Instant::now();
                ops.lock().map_err(|_| "poisoned")?.push(Op {
                    i,
                    start,
                    end,
                    outcome,
                });
            }
            Ok::<(), &'static str>(())
        }));
    }
    for h in tasks {
        h.await
            .map_err(|e| format!("worker: {e}"))?
            .map_err(str::to_owned)?;
    }
    let ops = std::mem::take(&mut *ops.lock().map_err(|_| "poisoned")?);
    let mut rep = Report::default();

    // read-back for PUT and Populate: every acknowledged object at ≤ 64 MiB, else a seeded 10 % sample of ≥ 64
    let mut withdrawn: BTreeMap<u64, Refusal> = BTreeMap::new();
    if matches!(cfg.mode, Mode::Put | Mode::Populate) {
        let acked: Vec<u64> = ops
            .iter()
            .filter(|o| o.outcome.is_ok())
            .map(|o| o.i)
            .collect();
        let sample: Vec<u64> = if cfg.size <= READBACK_ALL_MAX {
            acked.clone()
        } else {
            let want = (acked.len() / 10).max(64).min(acked.len());
            let mut s: Vec<u64> = acked.clone();
            s.sort_by_key(|i| gen_data::hex(&gen_data::sha256(cfg.seed ^ 0x5a5a, *i, 8)));
            s.truncate(want);
            s
        };
        // nothing acknowledged, nothing to read back; otherwise an unreachable read-back is NO DATA (Err), since no
        // acknowledgement may be credited unverified
        if !sample.is_empty() {
            let mut c = connect(&t).await?;
            for i in sample {
                let want = gen_data::sha256_as(cfg.content, cfg.seed, i, cfg.size);
                rep.readback_checked += 1;
                if let Err(r) = get(&mut c, &t, cfg.seed, i, cfg.size, &want).await {
                    rep.readback_failed += 1;
                    rep.product_failure = true;
                    if matches!(r, Refusal::Transport(_)) {
                        c = connect(&t).await?;
                    }
                    withdrawn.insert(i, Refusal::ReadbackFailed(Box::new(r)));
                }
            }
        }
    }

    let n_windows = if timed { cfg.windows.max(1) } else { 1 };
    let mut win: Vec<Window> = (0..n_windows)
        .map(|k| Window {
            index: k,
            ..Window::default()
        })
        .collect();
    let mut lat: Vec<Vec<f64>> = vec![Vec::new(); n_windows as usize];
    let begin = t0 + if timed { cfg.warmup } else { Duration::ZERO };
    for o in &ops {
        if o.end < begin {
            rep.warmup_ops += 1;
            continue;
        }
        let k = if timed {
            ((o.end - begin).as_secs_f64() / cfg.window.as_secs_f64()) as usize
        } else {
            0
        };
        let Some(w) = win.get_mut(k) else { continue };
        match (&o.outcome, withdrawn.get(&o.i)) {
            (Ok(()), None) => {
                w.tally.credit(cfg.size);
                rep.total.credit(cfg.size);
                if cfg.mode != Mode::Get {
                    w.acked_bytes += cfg.size;
                }
                lat[k].push((o.end - o.start).as_secs_f64() * 1e3);
            }
            (Ok(()), Some(r)) => {
                w.acked_bytes += cfg.size;
                w.tally.refuse(r);
                rep.total.refuse(r);
            }
            (Err(r), _) => {
                w.tally.refuse(r);
                rep.total.refuse(r);
            }
        }
    }
    let span = if timed {
        cfg.window.as_secs_f64()
    } else {
        ops.iter()
            .map(|o| o.end)
            .max()
            .map_or(0.0, |e| (e - t0).as_secs_f64())
            .max(1e-9)
    };
    for (w, l) in win.iter_mut().zip(lat.iter_mut()) {
        w.gb_per_s = w.tally.credited_bytes as f64 / span / 1e9;
        let start = begin + Duration::from_secs_f64(span * f64::from(w.index));
        (w.t_start_unix, w.t_end_unix) = (unix(start), unix(start) + span);
        l.sort_by(f64::total_cmp);
        let q = |p: f64| {
            l.get(((l.len() as f64 - 1.0) * p).round() as usize)
                .copied()
                .unwrap_or(0.0)
        };
        (w.p50_ms, w.p99_ms) = (q(0.5), q(0.99));
    }
    rep.windows = win;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amz_date_matches_known_instants() {
        let at = |s: u64| amz_date(UNIX_EPOCH + Duration::from_secs(s));
        assert_eq!(at(0), "19700101T000000Z");
        assert_eq!(
            at(1_440_938_160),
            "20150830T123600Z",
            "the AWS SigV4 example date"
        );
        assert_eq!(at(1_709_208_000), "20240229T120000Z", "leap day");
        assert_eq!(at(1_793_577_600), "20261102T000000Z");
    }
}
