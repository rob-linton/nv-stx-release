//! The D36 T1 S3 load driver (pre-registration `tests/benchmarks/d36-raw-s3/t1/PREREGISTRATION.md`).
//!
//! `concurrency` connections each issue requests in turn on one keep-alive connection, signed by [`crate::sigv4`]
//! with `UNSIGNED-PAYLOAD`, always over verified TLS. Operations are assigned
//! to windows by completion time; the warm-up is discarded. Bytes are credited only by [`super::count`]:
//! - a PUT is acknowledged on 200 with the exact MD5 ETag, and credited only after its read-back matches. Every
//!   object at ≤ 64 MiB is read back; above that, a seeded 10 % sample of at least 64;
//! - a GET is credited only for a body whose length and streamed SHA-256 match the generator's.
//!
//! With [`Target::direct`] set (RDMA R4, development-only cuObject; SEAM-07 OD-S3-24/29), each worker owns one
//! registered region and the bodies move by RDMA instead of on the connection: a GET signs `x-amz-rdma-token` and its
//! body lands in the region (verified there by the same SHA-256 rule once the server answered 200 with
//! `x-amz-rdma-reply`); a PUT fills the region with the object, then signs the token and `x-amz-decoded-content-length`
//! with no wire body, and is acknowledged by the same MD5 ETag rule plus `x-amz-rdma-reply`. Read-back stays on TLS.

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
    /// The health probe's path: `/health` for the null sink, `/minio/health/cluster` (503 until write
    /// quorum) for the MinIO arm (T1 Addendum 2). It must start with `/` and hold only visible ASCII, because it goes into the request line.
    /// Read only by [`HealthProbe::Head`].
    pub health_path: String,
    /// How [`probe`] checks the server.
    pub health_probe: HealthProbe,
    /// The cuObject mode's regions (RDMA R4), or `None` for bodies on the connection.
    pub direct: Option<DirectRegions>,
    /// Called once for each PUT body staged before the op's clock starts (see [`run`]), after a successful staging and
    /// on the same blocking-pool thread: a test stands slow staging work in with it. `None` in every run of the
    /// `s3-load` binary.
    pub stage_hook: Option<StageHook>,
}

/// A cuObject client's registered region (RDMA R4, development-only): the server RDMA-writes a GET's body into it and
/// RDMA-reads a PUT's body out of it. One per worker, at least the object size.
pub trait DirectRegion: Send {
    /// The region's P-5 descriptor, sent (signed) as `x-amz-rdma-token`.
    fn descriptor(&self) -> &str;
    /// Calls `f` with the region's first `n` bytes; `false` (and no call) when the region is shorter. Called only after
    /// the server answered, when its transfer is complete.
    fn read(&self, n: usize, f: &mut dyn FnMut(&[u8])) -> bool;
    /// Calls `f` with the region's first `n` bytes to write; `false` (and no call) when the region is shorter. Called
    /// only while no request naming the region is in flight.
    fn write(&mut self, n: usize, f: &mut dyn FnMut(&mut [u8])) -> bool;
}

/// Opens worker `w`'s region of at least `size` bytes.
pub type DirectRegions =
    Arc<dyn Fn(usize, u64) -> Result<Box<dyn DirectRegion>, String> + Send + Sync>;

/// [`Target::stage_hook`].
pub type StageHook = Arc<dyn Fn() + Send + Sync>;

/// The harness probe's form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthProbe {
    /// An unsigned `HEAD <health_path>`: the null sink and MinIO.
    Head,
    /// A signed PUT of the canary object ([`CANARY_SEED`], index 0, [`CANARY_SIZE`] bytes) to the target's bucket,
    /// then a signed GET of it, credited by the same rules as a timed operation (the exact MD5 ETag, then the length
    /// and SHA-256). For a server that serves no unauthenticated route, such as nv-stx-lb's `lb.s3` (signed GetObject
    /// and PutObject only): the probe then proves TLS, authentication, authorization and the object path end to end.
    Canary,
}

/// The canary object's seed: no run seed (`--seed`, default 20261110) shares its keys.
pub const CANARY_SEED: u64 = 0x4341_4e41_5259; // the ASCII bytes of "CANARY"
/// The canary object's size.
pub const CANARY_SIZE: u64 = 4096;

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
    /// Whether a `Populate` reads its objects back (`true`, the default). `false` (`--no-populate-readback`, populate
    /// only; RDMA R4 ruling (c), 7 November 2026) credits a population on its PUT answers alone: nothing measured
    /// rests on it, because every later GET checks each object's SHA-256 against the generated content.
    pub populate_readback: bool,
    /// GET only (`--range-tail N`): each GET asks for the object's last `N` bytes (`Range: bytes=-N`, signed), wants
    /// `206` with exactly those bytes (their SHA-256 against the generated content) and credits `N` bytes. `None` GETs
    /// the whole object. S6.9's tail-range cell: a small read that ends a record.
    pub range_tail: Option<u64>,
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
    /// Crediting by bytes (RDMA R4): every credited op's size spread evenly over its own `[start, end]`, the part
    /// inside this window. An op that started in the warm-up or ended after the last window adds its in-window share
    /// here (and nothing to `tally`); a refused or withdrawn op adds nothing. So the window need not be long against
    /// one operation, which completion crediting (`tally`, `gb_per_s`) requires.
    pub prorated_bytes: u64,
    pub prorated_gb_per_s: f64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    pub windows: Vec<Window>,
    pub total: Tally,
    pub warmup_ops: u64,
    /// Ops that completed after the last window (in flight at the deadline): counted, credited nowhere.
    pub late_ops: u64,
    /// The windows' `prorated_bytes`, summed.
    pub prorated_bytes: u64,
    /// Every credited op's bytes, whatever window (or none) it falls in: warm-up and late ops included, refused and
    /// withdrawn ops never. What the link counters around the whole run should carry (the G1 driver's oracle).
    pub verified_bytes: u64,
    /// Milliseconds from the run's start to its first completed op (any outcome), or `None` with no op: the first
    /// connect, TLS handshake and request together. It settles a stall like train-20261104T014043Z's from the record.
    pub first_completion_ms: Option<f64>,
    /// TCP+TLS connects the run's own ops opened (the read-back excluded): one per worker against a keep-alive server,
    /// one per op against one that closes after each response (nv-stx-lb after a body), so the record shows the cost
    pub connects: u64,
    pub readback_checked: u64,
    pub readback_failed: u64,
    /// A read-back mismatch or missing object: the run is a product failure, never a pass.
    pub product_failure: bool,
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type Conn = BufStream<Box<dyn Io>>;

/// Bytes a run stages before its clocks: a timed PUT on the connection arm holds each worker's whole body
/// (`stage_buf` in [`run`], the XO's 7 Nov 2026 R4 ruling: generated and MD5'd before the op's clock), so
/// `concurrency × size`; a cuObject PUT stages into its regions, and every other mode streams.
pub fn staged_bytes(mode: Mode, direct: bool, concurrency: usize, size: u64) -> u64 {
    if mode == Mode::Put && !direct {
        (concurrency as u64).saturating_mul(size)
    } else {
        0
    }
}

/// `MemAvailable` from `/proc/meminfo` text, in bytes (the kernel prints kB = KiB).
pub fn mem_available(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let mut f = line.split_whitespace().skip(1);
    let kib: u64 = f.next()?.parse().ok()?;
    (f.next() == Some("kB")).then(|| kib.saturating_mul(1024))
}

/// The preflight refusal (pass-4 t2 PUT 1 GiB c32: 32 GiB staged on a 16 GiB client, killed, rc 255, NO DATA): staging
/// more than 90 % of `MemAvailable` is refused before any request, with its numbers, instead of an OOM kill mid-run.
pub fn stage_refusal(staged: u64, available: u64) -> Option<String> {
    (staged > available / 10 * 9).then(|| {
        format!(
            "harness: a timed PUT stages concurrency x size = {staged} bytes before its clocks, more than 90 % of \
             the client's MemAvailable {available} bytes (lower the concurrency or use a larger client)"
        )
    })
}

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
    extra: &[(&str, String)],
) -> Result<(String, Vec<(String, String)>), String> {
    let path = format!("/{}/{key}", t.bucket);
    let mut headers = vec![("host".to_owned(), t.host.clone())];
    if let Some(n) = len {
        headers.push(("content-length".into(), n.to_string()));
    }
    // every header given here is signed (sigv4::sign signs the whole list): the token and the decoded length must be
    headers.extend(extra.iter().map(|(n, v)| ((*n).to_owned(), v.clone())));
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

/// Whether the server keeps the connection after this response: HTTP/1.1 persists unless the response says
/// `Connection: close` (RFC 9112 §9.6). nv-stx-lb closes after every request with a body, saying so (SEAM-07 §3.2,
/// its plan D2.5), so a PUT's connection is never reused; reusing it would turn the next op into a transport refusal.
fn keeps_alive(headers: &[(String, String)]) -> bool {
    !http1::header(headers, "connection").is_some_and(|v| {
        v.split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
    })
}

/// One PUT. `keep` is set to whether `c` may carry another request: false after a transport error or a response that
/// closes the connection, so the caller reconnects.
async fn put(
    c: &mut Conn,
    t: &Target,
    content: gen_data::Content,
    seed: u64,
    i: u64,
    size: u64,
    keep: &mut bool,
) -> Result<(), Refusal> {
    use md5::Digest;
    *keep = false;
    let tr = |e: String| Refusal::Transport(e);
    let (first, headers) =
        signed_head(t, "PUT", &gen_data::key(seed, i), Some(size), &[]).map_err(tr)?;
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
    *keep = keeps_alive(&r.headers);
    check_put(r.status, http1::header(&r.headers, "etag"), &want)
}

/// One GET, verified against `want`: the whole object, or with `tail` its last `tail` bytes (`206`). `keep` as for
/// [`put`].
#[allow(clippy::too_many_arguments)]
async fn get(
    c: &mut Conn,
    t: &Target,
    seed: u64,
    i: u64,
    size: u64,
    tail: Option<u64>,
    want: &[u8; 32],
    keep: &mut bool,
) -> Result<(), Refusal> {
    *keep = false;
    let tr = |e: String| Refusal::Transport(e);
    let range: Vec<(&str, String)> = tail
        .map(|n| ("range", format!("bytes=-{n}")))
        .into_iter()
        .collect();
    let (first, headers) =
        signed_head(t, "GET", &gen_data::key(seed, i), None, &range).map_err(tr)?;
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
    *keep = keeps_alive(&r.headers);
    match tail {
        None => check_get(r.status, n, size, &got, want),
        // a range answer is a 206; anything else (a 200 with the whole object included) is refused
        Some(_) if r.status != 206 => Err(Refusal::Status(r.status)),
        Some(len) => check_get(200, n, len, &got, want),
    }
}

/// Reads one response with an empty body: the status, the headers and the wire body's length.
async fn bodiless_response(c: &mut Conn) -> Result<(u16, Vec<(String, String)>, u64), Refusal> {
    let tr = |e: String| Refusal::Transport(e);
    let head = http1::read_head(c)
        .await
        .map_err(|e| tr(e.to_string()))?
        .ok_or_else(|| tr("connection closed".into()))?;
    let r = http1::parse_response(&head).map_err(|e| tr(e.to_string()))?;
    let fr = http1::framing(&r.headers, false).map_err(|e| tr(e.to_string()))?;
    let n = http1::read_body(c, fr, 64 << 10, |_| {})
        .await
        .map_err(|e| tr(e.to_string()))?;
    Ok((r.status, r.headers, n))
}

/// A 200 that moved its body by RDMA says so with `x-amz-rdma-reply` and carries no wire body.
fn direct_answer(status: u16, headers: &[(String, String)], wire: u64) -> Result<(), Refusal> {
    if status == 200 && http1::header(headers, "x-amz-rdma-reply").is_none() {
        return Err(Refusal::Transport("200 without x-amz-rdma-reply".into()));
    }
    if status == 200 && wire != 0 {
        return Err(Refusal::Transport(format!(
            "{wire} body bytes beside x-amz-rdma-reply"
        )));
    }
    Ok(())
}

/// Stages object `i` in `buf` (its whole body) and returns its MD5, the ETag the answer must carry.
fn stage_body(content: gen_data::Content, seed: u64, i: u64, buf: &mut [u8]) -> String {
    use md5::Digest;
    gen_data::fill_as(content, seed, i, 0, buf);
    gen_data::hex(&md5::Md5::digest(&*buf))
}

/// [`stage_body`] into a cuObject region's first `size` bytes.
fn stage_region(
    region: &mut dyn DirectRegion,
    content: gen_data::Content,
    seed: u64,
    i: u64,
    size: u64,
) -> Result<String, Refusal> {
    let tr = |e: String| Refusal::Transport(e);
    let n = usize::try_from(size).map_err(|_| tr("object larger than the address space".into()))?;
    let mut want = String::new();
    if !region.write(n, &mut |buf| want = stage_body(content, seed, i, buf)) {
        return Err(tr(format!(
            "the region is smaller than the {size}-byte object"
        )));
    }
    Ok(want)
}

/// One PUT of the staged `body` whose MD5 is `want`. `keep` as for [`put`].
async fn put_staged(
    c: &mut Conn,
    t: &Target,
    seed: u64,
    i: u64,
    body: &[u8],
    want: &str,
    keep: &mut bool,
) -> Result<(), Refusal> {
    *keep = false;
    let tr = |e: String| Refusal::Transport(e);
    let (first, headers) = signed_head(
        t,
        "PUT",
        &gen_data::key(seed, i),
        Some(body.len() as u64),
        &[],
    )
    .map_err(tr)?;
    http1::write_head(c, &first, &headers)
        .await
        .map_err(|e| tr(e.to_string()))?;
    c.write_all(body).await.map_err(|e| tr(e.to_string()))?;
    c.flush().await.map_err(|e| tr(e.to_string()))?;
    let head = http1::read_head(c)
        .await
        .map_err(|e| tr(e.to_string()))?
        .ok_or_else(|| tr("connection closed".into()))?;
    let r = http1::parse_response(&head).map_err(|e| tr(e.to_string()))?;
    let fr = http1::framing(&r.headers, false).map_err(|e| tr(e.to_string()))?;
    http1::read_body(c, fr, 64 << 10, |_| {})
        .await
        .map_err(|e| tr(e.to_string()))?;
    *keep = keeps_alive(&r.headers);
    check_put(r.status, http1::header(&r.headers, "etag"), want)
}

/// One cuObject PUT (RDMA R4) of the object staged in `region` (its MD5 is `want`): a signed PUT naming the region,
/// with no wire body; the server reads the body out of the region before it answers. `keep` as for [`put`].
#[allow(clippy::too_many_arguments)]
async fn put_direct(
    c: &mut Conn,
    t: &Target,
    region: &mut dyn DirectRegion,
    seed: u64,
    i: u64,
    size: u64,
    want: &str,
    keep: &mut bool,
) -> Result<(), Refusal> {
    *keep = false;
    let tr = |e: String| Refusal::Transport(e);
    let extra = [
        ("x-amz-rdma-token", region.descriptor().to_owned()),
        ("x-amz-decoded-content-length", size.to_string()),
    ];
    let (first, headers) =
        signed_head(t, "PUT", &gen_data::key(seed, i), Some(0), &extra).map_err(tr)?;
    http1::write_head(c, &first, &headers)
        .await
        .map_err(|e| tr(e.to_string()))?;
    c.flush().await.map_err(|e| tr(e.to_string()))?;
    let (status, headers, wire) = bodiless_response(c).await?;
    *keep = keeps_alive(&headers);
    direct_answer(status, &headers, wire)?;
    check_put(status, http1::header(&headers, "etag"), want)
}

/// One cuObject GET (RDMA R4), verified in `region` against `want` once the server answered. `keep` as for [`put`].
#[allow(clippy::too_many_arguments)]
async fn get_direct(
    c: &mut Conn,
    t: &Target,
    region: &mut dyn DirectRegion,
    seed: u64,
    i: u64,
    size: u64,
    want: &[u8; 32],
    keep: &mut bool,
) -> Result<(), Refusal> {
    *keep = false;
    let tr = |e: String| Refusal::Transport(e);
    let n = usize::try_from(size).map_err(|_| tr("object larger than the address space".into()))?;
    // the region is cleared first, so bytes an earlier GET left there can never pass for this GET's body
    if !region.write(n, &mut |b| b.fill(0)) {
        return Err(tr(format!(
            "the region is smaller than the {size}-byte object"
        )));
    }
    let extra = [("x-amz-rdma-token", region.descriptor().to_owned())];
    let (first, headers) =
        signed_head(t, "GET", &gen_data::key(seed, i), None, &extra).map_err(tr)?;
    http1::write_head(c, &first, &headers)
        .await
        .map_err(|e| tr(e.to_string()))?;
    c.flush().await.map_err(|e| tr(e.to_string()))?;
    let (status, headers, wire) = bodiless_response(c).await?;
    *keep = keeps_alive(&headers);
    direct_answer(status, &headers, wire)?;
    if status != 200 {
        return Err(Refusal::Status(status));
    }
    // the lb's reply is the byte count it wrote (services/nv-stx-lb/src/pipeline/direct.rs); unparsable counts as 0
    let written = http1::header(&headers, "x-amz-rdma-reply")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let mut got = [0u8; 32];
    let fits = region.read(n, &mut |body| {
        got.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, body).as_ref());
    });
    if !fits {
        return Err(tr(format!(
            "the region is smaller than the {size}-byte object"
        )));
    }
    check_get(status, written, size, &got, want)
}

/// The harness probe on a fresh connection, per [`Target::health_probe`]: the status (200 is healthy), or why it
/// failed. A run whose probe fails before or after is NO DATA, never a result (T1 pre-registration §7).
pub async fn probe(t: &Target) -> Result<u16, String> {
    match t.health_probe {
        HealthProbe::Head => probe_head(t).await,
        HealthProbe::Canary => probe_canary(t).await,
    }
}

/// [`HealthProbe::Canary`]: 200 when the canary's PUT and its GET are both credited; any refusal is the reason.
async fn probe_canary(t: &Target) -> Result<u16, String> {
    let mut c = connect(t).await?;
    let mut keep = false;
    put(
        &mut c,
        t,
        gen_data::Content::Random,
        CANARY_SEED,
        0,
        CANARY_SIZE,
        &mut keep,
    )
    .await
    .map_err(|r| format!("canary PUT refused: {r:?}"))?;
    if !keep {
        // nv-stx-lb closes after the PUT (a request with a body): the GET goes on a new connection
        c = connect(t).await?;
    }
    let want = gen_data::sha256(CANARY_SEED, 0, CANARY_SIZE);
    get(
        &mut c,
        t,
        CANARY_SEED,
        0,
        CANARY_SIZE,
        None,
        &want,
        &mut keep,
    )
    .await
    .map_err(|r| format!("canary GET refused: {r:?}"))?;
    Ok(200)
}

/// [`HealthProbe::Head`]: `HEAD <health_path>`.
async fn probe_head(t: &Target) -> Result<u16, String> {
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

/// The SHA-256 a GET of object `i` must return: of the whole object, or of its last `range_tail` bytes.
fn expected_sha(cfg: &Config, i: u64) -> [u8; 32] {
    let Some(n) = cfg.range_tail else {
        return gen_data::sha256_as(cfg.content, cfg.seed, i, cfg.size);
    };
    let mut tail = vec![0u8; usize::try_from(n).unwrap_or(0)];
    gen_data::fill_as(
        cfg.content,
        cfg.seed,
        i,
        cfg.size.saturating_sub(n),
        &mut tail,
    );
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &tail);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Every object's [`expected_sha`] (objects `0..cfg.objects`), hashed on up to `threads` OS threads (never more than
/// there are objects, at least one). Object `i` goes to thread `i / chunk` (`chunk` = objects / threads, rounded up):
/// one contiguous run of indices each, all objects one size, so the runs take about equal time. A thread holds one
/// generator block ([`gen_data::stream_as`]'s 1 MiB, or the range tail) and its own `(i, digest)` list (40 bytes an
/// object); the lists are merged into one map, so the result is the serial map's whatever the thread count. A C7b GET
/// set (11,520 x 64 MiB) took about 935 s on one thread of the c6in.32xlarge client (c7b-20261116), each GET cell.
fn expected_digests(cfg: &Config, threads: usize) -> BTreeMap<u64, [u8; 32]> {
    let n = cfg.objects;
    let threads = u64::try_from(threads.max(1)).unwrap_or(1).min(n.max(1));
    let chunk = n.div_ceil(threads);
    std::thread::scope(|s| {
        let parts: Vec<_> = (0..threads)
            .map(|k| {
                let (lo, hi) = ((k * chunk).min(n), ((k + 1) * chunk).min(n));
                s.spawn(move || {
                    (lo..hi)
                        .map(|i| (i, expected_sha(cfg, i)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        parts
            .into_iter()
            // a digest thread's panic is the caller's, as the serial computation's would be
            .flat_map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .collect()
    })
}

/// Runs one driver session and returns its report.
pub async fn run(t: Target, cfg: Config) -> Result<Report, String> {
    if cfg.concurrency == 0 || cfg.size == 0 {
        return Err("concurrency and size must be at least 1".into());
    }
    if cfg.mode == Mode::Get && cfg.objects == 0 {
        return Err("GET needs a populated object count".into());
    }
    if let Some(n) = cfg.range_tail
        && (cfg.mode != Mode::Get || t.direct.is_some() || n == 0 || n > cfg.size)
    {
        return Err("a range tail is for a connection GET, 1 ..= size bytes".into());
    }
    // expected digests for GET are computed before any timing, never inside a window: on every core the host offers
    let expected: Arc<BTreeMap<u64, [u8; 32]>> = Arc::new(if cfg.mode == Mode::Get {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        expected_digests(&cfg, cores)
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
    let timed = cfg.mode != Mode::Populate && limit.is_none();
    let deadline = timed.then(|| t0 + cfg.warmup + cfg.window * cfg.windows);
    let next = Arc::new(AtomicU64::new(0));
    let connects = Arc::new(AtomicU64::new(0));
    let ops = Arc::new(Mutex::new(Vec::new()));
    // one region per worker, opened before any timing (a failure is a setup error, never a refusal)
    let mut regions = Vec::with_capacity(cfg.concurrency);
    for w in 0..cfg.concurrency {
        regions.push(match &t.direct {
            Some(open) => Some(open(w, cfg.size).map_err(|e| format!("region {w}: {e}"))?),
            None => None,
        });
    }
    // A timed PUT measures the exchange only, in both arms (the XO's ruling of 7 November 2026 on the RDMA R4 split):
    // each op's body is generated and MD5'd before its clock starts, into the worker's cuObject region or, on the
    // connection arm, into a worker buffer of the object's size (the memory the cuObject arm's region already takes).
    // A `Populate` on the connection still streams its body: it is never timed, and a buffer per worker of a large
    // population's objects would cost c x size bytes for nothing.
    let stage_len = usize::try_from(cfg.size).map_err(|_| "size larger than the address space")?;
    let t = Arc::new(t);
    let mut tasks = Vec::new();
    for mut region in regions {
        let mut stage_buf =
            (region.is_none() && cfg.mode == Mode::Put).then(|| vec![0u8; stage_len]);
        let (t, next, connects, ops, expected, cfg) = (
            t.clone(),
            next.clone(),
            connects.clone(),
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
                // the body, staged before the clock (above): never timed in either arm, and on the blocking pool,
                // never a runtime thread, so one worker's staging cannot stall another worker's timed op (#1145 M2)
                let (content, seed, size, hook) =
                    (cfg.content, cfg.seed, cfg.size, t.stage_hook.clone());
                let staged = match (cfg.mode, region.take(), stage_buf.take()) {
                    (Mode::Put | Mode::Populate, Some(mut r), b) => {
                        let (r, s) = tokio::task::spawn_blocking(move || {
                            let s = stage_region(r.as_mut(), content, seed, i, size);
                            if let Some(h) = hook.filter(|_| s.is_ok()) {
                                h();
                            }
                            (r, s)
                        })
                        .await
                        .map_err(|_| "staging panicked")?;
                        (region, stage_buf) = (Some(r), b);
                        Some(s)
                    }
                    (Mode::Put, None, Some(mut b)) => {
                        let (b, want) = tokio::task::spawn_blocking(move || {
                            let want = stage_body(content, seed, i, &mut b);
                            if let Some(h) = hook {
                                h();
                            }
                            (b, want)
                        })
                        .await
                        .map_err(|_| "staging panicked")?;
                        stage_buf = Some(b);
                        Some(Ok(want))
                    }
                    (_, r, b) => {
                        (region, stage_buf) = (r, b);
                        None
                    }
                };
                let start = Instant::now();
                let mut keep = false;
                let outcome = match staged {
                    Some(Err(e)) => Err(e),
                    staged => {
                        let c = match &mut conn {
                            Some(c) => Ok(c),
                            None => {
                                connects.fetch_add(1, Ordering::Relaxed);
                                connect(&t).await.map(|c| conn.insert(c))
                            }
                        };
                        match (c, staged) {
                            (Err(e), _) => Err(Refusal::Transport(e)),
                            (Ok(c), Some(Ok(want))) => match (region.as_deref_mut(), &stage_buf) {
                                (Some(r), _) => {
                                    put_direct(c, &t, r, cfg.seed, i, cfg.size, &want, &mut keep)
                                        .await
                                }
                                (None, Some(b)) => {
                                    put_staged(c, &t, cfg.seed, i, b, &want, &mut keep).await
                                }
                                (None, None) => {
                                    Err(Refusal::Transport("a staged body without a buffer".into()))
                                }
                            },
                            (Ok(c), _) => match (cfg.mode, region.as_deref_mut()) {
                                (Mode::Get, None) => {
                                    get(
                                        c,
                                        &t,
                                        cfg.seed,
                                        i,
                                        cfg.size,
                                        cfg.range_tail,
                                        &expected[&i],
                                        &mut keep,
                                    )
                                    .await
                                }
                                (Mode::Get, Some(r)) => {
                                    get_direct(
                                        c,
                                        &t,
                                        r,
                                        cfg.seed,
                                        i,
                                        cfg.size,
                                        &expected[&i],
                                        &mut keep,
                                    )
                                    .await
                                }
                                // a connection-arm `Populate`, streamed (never timed)
                                (Mode::Put | Mode::Populate, _) => {
                                    put(c, &t, cfg.content, cfg.seed, i, cfg.size, &mut keep).await
                                }
                            },
                        }
                    }
                };
                // a transport error, or a response that closed the connection: the next op reconnects
                if !keep {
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
    let (mut readback_checked, mut readback_failed, mut product_failure) = (0u64, 0u64, false);

    // read-back for PUT and Populate: every acknowledged object at ≤ 64 MiB, else a seeded 10 % sample of ≥ 64
    let mut withdrawn: BTreeMap<u64, Refusal> = BTreeMap::new();
    if cfg.mode == Mode::Put || (cfg.mode == Mode::Populate && cfg.populate_readback) {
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
        // The read-back runs at the run's concurrency, each worker on its own connection, over one shared cursor. What
        // it reads, how it verifies and how a failure is counted are unchanged; only the wall time is. On one connection
        // the read-back of every 64 MiB object took longer than the timed run itself (T1-37 r2, 6 November 2026).
        if !sample.is_empty() {
            let sample = Arc::new(sample);
            let cursor = Arc::new(AtomicU64::new(0));
            let failed: Arc<Mutex<Vec<(u64, Refusal)>>> = Arc::new(Mutex::new(Vec::new()));
            let (content, seed, size) = (cfg.content, cfg.seed, cfg.size);
            let mut workers = Vec::new();
            for _ in 0..cfg.concurrency.clamp(1, sample.len()) {
                let (t, sample, cursor, failed) =
                    (t.clone(), sample.clone(), cursor.clone(), failed.clone());
                workers.push(tokio::spawn(async move {
                    let mut conn: Option<Conn> = None;
                    loop {
                        let k = usize::try_from(cursor.fetch_add(1, Ordering::Relaxed))
                            .map_err(|e| e.to_string())?;
                        let Some(&i) = sample.get(k) else { break };
                        let want = gen_data::sha256_as(content, seed, i, size);
                        let c = match &mut conn {
                            Some(c) => c,
                            None => conn.insert(connect(&t).await?),
                        };
                        let mut keep = false;
                        let res = get(c, &t, seed, i, size, None, &want, &mut keep).await;
                        if !keep {
                            conn = None; // reconnect before this worker's next read, never after its last
                        }
                        if let Err(r) = res {
                            failed
                                .lock()
                                .map_err(|_| "poisoned".to_owned())?
                                .push((i, r));
                        }
                    }
                    Ok::<(), String>(())
                }));
            }
            // an unreachable read-back (a connect that fails) is still NO DATA (Err) for the whole run
            for h in workers {
                h.await.map_err(|e| format!("read-back worker: {e}"))??;
            }
            readback_checked = sample.len() as u64;
            for (i, r) in std::mem::take(&mut *failed.lock().map_err(|_| "poisoned")?) {
                readback_failed += 1;
                product_failure = true;
                withdrawn.insert(i, Refusal::ReadbackFailed(Box::new(r)));
            }
        }
    }

    let mut rep = tally(&ops, &cfg, timed, t0, unix0, &withdrawn);
    rep.connects = connects.load(Ordering::Relaxed);
    (
        rep.readback_checked,
        rep.readback_failed,
        rep.product_failure,
    ) = (readback_checked, readback_failed, product_failure);
    Ok(rep)
}

/// The classification of a run's completed ops, by completion time, with no clock of its own: the caller passes the
/// run's origin (`t0`, and the wall clock read beside it, `unix0`), so a test can drive it with injected instants.
/// An op that completed before `t0 + warmup` is counted in `warmup_ops`, one that completed after the last window in
/// `late_ops`; neither is credited. Every other op lands in the window its completion time falls in.
fn tally(
    ops: &[Op],
    cfg: &Config,
    timed: bool,
    t0: Instant,
    unix0: f64,
    withdrawn: &BTreeMap<u64, Refusal>,
) -> Report {
    let unix = |t: Instant| unix0 + (t - t0).as_secs_f64();
    // the bytes one credited op moves
    let op_bytes = cfg.range_tail.unwrap_or(cfg.size);
    let mut rep = Report {
        first_completion_ms: ops
            .iter()
            .map(|o| o.end)
            .min()
            .map(|e| (e - t0).as_secs_f64() * 1e3),
        ..Report::default()
    };
    let n_windows = if timed { cfg.windows.max(1) } else { 1 };
    let mut win: Vec<Window> = (0..n_windows)
        .map(|k| Window {
            index: k,
            ..Window::default()
        })
        .collect();
    let mut lat: Vec<Vec<f64>> = vec![Vec::new(); n_windows as usize];
    let begin = t0 + if timed { cfg.warmup } else { Duration::ZERO };
    // completion crediting: the window an op's completion falls in; `None` in the warm-up
    let slot = |o: &Op| {
        (o.end >= begin).then(|| {
            if timed {
                ((o.end - begin).as_secs_f64() / cfg.window.as_secs_f64()) as usize
            } else {
                0
            }
        })
    };
    for o in ops {
        let Some(k) = slot(o) else {
            rep.warmup_ops += 1;
            continue;
        };
        let Some(w) = win.get_mut(k) else {
            rep.late_ops += 1; // completed after the last window: credited nowhere, as warm-up ops are
            continue;
        };
        match (&o.outcome, withdrawn.get(&o.i)) {
            (Ok(()), None) => {
                w.tally.credit(op_bytes);
                rep.total.credit(op_bytes);
                if cfg.mode != Mode::Get {
                    w.acked_bytes += op_bytes;
                }
                lat[k].push((o.end - o.start).as_secs_f64() * 1e3);
            }
            (Ok(()), Some(r)) => {
                w.acked_bytes += op_bytes;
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
    let bounds = |k: u32| {
        let s = begin + Duration::from_secs_f64(span * f64::from(k));
        (s, s + Duration::from_secs_f64(span))
    };
    // Crediting by bytes: each credited op's size spread evenly over its own [start, end], and the part inside window
    // k credited to k. An op of zero duration counts wholly where completion crediting puts it (`slot`).
    let mut share = vec![0f64; win.len()];
    for o in ops {
        if !matches!((&o.outcome, withdrawn.get(&o.i)), (Ok(()), None)) {
            continue;
        }
        rep.verified_bytes += cfg.size;
        let d = o.end.saturating_duration_since(o.start).as_secs_f64();
        if d == 0.0 {
            if let Some(s) = slot(o).and_then(|k| share.get_mut(k)) {
                *s += op_bytes as f64;
            }
            continue;
        }
        for (k, s) in (0u32..).zip(share.iter_mut()) {
            let (ws, we) = bounds(k);
            let (lo, hi) = (o.start.max(ws), o.end.min(we));
            *s += op_bytes as f64 * hi.saturating_duration_since(lo).as_secs_f64() / d;
        }
    }
    for (w, b) in win.iter_mut().zip(&share) {
        w.prorated_bytes = b.round() as u64;
        w.prorated_gb_per_s = b / span / 1e9;
        rep.prorated_bytes += w.prorated_bytes;
    }
    for (w, l) in win.iter_mut().zip(lat.iter_mut()) {
        w.gb_per_s = w.tally.credited_bytes as f64 / span / 1e9;
        let (start, _) = bounds(w.index);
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
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pass 4's cell (c32 x 1 GiB on a 16 GiB client) is refused; tier 1's (c32 x 64 MiB) and a streaming mode are
    /// not; a cuObject PUT stages into its regions, not a worker buffer.
    #[test]
    fn stage_preflight_refuses_what_cannot_fit_and_passes_what_can() {
        const GIB: u64 = 1 << 30;
        let avail =
            mem_available("MemTotal:       16000000 kB\nMemAvailable:   15549588 kB\n").unwrap();
        assert_eq!(avail, 15_549_588 * 1024);
        let t2 = staged_bytes(Mode::Put, false, 32, GIB);
        assert_eq!(t2, 32 * GIB);
        let why = stage_refusal(t2, avail).expect("32 GiB on 16 GiB is refused");
        assert!(
            why.contains("34359738368") && why.contains("MemAvailable"),
            "{why}"
        );
        assert_eq!(
            stage_refusal(staged_bytes(Mode::Put, false, 32, 64 << 20), avail),
            None
        );
        assert_eq!(staged_bytes(Mode::Get, false, 32, GIB), 0);
        assert_eq!(staged_bytes(Mode::Populate, false, 32, GIB), 0);
        assert_eq!(staged_bytes(Mode::Put, true, 32, GIB), 0);
        // exactly 90 % passes, one byte more is refused
        assert_eq!(stage_refusal(9 * GIB, 10 * GIB), None);
        assert!(stage_refusal(9 * GIB + 1, 10 * GIB).is_some());
        // no MemAvailable line, or a unit other than kB, is not read as a number
        assert_eq!(mem_available("MemTotal: 1 kB\n"), None);
        assert_eq!(mem_available("MemAvailable: 5 MB\n"), None);
    }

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

    /// The parallel digest map is the serial one: 37 objects x 4 KiB on 1, 3 and 8 threads (and more threads than
    /// objects), whole objects and a range tail, random and compressible content. The oracle is the generator itself
    /// (a whole object generated in one buffer and hashed), never `expected_sha`.
    #[test]
    fn expected_digests_on_any_thread_count_equal_the_serial_map() {
        fn oracle(cfg: &Config) -> BTreeMap<u64, [u8; 32]> {
            (0..cfg.objects)
                .map(|i| {
                    let mut body = vec![0u8; usize::try_from(cfg.size).unwrap()];
                    gen_data::fill_as(cfg.content, cfg.seed, i, 0, &mut body);
                    let from =
                        usize::try_from(cfg.size - cfg.range_tail.unwrap_or(cfg.size)).unwrap();
                    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body[from..]);
                    (i, <[u8; 32]>::try_from(d.as_ref()).unwrap())
                })
                .collect()
        }
        for (content, tail) in [
            (gen_data::Content::Random, None),
            (gen_data::Content::Random, Some(1000)),
            ("compressible:2.5".parse().unwrap(), None),
        ] {
            let cfg = Config {
                mode: Mode::Get,
                size: 4096,
                seed: 20_261_117,
                objects: 37,
                content,
                range_tail: tail,
                ..timed_cfg()
            };
            let want = oracle(&cfg);
            assert_eq!(want.len(), 37);
            for threads in [0, 1, 3, 8, 64] {
                assert_eq!(
                    expected_digests(&cfg, threads),
                    want,
                    "{threads} threads, {tail:?}"
                );
            }
            // the objects differ, so a map that swapped two indices could not pass
            assert_ne!(want[&0], want[&1]);
        }
        let none = Config {
            mode: Mode::Get,
            objects: 0,
            ..timed_cfg()
        };
        assert!(expected_digests(&none, 8).is_empty());
    }

    // `tally` with injected instants: every op is placed at an exact offset from one origin, so the warm-up and window
    // rules are checked without reading time (the live test, d36_s3load.rs, checks the same function on a real run by
    // conservation). One `Instant::now()` gives the origin; `Instant` has no other constructor.
    const MS: Duration = Duration::from_millis(1);

    fn timed_cfg() -> Config {
        Config {
            mode: Mode::Put,
            size: 1000,
            seed: 1,
            concurrency: 1,
            objects: 0,
            limit: None,
            warmup: 150 * MS,
            windows: 2,
            window: 250 * MS,
            content: gen_data::Content::Random,
            populate_readback: true,
            range_tail: None,
        }
    }

    fn op(t0: Instant, i: u64, start_ms: u32, end_ms: u32, outcome: Result<(), Refusal>) -> Op {
        Op {
            i,
            start: t0 + start_ms * MS,
            end: t0 + end_ms * MS,
            outcome,
        }
    }

    #[test]
    fn tally_discards_the_warm_up_and_splits_by_completion_time() {
        let t0 = Instant::now();
        let ops = [
            op(t0, 0, 0, 149, Ok(())), // completed in the warm-up: counted there, credited nowhere
            op(t0, 1, 100, 150, Ok(())), // completed exactly at the warm-up's end: window 0 (end < begin is warm-up)
            op(t0, 2, 10, 300, Ok(())), // started in the warm-up, completed in window 0: completion time decides
            op(t0, 3, 390, 400, Ok(())), // completed exactly at begin + window: window 1
            op(t0, 4, 500, 649, Ok(())), // the last instant inside window 1
            op(t0, 5, 600, 650, Ok(())), // completed at the deadline: after the last window, late
            op(t0, 6, 640, 900, Ok(())), // in flight at the deadline: late
        ];
        let r = tally(&ops, &timed_cfg(), true, t0, 1000.0, &BTreeMap::new());
        assert_eq!(r.warmup_ops, 1);
        assert_eq!(r.late_ops, 2);
        assert!(
            (r.first_completion_ms.unwrap_or(-1.0) - 149.0).abs() < 1e-9,
            "{r:?}"
        );
        let credited: Vec<u64> = r.windows.iter().map(|w| w.tally.credited_objects).collect();
        assert_eq!(credited, [2, 2]);
        assert_eq!(r.total.credited_objects, 4);
        assert_eq!(r.total.credited_bytes, 4000);
        assert_eq!(r.windows[0].acked_bytes, 2000);
        // every op is placed exactly once
        assert_eq!(
            r.warmup_ops + r.total.credited_objects + r.late_ops,
            ops.len() as u64
        );
        // the bounds come from the origin alone: unix0 + warm-up + k * window, each one window long
        let b: Vec<(f64, f64)> = r
            .windows
            .iter()
            .map(|w| (w.t_start_unix, w.t_end_unix))
            .collect();
        for (k, (s, e)) in b.iter().enumerate() {
            assert!((s - (1000.15 + 0.25 * k as f64)).abs() < 1e-9, "{b:?}");
            assert!((e - s - 0.25).abs() < 1e-9, "{b:?}");
        }
        // credited bytes over the window, and latency from the credited ops only: window 0's are 50 ms and 290 ms
        assert!((r.windows[0].gb_per_s - 2000.0 / 0.25 / 1e9).abs() < 1e-15);
        assert!(
            (r.windows[0].p99_ms - 290.0).abs() < 1e-9,
            "{:?}",
            r.windows[0]
        );
    }

    /// Crediting by bytes (the XO's conditions, 7 November 2026): a verified op that straddles two windows is credited
    /// in both, its shares summing to its size; a refused op that straddles one is credited nothing anywhere.
    #[test]
    fn prorated_bytes_split_a_verified_op_across_windows_and_never_credit_a_refusal() {
        let t0 = Instant::now();
        let shares =
            |r: &Report| -> Vec<u64> { r.windows.iter().map(|w| w.prorated_bytes).collect() };
        let none = BTreeMap::new();
        // windows: [150, 400) and [400, 650) ms
        let straddles = [op(t0, 0, 300, 500, Ok(()))];
        let r = tally(&straddles, &timed_cfg(), true, t0, 0.0, &none);
        assert_eq!(shares(&r), [500, 500], "{r:?}");
        assert_eq!(r.prorated_bytes, 1000, "the shares sum to the op's size");
        let credited: Vec<u64> = r.windows.iter().map(|w| w.tally.credited_bytes).collect();
        assert_eq!(credited, [0, 1000], "completion crediting is unchanged");
        let refused = [op(t0, 0, 200, 450, Err(Refusal::Status(503)))];
        let r = tally(&refused, &timed_cfg(), true, t0, 0.0, &none);
        assert_eq!((shares(&r), r.prorated_bytes), (vec![0, 0], 0), "{r:?}");

        // the edges: a warm-up op, a late op, a withdrawn op and a zero-duration op
        let ops = [
            op(t0, 0, 300, 500, Ok(())),                    // 500 + 500
            op(t0, 1, 200, 450, Err(Refusal::Status(503))), // nothing
            op(t0, 2, 160, 600, Ok(())), // acknowledged, read-back failed: nothing
            op(t0, 3, 50, 250, Ok(())), // started in the warm-up: its last 100 of 200 ms, 500, in window 0
            op(t0, 4, 600, 900, Ok(())), // late: its first 50 of 300 ms, 167, in window 1
            op(t0, 5, 420, 420, Ok(())), // zero duration: wholly where it completes, window 1
        ];
        let withdrawn = BTreeMap::from([(
            2,
            Refusal::ReadbackFailed(Box::new(Refusal::DigestMismatch)),
        )]);
        let r = tally(&ops, &timed_cfg(), true, t0, 0.0, &withdrawn);
        assert_eq!(shares(&r), [1000, 1667], "{r:?}");
        assert_eq!(r.prorated_bytes, 2667);
        // every credited op whole, wherever it falls: ops 0, 3, 4 and 5 (never 1, refused, or 2, withdrawn)
        assert_eq!(r.verified_bytes, 4000);
        assert!(
            (r.windows[1].prorated_gb_per_s - (500.0 + 1000.0 / 6.0 + 1000.0) / 0.25 / 1e9).abs()
                < 1e-15
        );
        // completion crediting of the same ops: window 0 has op 3, window 1 has ops 0 and 5; op 4 is late
        let credited: Vec<u64> = r.windows.iter().map(|w| w.tally.credited_bytes).collect();
        assert_eq!(credited, [1000, 2000]);
        assert_eq!(r.late_ops, 1);

        // an untimed run's one window holds every verified op whole
        let mut cfg = timed_cfg();
        cfg.limit = Some(2);
        let ops = [op(t0, 0, 0, 100, Ok(())), op(t0, 1, 100, 300, Ok(()))];
        let r = tally(&ops, &cfg, false, t0, 0.0, &none);
        assert_eq!((shares(&r), r.prorated_bytes), (vec![2000], 2000), "{r:?}");
    }

    #[test]
    fn tally_counts_refusals_where_they_complete_and_never_credits_them() {
        let t0 = Instant::now();
        let refused = || Err(Refusal::Status(503));
        let ops = [
            op(t0, 0, 0, 100, refused()), // a refusal in the warm-up is a warm-up op, not a window refusal
            op(t0, 1, 150, 200, refused()), // window 0
            op(t0, 2, 150, 210, Ok(())), // acknowledged, but its read-back failed: refused, acked bytes kept
            op(t0, 3, 450, 500, Ok(())), // window 1, credited
            op(t0, 4, 600, 700, refused()), // after the last window: late, not a window refusal
        ];
        let withdrawn = BTreeMap::from([(
            2,
            Refusal::ReadbackFailed(Box::new(Refusal::DigestMismatch)),
        )]);
        let r = tally(&ops, &timed_cfg(), true, t0, 0.0, &withdrawn);
        assert_eq!((r.warmup_ops, r.late_ops), (1, 1));
        assert_eq!(r.total.credited_objects, 1);
        assert_eq!(r.windows[1].tally.credited_objects, 1);
        let w0 = &r.windows[0].tally;
        assert_eq!(w0.credited_objects, 0);
        assert_eq!(w0.refused.get("status-503"), Some(&1));
        assert_eq!(w0.refused.get("readback-digest-mismatch"), Some(&1));
        assert_eq!(r.windows[0].acked_bytes, 1000);
        assert_eq!(r.total.refused_total(), 2);
    }

    #[test]
    fn an_untimed_tally_has_one_window_and_no_warm_up() {
        let t0 = Instant::now();
        let mut cfg = timed_cfg();
        cfg.limit = Some(3);
        let ops = [
            op(t0, 0, 0, 10, Ok(())), // inside the configured warm-up, but an untimed run has none
            op(t0, 1, 0, 900, Ok(())), // beyond the configured windows, but an untimed run has one open window
            op(t0, 2, 5, 20, Ok(())),
        ];
        let r = tally(&ops, &cfg, false, t0, 0.0, &BTreeMap::new());
        assert_eq!((r.warmup_ops, r.late_ops), (0, 0));
        assert!(
            (r.first_completion_ms.unwrap_or(-1.0) - 10.0).abs() < 1e-9,
            "{r:?}"
        );
        // no op at all: no first completion, never a 0 that reads as instant
        let none = tally(&[], &cfg, false, t0, 0.0, &BTreeMap::new());
        assert_eq!(none.first_completion_ms, None);
        assert_eq!(r.windows.len(), 1);
        assert_eq!(r.windows[0].tally.credited_objects, 3);
        // the window spans the run: the last completion, 900 ms after the origin
        assert!(
            (r.windows[0].t_end_unix - 0.9).abs() < 1e-9,
            "{:?}",
            r.windows[0]
        );
    }
}
