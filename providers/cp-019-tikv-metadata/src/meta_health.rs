//! The meta-health read (OQ-D0-17 (B) slice 1; SEAM-19 §3.19 step (2)): PD's view of the metadata cluster, read by
//! CP-019 with its own meta-plane credential and answered on the broker socket (`nv_stx_metadata::broker`
//! `BrokerCall::MetaHealth`), so nv-stx-agent can judge a TiKV or PD member roll without holding a `meta` identity
//! (SEAM-13 INV-ID-25: only this broker, TiKV and PD hold one).
//!
//! - **What.** Five read-only PD HTTP routes, all on one PD endpoint so the view is one member's picture:
//!   [`HEALTH`] (each member's name, client URLs and health), [`STORES`] (each store's id, address and state; `up` is
//!   state `Up` with a heartbeat since the store last started, [`heartbeat_since_start`]), [`REPLICATE`]
//!   (`max-replicas`) and [`DOWN_PEER`] / [`MISS_PEER`] (their `count`). The vendored
//!   client-rust exposes no public PD read (its `pd` module is crate-private), and `max-replicas` and the region
//!   checks exist only on PD's HTTP API, so every value comes from there. The read sends only `GET`.
//! - **Roll** (OQ-D0-17 (B) slice 3; SEAM-19 §3.19 steps (3) and (6); [`run_roll`]). The broker's member-roll call
//!   (`BrokerCall::MetaRoll`) is the only writer here, and it writes only PD's scheduling state, never a record: a
//!   store's drain adds PD's [`EVICT_LEADER`] scheduler for it (`POST` [`SCHEDULERS`]), its resume removes the store
//!   from that scheduler (`DELETE`), and a PD member's drain transfers PD's leadership to the healthy member first by
//!   name when, and only when, the member is the leader (`POST` [`LEADER`]`/transfer/<name>`). Each action reads before
//!   it writes, so it is idempotent and a replay is safe; then the member's state is read ([`LEADER`], the scheduler's
//!   [`EVICT_LIST`] and the store's `leader_count`). Same link, bounds and failure rules as the read. A hold (pilot
//!   review HIGH-2) first takes or renews the cluster's one roll lease for the request's holder
//!   (`crate::meta_roll_lease`, a TiKV record, not PD), then counts the other rolls' evidence: the stores other than
//!   this member PD's evict-leader scheduler lists, plus 1 when another holder's live lease refused it. A resume
//!   releases the holder's lease after the scheduler. A hold with no lease wired is an error (fail closed).
//! - **How.** HTTP/1.0 with `Connection: close` (PD then answers without chunking and closes), over the same link the
//!   TiKV client uses ([`MetaLink`]): mutual TLS 1.3 on aws-lc-rs with the meta-plane CA, client chain and key read
//!   from their files at each read (as the TiKV client reads them by path), or plaintext only when every PD endpoint is
//!   a loopback IP (operator ruling q40). The server name is the endpoint's IP, as the TiKV client's. No DNS.
//! - **Bounds.** The whole read runs within one deadline (the broker's [`READ_BUDGET`], under storage's 1 s broker
//!   call bound); each connect is bounded by [`CONNECT_TIMEOUT`] and the deadline, each socket read and write by the
//!   deadline; an answer's head and body are capped ([`MAX_ANSWER_BYTES`]); a PEM file is at most 64 KiB. Endpoints
//!   are tried in order until one answers all five routes.
//! - **Failure.** Any failure (no endpoint answered, a status other than 200, a body not of PD's shape, a view out of
//!   the broker's bounds, the deadline) is an error, never a made-up healthy value: `MD_QUORUM_UNAVAILABLE`,
//!   `MD_DEADLINE`, `ERR_UNSUPPORTED` (a plaintext link to a non-loopback PD) or `ERR_INTERNAL` (the credential could
//!   not be read).
//! - **Logs.** A failure names the route and the reason text only; never a body, a key or a credential path's content.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::broker::{
    self, MetaHealth, MetaRollRequest, PdMember, RollAction, RollMember, RollState, TikvStore,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::client::{MetaLink, MetaTls, all_loopback};
use crate::meta_roll_lease::RollLease;

/// PD's members and their health.
pub const HEALTH: &str = "/pd/api/v1/health";
/// PD's stores (tombstones are not listed).
pub const STORES: &str = "/pd/api/v1/stores";
/// PD's replication config (`max-replicas`).
pub const REPLICATE: &str = "/pd/api/v1/config/replicate";
/// The regions with a down peer.
pub const DOWN_PEER: &str = "/pd/api/v1/regions/check/down-peer";
/// The regions missing a peer.
pub const MISS_PEER: &str = "/pd/api/v1/regions/check/miss-peer";
/// PD's leader member (roll); `POST {LEADER}/transfer/<name>` moves the leadership.
pub const LEADER: &str = "/pd/api/v1/leader";
/// PD's running schedulers (roll); `POST` adds one, `DELETE {SCHEDULERS}/<name>-<store>` removes a store from one.
pub const SCHEDULERS: &str = "/pd/api/v1/schedulers";
/// The evict-leader scheduler's stores (roll).
pub const EVICT_LIST: &str = "/pd/api/v1/scheduler-config/evict-leader-scheduler/list";
/// One store's row (roll): `{STORE}/<id>`.
pub const STORE: &str = "/pd/api/v1/store";
/// PD's evict-leader scheduler's name.
pub const EVICT_LEADER: &str = "evict-leader-scheduler";

/// The whole read's budget: under storage's 1 s broker call bound, so this read ends (and is refused `MD_DEADLINE`)
/// before the call bound cancels it.
pub const READ_BUDGET: Duration = Duration::from_millis(800);
/// The bound on one TCP connect (and never past the read's deadline).
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
/// The largest answer (head and body) read from one route.
pub const MAX_ANSWER_BYTES: usize = 4 << 20;
/// The largest PEM file read (a CA set, a chain or a key).
const MAX_PEM_BYTES: u64 = 64 << 10;

/// What reads the meta-health view: the PD reader in the product, a double in tests.
pub trait MetaHealthSource: Send + Sync {
    /// The view, read by `deadline` (blocking; the adapter runs it off the runtime's workers).
    ///
    /// # Errors
    /// As [`MetaHealthReader::read`].
    fn read_by(&self, deadline: Instant) -> Result<MetaHealth, NvStxError>;

    /// The member-roll call (OQ-D0-17 (B) slice 3, module docs "Roll"): `req`'s action executed by `deadline`, then
    /// the member's state read after it (blocking).
    ///
    /// # Errors
    /// As [`MetaHealthReader::roll`]; a source that does not roll is `ERR_FEATURE_DISABLED`.
    fn roll_by(&self, req: &MetaRollRequest, deadline: Instant) -> Result<RollState, NvStxError> {
        let _ = (req, deadline);
        Err(code(err::ERR_FEATURE_DISABLED))
    }
}

/// The PD reader over CP-019's own link: the PD endpoints and the meta-plane link the TiKV client was built with, and
/// the cluster roll lease the roll call's hold and resume use.
#[derive(Clone)]
pub struct MetaHealthReader {
    endpoints: Vec<String>,
    link: MetaLink,
    lease: Option<Arc<dyn RollLease>>,
}

impl std::fmt::Debug for MetaHealthReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetaHealthReader")
            .field("endpoints", &self.endpoints)
            .field("link", &self.link)
            .field("lease", &self.lease.is_some())
            .finish()
    }
}

fn code(c: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(c).build()
}

impl MetaHealthReader {
    /// A reader of `endpoints` (each `ip:port`, the TiKV client's PD endpoints) over `link`.
    #[must_use]
    pub fn new(endpoints: Vec<String>, link: MetaLink) -> Self {
        Self {
            endpoints,
            link,
            lease: None,
        }
    }

    /// The same reader whose roll call holds and releases `lease` (module docs, "Roll").
    #[must_use]
    pub fn with_lease(mut self, lease: Arc<dyn RollLease>) -> Self {
        self.lease = Some(lease);
        self
    }

    /// The view from the first endpoint that answers all five routes by `deadline` (module docs).
    ///
    /// # Errors
    /// `ERR_UNSUPPORTED` for a plaintext link to a non-loopback PD, `ERR_INTERNAL` when the credential cannot be
    /// read, `MD_DEADLINE` when the deadline passed, `MD_QUORUM_UNAVAILABLE` for every other failure.
    pub fn read(&self, deadline: Instant) -> Result<MetaHealth, NvStxError> {
        let tls = self.tls()?;
        self.first_endpoint(deadline, "view", |ep| {
            read_view(|path: &str| http(ep, "GET", path, None, tls.clone(), deadline))
        })
    }

    /// The member-roll call from the first endpoint that completes it by `deadline` (module docs, "Roll"). Every
    /// action reads before it writes, so running it again on the next endpoint is safe.
    ///
    /// # Errors
    /// As [`Self::read`].
    pub fn roll(&self, req: &MetaRollRequest, deadline: Instant) -> Result<RollState, NvStxError> {
        let tls = self.tls()?;
        self.first_endpoint(deadline, "roll", |ep| {
            run_roll(
                |method: &str, path: &str, body: Option<&str>| {
                    http(ep, method, path, body, tls.clone(), deadline)
                },
                self.lease.as_deref(),
                deadline,
                req,
            )
        })
    }

    /// The link's TLS client: `None` only for a plaintext link to loopback PD endpoints.
    fn tls(&self) -> Result<Option<Arc<ClientConfig>>, NvStxError> {
        match &self.link {
            MetaLink::Mtls(t) => Ok(Some(tls_config(t).map_err(|why| {
                tracing::error!(reason = %why, "cp019.meta_health: the meta-plane credential could not be read");
                code(err::ERR_INTERNAL)
            })?)),
            // SEAM-03 INV-MD-01: no TLS only to a PD on this host (operator ruling q40)
            MetaLink::LoopbackPlaintext if all_loopback(&self.endpoints) => Ok(None),
            MetaLink::LoopbackPlaintext => {
                tracing::error!(
                    "cp019.meta_health: a plaintext read of a non-loopback PD is refused"
                );
                Err(code(err::ERR_UNSUPPORTED))
            }
        }
    }

    /// `f`'s result from the first endpoint where it succeeds by `deadline`; the deadline passed is `MD_DEADLINE`,
    /// every endpoint failing `MD_QUORUM_UNAVAILABLE`.
    fn first_endpoint<T>(
        &self,
        deadline: Instant,
        what: &str,
        mut f: impl FnMut(&str) -> Result<T, String>,
    ) -> Result<T, NvStxError> {
        let mut last = String::from("no PD endpoint");
        for ep in &self.endpoints {
            if Instant::now() >= deadline {
                break;
            }
            match f(ep) {
                Ok(v) => return Ok(v),
                Err(why) => {
                    tracing::warn!(endpoint = %ep, what, reason = %why, "cp019.meta_health: a PD endpoint gave no answer");
                    last = why;
                }
            }
        }
        if Instant::now() >= deadline {
            tracing::warn!(what, reason = %last, "cp019.meta_health: no answer within the budget");
            return Err(code(md::MD_DEADLINE));
        }
        Err(code(md::MD_QUORUM_UNAVAILABLE))
    }
}

impl MetaHealthSource for MetaHealthReader {
    fn read_by(&self, deadline: Instant) -> Result<MetaHealth, NvStxError> {
        self.read(deadline)
    }

    fn roll_by(&self, req: &MetaRollRequest, deadline: Instant) -> Result<RollState, NvStxError> {
        self.roll(req, deadline)
    }
}

/// Reads at most [`MAX_PEM_BYTES`] of a regular file (never through a symlink) into a zeroized buffer.
fn read_pem(path: &std::path::Path, what: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{what}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{what}: not a regular file"));
    }
    let mut buf = Zeroizing::new(Vec::new());
    std::fs::File::open(path)
        .and_then(|f| {
            f.take(MAX_PEM_BYTES.saturating_add(1))
                .read_to_end(&mut buf)
        })
        .map_err(|e| format!("{what}: {e}"))?;
    if buf.len() as u64 > MAX_PEM_BYTES {
        return Err(format!("{what}: over {MAX_PEM_BYTES} bytes"));
    }
    Ok(buf)
}

/// The mutual-TLS client of the meta plane: TLS 1.3 on aws-lc-rs, the meta-plane CA as the only roots, and the
/// CP-019 client chain and key.
fn tls_config(t: &MetaTls) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    let ca = read_pem(t.ca.path(), "meta-plane CA")?;
    for c in CertificateDer::pem_slice_iter(&ca) {
        roots
            .add(c.map_err(|_| "meta-plane CA: not PEM certificates".to_owned())?)
            .map_err(|_| "meta-plane CA: a certificate is refused".to_owned())?;
    }
    if roots.is_empty() {
        return Err("meta-plane CA: no certificate".into());
    }
    let chain_pem = read_pem(&t.cert, "client chain")?;
    let chain = CertificateDer::pem_slice_iter(&chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "client chain: not PEM certificates".to_owned())?;
    if chain.is_empty() {
        return Err("client chain: no certificate".into());
    }
    let key_pem = read_pem(&t.key, "client key")?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|_| "client key: not a PEM key".to_owned())?;
    let cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| "TLS 1.3 is not offered".to_owned())?
    .with_root_certificates(roots)
    .with_client_auth_cert(chain, key)
    .map_err(|_| "client chain and key do not match".to_owned())?;
    Ok(Arc::new(cfg))
}

fn remaining(deadline: Instant) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| "the read's deadline passed".to_owned())
}

/// One `method path` of `endpoint` by `deadline`, with a JSON `body` when given: the body of a whole 200 answer.
fn http(
    endpoint: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    tls: Option<Arc<ClientConfig>>,
    deadline: Instant,
) -> Result<String, String> {
    let addr: SocketAddr = endpoint
        .parse()
        .map_err(|_| "the endpoint is not ip:port".to_owned())?;
    let sock = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT.min(remaining(deadline)?))
        .map_err(|e| format!("connect: {e}"))?;
    let left = remaining(deadline)?;
    sock.set_read_timeout(Some(left))
        .and_then(|()| sock.set_write_timeout(Some(left)))
        .map_err(|e| format!("socket timeouts: {e}"))?;
    let request = match body {
        None => format!(
            "{method} {path} HTTP/1.0\r\nHost: {endpoint}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        ),
        Some(b) => format!(
            "{method} {path} HTTP/1.0\r\nHost: {endpoint}\r\nAccept: application/json\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        ),
    };
    let raw = match tls {
        Some(cfg) => {
            let conn = ClientConnection::new(cfg, ServerName::IpAddress(addr.ip().into()))
                .map_err(|e| format!("tls: {e}"))?;
            exchange(StreamOwned::new(conn, sock), request.as_bytes(), deadline)?
        }
        None => exchange(sock, request.as_bytes(), deadline)?,
    };
    parse_response(&raw)
}

/// Sends `request` and reads the answer until the peer closes, within [`MAX_ANSWER_BYTES`] and `deadline`.
fn exchange(
    mut s: impl Read + Write,
    request: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    s.write_all(request)
        .and_then(|()| s.flush())
        .map_err(|e| format!("send: {e}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        remaining(deadline)?;
        match s.read(&mut chunk) {
            Ok(0) => return Ok(buf),
            Ok(n) => {
                buf.extend_from_slice(chunk.get(..n).ok_or("read past the buffer")?);
                if buf.len() > MAX_ANSWER_BYTES {
                    return Err(format!("answer over {MAX_ANSWER_BYTES} bytes"));
                }
            }
            // a server that closes without close_notify still sent its whole answer; the length and JSON checks
            // below refuse a truncated one
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(buf),
            Err(e) => return Err(format!("read after {} bytes: {e}", buf.len())),
        }
    }
}

/// The body of a whole HTTP/1.x answer whose status is 200; a `Content-Length` it states must match the body.
///
/// # Errors
/// No head, another status, a length mismatch, or a body that is not UTF-8.
pub(crate) fn parse_response(raw: &[u8]) -> Result<String, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no end of the answer's head")?;
    let head = std::str::from_utf8(raw.get(..split).ok_or("no head")?)
        .map_err(|_| "the head is not UTF-8")?;
    let body = raw.get(split.saturating_add(4)..).ok_or("no body")?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let mut parts = status.split_whitespace();
    if !parts.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err("not an HTTP/1.x answer".into());
    }
    match parts.next() {
        Some("200") => {}
        Some(other) => return Err(format!("status {other}")),
        None => return Err("no status".into()),
    }
    for l in lines {
        if let Some((k, v)) = l.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            let n: usize = v
                .trim()
                .parse()
                .map_err(|_| "Content-Length is not a number")?;
            if n != body.len() {
                return Err(format!("Content-Length {n} but {} body bytes", body.len()));
            }
        }
    }
    String::from_utf8(body.to_vec()).map_err(|_| "the body is not UTF-8".into())
}

fn json(body: &str) -> Result<Value, String> {
    serde_json::from_str(body).map_err(|_| "not JSON".to_owned())
}

fn text(v: &Value, what: &str) -> Result<String, String> {
    v.as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("{what} is not a string"))
}

/// [`HEALTH`]: an array of `{name, client_urls, health, ...}`.
///
/// # Errors
/// Not JSON of that shape.
pub fn parse_health(body: &str) -> Result<Vec<PdMember>, String> {
    let v = json(body)?;
    let members = v.as_array().ok_or("PD health is not an array")?;
    members
        .iter()
        .map(|m| {
            let urls = m
                .get("client_urls")
                .and_then(Value::as_array)
                .ok_or("a member has no client_urls array")?;
            Ok(PdMember {
                name: text(m.get("name").ok_or("a member has no name")?, "name")?,
                client_urls: urls
                    .iter()
                    .map(|u| text(u, "a client URL"))
                    .collect::<Result<_, _>>()?,
                healthy: m
                    .get("health")
                    .and_then(Value::as_bool)
                    .ok_or("a member has no boolean health")?,
            })
        })
        .collect()
}

/// [`STORES`]: `{count, stores: [{store: {id, address, state_name, ...}, status: {start_ts, last_heartbeat_ts, ...}}]}`;
/// PD writes `"stores": null` when it lists none. A store is `up` when PD's state is `Up` and it heartbeated since it
/// last started ([`heartbeat_since_start`]).
///
/// # Errors
/// Not JSON of that shape.
pub fn parse_stores(body: &str) -> Result<Vec<TikvStore>, String> {
    let v = json(body)?;
    let doc = v.as_object().ok_or("PD stores is not an object")?;
    let rows = match doc.get("stores") {
        Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        _ => return Err("PD stores has no stores array".into()),
    };
    rows.iter()
        .map(|r| {
            let s = r.get("store").ok_or("a row has no store")?;
            Ok(TikvStore {
                id: s
                    .get("id")
                    .and_then(Value::as_u64)
                    .ok_or("a store has no numeric id")?,
                address: text(s.get("address").ok_or("a store has no address")?, "address")?,
                up: text(
                    s.get("state_name").ok_or("a store has no state_name")?,
                    "state_name",
                )? == "Up"
                    && r.get("status").is_some_and(heartbeat_since_start),
            })
        })
        .collect()
}

/// Whether a store's PD `status` shows a heartbeat after the store last started: `last_heartbeat_ts` in a later second
/// than `start_ts`. PD keeps a store `Up` until its last heartbeat is 20 s old, and a store started again registers its
/// new `start_ts` before its first heartbeat (about 10 s later), so in between PD shows `Up` for a store it has not
/// heard from since its restart (oqd017b run 8: `start_ts` 09:43:11Z, last heartbeat 09:43:10.43 until 09:43:21.36;
/// run 5: such a store turned `Disconnected` 3 s after it read `Up`). Either time missing or not RFC 3339 is `false`
/// (fail closed). Only PD's two times are compared, never this node's clock.
#[must_use]
pub fn heartbeat_since_start(status: &Value) -> bool {
    let at = |k: &str| status.get(k).and_then(Value::as_str).and_then(rfc3339_secs);
    matches!((at("last_heartbeat_ts"), at("start_ts")), (Some(hb), Some(start)) if hb > start)
}

/// The Unix seconds of an RFC 3339 time as PD writes it (`2026-11-20T09:43:11Z`, `...11.123456789Z` or
/// `...11+08:00`); the fraction is dropped. `None` for anything else.
fn rfc3339_secs(t: &str) -> Option<i64> {
    let b = t.as_bytes();
    let num = |r: std::ops::Range<usize>| num_in(t, r);
    if b.len() < 20
        || b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || !matches!(b.get(10), Some(b'T' | b't'))
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
    {
        return None;
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, s) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    // the fraction, then the offset
    let mut rest = t.get(19..)?;
    if let Some(f) = rest.strip_prefix('.') {
        let n = f.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        rest = f.get(n..)?;
    }
    let offset = match rest {
        "Z" | "z" => 0,
        o if o.len() == 6 && o.as_bytes().get(3) == Some(&b':') => {
            let sign = match o.as_bytes().first() {
                Some(b'+') => 1,
                Some(b'-') => -1,
                _ => return None,
            };
            let (oh, om) = (num_in(o, 1..3)?, num_in(o, 4..6)?);
            sign * (oh * 3600 + om * 60)
        }
        _ => return None,
    };
    // days from 1970-01-01 of the proleptic Gregorian date (H. Hinnant's days_from_civil)
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + s - offset)
}

/// The decimal digits of `s[r]`, or `None`.
fn num_in(s: &str, r: std::ops::Range<usize>) -> Option<i64> {
    let v = s.get(r)?;
    v.bytes()
        .all(|c| c.is_ascii_digit())
        .then(|| v.parse().ok())
        .flatten()
}

/// [`REPLICATE`]: `{"max-replicas": n, ...}`, `n` at least 1.
///
/// # Errors
/// Not JSON of that shape, or `max-replicas` 0.
pub fn parse_max_replicas(body: &str) -> Result<u64, String> {
    let n = json(body)?
        .get("max-replicas")
        .and_then(Value::as_u64)
        .ok_or("PD replicate config has no numeric max-replicas")?;
    if n == 0 {
        return Err("PD reports max-replicas 0".into());
    }
    Ok(n)
}

/// [`DOWN_PEER`] or [`MISS_PEER`]: `{count, regions: [...]}`.
///
/// # Errors
/// Not JSON with a numeric `count`.
pub fn parse_region_count(body: &str) -> Result<u64, String> {
    json(body)?
        .get("count")
        .and_then(Value::as_u64)
        .ok_or_else(|| "PD region check has no numeric count".to_owned())
}

/// The view from one source: `get(path)` answers a route's 200 body. The first failure is the error, naming its
/// route; a view out of the broker's bounds is refused here, so it is never sent.
///
/// # Errors
/// A route did not answer, its body did not parse, or the view is out of bounds.
pub fn read_view(
    mut get: impl FnMut(&str) -> Result<String, String>,
) -> Result<MetaHealth, String> {
    let mut route = |path: &str| get(path).map_err(|e| format!("{path}: {e}"));
    fn at(path: &'static str) -> impl Fn(String) -> String {
        move |e| format!("{path}: {e}")
    }
    let members = parse_health(&route(HEALTH)?).map_err(at(HEALTH))?;
    let stores = parse_stores(&route(STORES)?).map_err(at(STORES))?;
    let max_replicas = parse_max_replicas(&route(REPLICATE)?).map_err(at(REPLICATE))?;
    let down_peer_regions = parse_region_count(&route(DOWN_PEER)?).map_err(at(DOWN_PEER))?;
    let miss_peer_regions = parse_region_count(&route(MISS_PEER)?).map_err(at(MISS_PEER))?;
    let view = MetaHealth {
        members,
        stores,
        max_replicas,
        down_peer_regions,
        miss_peer_regions,
    };
    // SEAM-03 INV-MD-34: a view the broker's reader would refuse is no view
    broker::check_health(&view).map_err(|e| format!("the view is out of bounds: {}", e.why))?;
    Ok(view)
}

/// [`LEADER`]: PD's leader member, `{name, member_id, client_urls, ...}`.
///
/// # Errors
/// Not JSON with a string `name`.
pub fn parse_leader(body: &str) -> Result<String, String> {
    text(
        json(body)?.get("name").ok_or("PD leader has no name")?,
        "PD leader name",
    )
}

/// [`SCHEDULERS`]: a JSON array of the running schedulers' names; whether PD's evict-leader scheduler is one.
///
/// # Errors
/// Not a JSON array of strings.
pub fn parse_has_evict_leader(body: &str) -> Result<bool, String> {
    let v = json(body)?;
    let names = v.as_array().ok_or("PD schedulers is not an array")?;
    let mut found = false;
    for n in names {
        found |= n.as_str().ok_or("a scheduler name is not a string")? == EVICT_LEADER;
    }
    Ok(found)
}

/// [`EVICT_LIST`]: `{"store-id-ranges": {"<store id>": [...], ...}, ...}`; whether `store` is listed.
///
/// # Errors
/// Not JSON with a `store-id-ranges` object.
pub fn parse_evict_lists(body: &str, store: u64) -> Result<bool, String> {
    let v = json(body)?;
    let ranges = v
        .get("store-id-ranges")
        .and_then(Value::as_object)
        .ok_or("PD evict-leader config has no store-id-ranges object")?;
    Ok(ranges.contains_key(&store.to_string()))
}

/// `/pd/api/v1/store/{id}`: `{store: {id, ...}, status: {leader_count, start_ts, ...}}`; the store's leader count and
/// its start mark (`start_ts`, opaque, changing when the store starts again). The row's `store.id` must be the store
/// asked for.
///
/// # Errors
/// Not JSON of that shape, or another store's row.
pub fn parse_store_status(body: &str, store: u64) -> Result<(u64, String), String> {
    let v = json(body)?;
    if v.get("store")
        .and_then(|s| s.get("id"))
        .and_then(Value::as_u64)
        != Some(store)
    {
        return Err("PD store row is not the store asked for".into());
    }
    let status = v.get("status");
    let leaders = status
        .and_then(|s| s.get("leader_count"))
        .and_then(Value::as_u64)
        .ok_or_else(|| "PD store status has no numeric leader_count".to_owned())?;
    let started = status
        .and_then(|s| s.get("start_ts"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "PD store status has no start_ts".to_owned())?;
    Ok((leaders, started.to_owned()))
}

/// Whether `name` may stand in a PD route's path: 1..=256 bytes of ASCII letters, digits, `.`, `_` and `-`.
fn path_safe(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= broker::HEALTH_TEXT_MAX
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether PD's evict-leader scheduler lists `store`: the scheduler list first, its config only when it runs.
fn evicting(
    call: &mut impl FnMut(&str, &str, Option<&str>) -> Result<String, String>,
    store: u64,
) -> Result<bool, String> {
    if !parse_has_evict_leader(&call("GET", SCHEDULERS, None)?)? {
        return Ok(false);
    }
    parse_evict_lists(&call("GET", EVICT_LIST, None)?, store)
}

/// [`EVICT_LIST`]: the store IDs its `store-id-ranges` object lists.
///
/// # Errors
/// Not JSON with a `store-id-ranges` object, or a key that is not a store ID.
pub fn parse_evict_stores(body: &str) -> Result<Vec<u64>, String> {
    let v = json(body)?;
    v.get("store-id-ranges")
        .and_then(Value::as_object)
        .ok_or("PD evict-leader config has no store-id-ranges object")?
        .keys()
        .map(|k| {
            k.parse::<u64>()
                .map_err(|_| "a PD evict-leader store key is not a store ID".to_owned())
        })
        .collect()
}

/// Every store PD's evict-leader scheduler lists (none when it does not run).
fn evicted_stores(
    call: &mut impl FnMut(&str, &str, Option<&str>) -> Result<String, String>,
) -> Result<Vec<u64>, String> {
    if !parse_has_evict_leader(&call("GET", SCHEDULERS, None)?)? {
        return Ok(Vec::new());
    }
    parse_evict_stores(&call("GET", EVICT_LIST, None)?)
}

/// The member as a lease names it, for diagnosis.
fn member_text(m: &RollMember) -> String {
    match m {
        RollMember::Store(id) => format!("store:{id}"),
        RollMember::Pd(name) => format!("pd:{name}"),
    }
}

/// The roll call over one source (module docs, "Roll"): `call(method, path, body)` answers a route's 200 body. The
/// action reads before it writes (a store already evicted is not added again, one not evicted is not removed, a PD
/// member that is not the leader transfers nothing), so it is idempotent; then the member's state is read and checked.
/// A hold takes or renews `lease` for the request's holder first, then counts the other rolls' evidence; a resume
/// releases the holder's lease after the scheduler (module docs, "Roll"); `deadline` bounds the lease calls.
///
/// # Errors
/// A route did not answer or its body did not parse (naming the route), a PD member with no other healthy member to
/// lead, a name not safe in a path, a hold with no `lease` or a failed lease call, or a state out of the broker's
/// bounds.
pub fn run_roll(
    mut call: impl FnMut(&str, &str, Option<&str>) -> Result<String, String>,
    lease: Option<&dyn RollLease>,
    deadline: Instant,
    req: &MetaRollRequest,
) -> Result<RollState, String> {
    let mut c =
        |m: &str, p: &str, b: Option<&str>| call(m, p, b).map_err(|e| format!("{m} {p}: {e}"));
    let (mut lease_held, mut other_rolls) = (false, 0u64);
    if req.action == RollAction::Hold {
        // this roll's evidence first (the lease), then the other rolls' (pilot review HIGH-2)
        let lease =
            lease.ok_or("no cluster roll lease is wired: the roll lease cannot be taken")?;
        lease_held = lease.hold(&req.holder, &member_text(&req.member), deadline)?;
        let own = match &req.member {
            RollMember::Store(id) => Some(*id),
            RollMember::Pd(_) => None,
        };
        let others = evicted_stores(&mut c)?
            .into_iter()
            .filter(|s| Some(*s) != own)
            .count();
        other_rolls = u64::try_from(others)
            .unwrap_or(u64::MAX)
            .saturating_add(u64::from(!lease_held));
    }
    match (&req.action, &req.member) {
        (RollAction::Read | RollAction::Hold, _) | (RollAction::Resume, RollMember::Pd(_)) => {}
        (RollAction::Drain, RollMember::Store(id)) => {
            if !evicting(&mut c, *id)? {
                let body = format!("{{\"name\":\"{EVICT_LEADER}\",\"store_id\":{id}}}");
                c("POST", SCHEDULERS, Some(&body))?;
                tracing::info!(
                    f.store_id = id,
                    "cp019.meta_roll: evict-leader scheduler added for the store"
                );
            }
        }
        (RollAction::Resume, RollMember::Store(id)) => {
            if evicting(&mut c, *id)? {
                c("DELETE", &format!("{SCHEDULERS}/{EVICT_LEADER}-{id}"), None)?;
                tracing::info!(
                    f.store_id = id,
                    "cp019.meta_roll: the store is removed from the evict-leader scheduler"
                );
            }
        }
        (RollAction::Drain, RollMember::Pd(name)) => {
            let leader = parse_leader(&c("GET", LEADER, None)?)?;
            if leader == *name {
                let members = parse_health(&c("GET", HEALTH, None)?)?;
                let mut others: Vec<&PdMember> = members
                    .iter()
                    .filter(|m| m.healthy && m.name != *name && path_safe(&m.name))
                    .collect();
                others.sort_by(|a, b| a.name.cmp(&b.name));
                let next = others
                    .first()
                    .ok_or("no other healthy PD member to take the leadership")?;
                c(
                    "POST",
                    &format!("{LEADER}/transfer/{}", next.name),
                    Some(""),
                )?;
                tracing::info!(f.member = %name, f.next = %next.name, "cp019.meta_roll: PD leadership transfer submitted");
            }
        }
    }
    // the resume releases only this roll's lease, after its scheduler (another holder's lease is never touched)
    if req.action == RollAction::Resume
        && let Some(lease) = lease
    {
        lease.release(&req.holder, deadline)?;
    }
    let pd_leader = parse_leader(&c("GET", LEADER, None)?)?;
    let (evicting_now, (leader_count, store_started)) = match &req.member {
        RollMember::Store(id) => (
            evicting(&mut c, *id)?,
            parse_store_status(&c("GET", &format!("{STORE}/{id}"), None)?, *id)?,
        ),
        RollMember::Pd(_) => (false, (0, String::new())),
    };
    let state = RollState {
        evicting: evicting_now,
        leader_count,
        pd_leader,
        store_started,
        lease_held,
        other_rolls,
    };
    // SEAM-03 INV-MD-34: a state the broker's reader would refuse is no state
    broker::check_roll(&state)
        .map_err(|e| format!("the roll state is out of bounds: {}", e.why))?;
    Ok(state)
}

#[cfg(test)]
#[path = "meta_health_tests.rs"]
mod tests;
