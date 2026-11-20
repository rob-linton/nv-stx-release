//! The meta-health read (OQ-D0-17 (B) slice 1; SEAM-19 §3.19 step (2)): PD's view of the metadata cluster, read by
//! CP-019 with its own meta-plane credential and answered on the broker socket (`nv_stx_metadata::broker`
//! `BrokerCall::MetaHealth`), so nv-stx-agent can judge a TiKV or PD member roll without holding a `meta` identity
//! (SEAM-13 INV-ID-25: only this broker, TiKV and PD hold one).
//!
//! - **What.** Five read-only PD HTTP routes, all on one PD endpoint so the view is one member's picture:
//!   [`HEALTH`] (each member's name, client URLs and health), [`STORES`] (each store's id, address and state; `up` is
//!   state `Up`), [`REPLICATE`] (`max-replicas`) and [`DOWN_PEER`] / [`MISS_PEER`] (their `count`). The vendored
//!   client-rust exposes no public PD read (its `pd` module is crate-private), and `max-replicas` and the region
//!   checks exist only on PD's HTTP API, so every value comes from there. Only `GET` is ever sent.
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
use nv_stx_metadata::broker::{self, MetaHealth, PdMember, TikvStore};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::client::{MetaLink, MetaTls, all_loopback};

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
}

/// The PD reader over CP-019's own link: the PD endpoints and the meta-plane link the TiKV client was built with.
#[derive(Clone, Debug)]
pub struct MetaHealthReader {
    endpoints: Vec<String>,
    link: MetaLink,
}

fn code(c: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(c).build()
}

impl MetaHealthReader {
    /// A reader of `endpoints` (each `ip:port`, the TiKV client's PD endpoints) over `link`.
    #[must_use]
    pub fn new(endpoints: Vec<String>, link: MetaLink) -> Self {
        Self { endpoints, link }
    }

    /// The view from the first endpoint that answers all five routes by `deadline` (module docs).
    ///
    /// # Errors
    /// `ERR_UNSUPPORTED` for a plaintext link to a non-loopback PD, `ERR_INTERNAL` when the credential cannot be
    /// read, `MD_DEADLINE` when the deadline passed, `MD_QUORUM_UNAVAILABLE` for every other failure.
    pub fn read(&self, deadline: Instant) -> Result<MetaHealth, NvStxError> {
        let tls = match &self.link {
            MetaLink::Mtls(t) => Some(tls_config(t).map_err(|why| {
                tracing::error!(reason = %why, "cp019.meta_health: the meta-plane credential could not be read");
                code(err::ERR_INTERNAL)
            })?),
            // SEAM-03 INV-MD-01: no TLS only to a PD on this host (operator ruling q40)
            MetaLink::LoopbackPlaintext if all_loopback(&self.endpoints) => None,
            MetaLink::LoopbackPlaintext => {
                tracing::error!(
                    "cp019.meta_health: a plaintext read of a non-loopback PD is refused"
                );
                return Err(code(err::ERR_UNSUPPORTED));
            }
        };
        let mut last = String::from("no PD endpoint");
        for ep in &self.endpoints {
            if Instant::now() >= deadline {
                break;
            }
            let get = |path: &str| http_get(ep, path, tls.clone(), deadline);
            match read_view(get) {
                Ok(v) => return Ok(v),
                Err(why) => {
                    tracing::warn!(endpoint = %ep, reason = %why, "cp019.meta_health: a PD endpoint gave no view");
                    last = why;
                }
            }
        }
        if Instant::now() >= deadline {
            tracing::warn!(reason = %last, "cp019.meta_health: no view within the read's budget");
            return Err(code(md::MD_DEADLINE));
        }
        Err(code(md::MD_QUORUM_UNAVAILABLE))
    }
}

impl MetaHealthSource for MetaHealthReader {
    fn read_by(&self, deadline: Instant) -> Result<MetaHealth, NvStxError> {
        self.read(deadline)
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

/// One `GET path` of `endpoint` by `deadline`: the body of a whole 200 answer.
fn http_get(
    endpoint: &str,
    path: &str,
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
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {endpoint}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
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

/// [`STORES`]: `{count, stores: [{store: {id, address, state_name, ...}, status: {...}}]}`; PD writes `"stores": null`
/// when it lists none.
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
                )? == "Up",
            })
        })
        .collect()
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

#[cfg(test)]
#[path = "meta_health_tests.rs"]
mod tests;
