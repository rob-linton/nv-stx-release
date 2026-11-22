//! S4.14 keys-list e2e: CP-023's cluster key routes, the KMS hop (SEAM-17 §3.21.3 path 2, OD-MGT-08; SEAM-22 §3.19;
//! nv-stx's SEAM-17 ruling R1 and nv-stx6's SEAM-16 ruling R1b, 16 November 2026).
//!
//! CP-023 cannot evaluate (providers never call `internal.auz.evaluate`): the agent asks storage, and on its explicit
//! ALLOW puts the op, its exact body and the SEAM-14 `KmsAdminAssertion` storage minted into the routed
//! `DispatchRequest`'s field 15 ([`KmsAdminHop`]). CP-023 builds the SEAM-22 `KmsAdminRequest` from it and posts it to
//! the KMS card's agent, `POST /v1/system/kms/admin-requests`, which relays it over the card's SCC to nv-stx-kms. The
//! KMS verifies the assertion itself; CP-023 adds no authority.
//!
//! - **Field gate** ([`gate`], R1b (3)), before any route runs: one table row per key route, each naming exactly one
//!   op ([`KEY_ROUTES`]: `namespaces.keys.list` and `namespaces.keys.get` → `0x0228`, `namespaces.keys.rotate` →
//!   `0x0220`, `namespaces.keys.revoke` → `0x0222`; the last two are keyed, [`kms_request_id`]). `kms_admin` on any other
//!   operation is refused (`ERR_MALFORMED_MESSAGE`: the host never sends it there); a key route without it, or with an
//!   op that is not its row's, is `AUZ_DENIED` (no authorization was carried for this op).
//! - **Bounds** (R1b (4)): the body at most `nv_stx_kms_proto::admin::MAX_OP_BODY` and the assertion at most
//!   `MAX_ASSERTION` bytes, checked before either is copied into the request (`ERR_LIMIT_EXCEEDED`); neither is ever
//!   parsed here. The assertion moves into the request and the request's encoding is a zeroizing buffer; both are
//!   dropped (and wiped) once the POST is written. `Debug` shows lengths only; nothing here logs a body, an assertion, a
//!   principal or a key.
//! - **Egress** ([`MtlsRelay`], R1b (1), (2), (5)). Rule (SEAM-16 provider egress, CP-023 KMS hop): CP-023 dials only
//!   the KMS card's `agent.mgmt` endpoint it resolves itself ([`KmsEndpoint`], never from the request, the op body, a
//!   header or the dispatch), at the constant path [`ADMIN_REQUESTS_PATH`], over TLS 1.3 only: no redirect is followed
//!   (any status but 200 is an answer, never a new target) and there is no plaintext fallback. The server must present
//!   the `mgmt` profile chain of exactly that card (SEAM-13 `mgmt-tls-v1`: the endpoint record's `NodeId` and `MK`
//!   fingerprint pin), and CP-023 presents its own `plugin-worker/q/cp-023` leaf from its own credential store
//!   ([`ClientLeaf`]), never anything carried in a dispatch. No leaf is `ERR_DEPENDENCY_UNAVAILABLE` (503), never an
//!   anonymous handshake. The dispatch's deadline bounds the whole POST (at most [`POST_CAP`]); a passed deadline, an
//!   unreachable or misidentified card, or a non-200 relay answer is `ERR_DEPENDENCY_UNAVAILABLE` (503, retryable).
//! - **Answer**: the relay's 200 body is the `KmsAdminResult`, returned as the dispatch's 200 body byte for byte, a KMS
//!   refusal (`KMS_NOT_LEADER` with its hint included) unchanged; the agent renders it.
//!
//! **Endpoint source** (interim, reported): main holds no cluster inventory or endpoint record naming a KMS card's
//! `agent.mgmt` address and identity that a provider can read (SEAM-11/SEAM-12 own those; CP-023 never reads TiKV).
//! The smallest real source is the record the agent writes for this unit: a JSON file named by
//! [`ENV_KMS_ENDPOINT_RECORD`] holding `{node_id, mk_fingerprint, address}` ([`KmsEndpoint::from_record`]). Without
//! it the key routes answer 503; nothing falls back to another source. The record is trusted only as a regular file
//! opened with `O_NOFOLLOW`, owned by root or this process's own account and not group- or other-writable (its
//! writer must produce exactly that); anything else is no endpoint (503).

use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_identity::tls::mgmt::{KeyStoreTlsKey, MgmtPin, mgmt_client_config_with_leaf};
use nv_stx_kms_proto::admin::{
    self as kms, KmsAdminRequest, KmsAdminResult, MAX_ASSERTION, MAX_OP_BODY,
};
use nv_stx_kms_proto::messages::Body as _;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, KmsAdminHop, ScopeKind};
use nv_stx_types::id::{NamespaceId, NodeId, TenantId};
use nv_stx_types::scope::NamespaceScope;
use rustls::pki_types::{CertificateDer, ServerName};
use zeroize::Zeroizing;

/// The key-list route's operation (the registry row's).
pub const KEYS_LIST_OPERATION: &str = "namespaces.keys.list";

/// The key item route's operation (the registry row's).
pub const KEYS_GET_OPERATION: &str = "namespaces.keys.get";

/// The key rotation route's operation (the registry row's; S4.14 PR B).
pub const KEYS_ROTATE_OPERATION: &str = "namespaces.keys.rotate";

/// The key revocation route's operation (the registry row's; S4.14 PR B).
pub const KEYS_REVOKE_OPERATION: &str = "namespaces.keys.revoke";

/// The security-domain registration route's operation (the registry row's; S4.10b2-1b).
pub const KEYS_SECURITY_DOMAINS_REGISTER_OPERATION: &str =
    "namespaces.keys.security_domains.register";

/// The inner operation CP-023 forwards before it posts a registration (storage's allowlist row for CP-023).
pub const SDR_CHECK_OPERATION: &str = "metadata.security_domain_registration.check";
/// The inner operation CP-023 forwards after the KMS's `STATUS_OK` to a registration.
pub const SDR_RECORD_OPERATION: &str = "metadata.security_domain_registration.record";

/// R1b (3): one row per cluster key route, each naming exactly one SEAM-22 §3.19 op.
pub const KEY_ROUTES: &[(&str, u32)] = &[
    (KEYS_LIST_OPERATION, kms::OP_GET_KEY),
    (KEYS_GET_OPERATION, kms::OP_GET_KEY),
    (KEYS_ROTATE_OPERATION, kms::OP_ROTATE_KEY),
    (KEYS_REVOKE_OPERATION, kms::OP_REVOKE_KEY),
    (
        KEYS_SECURITY_DOMAINS_REGISTER_OPERATION,
        kms::OP_REGISTER_SECURITY_DOMAIN,
    ),
];

/// The key routes that change key state: their registry rows require an `Idempotency-Key`, and their
/// `KmsAdminRequest.request_id` is [`kms_request_id`]'s, never the dispatch's own request ID.
pub const KEYED_KEY_ROUTES: &[&str] = &[
    KEYS_ROTATE_OPERATION,
    KEYS_REVOKE_OPERATION,
    KEYS_SECURITY_DOMAINS_REGISTER_OPERATION,
];

/// The domain label of [`kms_request_id`].
const KMS_REQUEST_ID_DOMAIN: &[u8] = b"nv-stx.cp-023.kms-admin.request-id.v1";

/// (S4.14 PR B) The SEAM-22 `KmsAdminRequest.request_id` of a keyed key route: the first 16 bytes of SHA-256(domain ‖
/// 0x00 ‖ principal ID ‖ operation ‖ 0x00 ‖ the SEAM-20 key fingerprint the agent bound in field 9). One principal's
/// retry with the same `Idempotency-Key` on the same route names the same KMS request, so nv-stx-kms answers what it
/// committed (SEAM-22 §3.10 `RequestDedup`; a reused key with another body is its conflict); another key, route or
/// principal names another. `None` without a binding (the route then refuses: a keyed route always carries one) or for
/// an all-zero result.
#[must_use]
pub fn kms_request_id(request: &DispatchRequest) -> Option<Vec<u8>> {
    let binding = request.idempotency.as_ref()?;
    let fingerprint = binding.fingerprint()?;
    let principal = request.principal.as_ref()?;
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(KMS_REQUEST_ID_DOMAIN);
    ctx.update(&[0]);
    ctx.update(&principal.principal_id);
    ctx.update(request.operation.as_bytes());
    ctx.update(&[0]);
    ctx.update(&fingerprint);
    let id = ctx.finish().as_ref()[..16].to_vec();
    id.iter().any(|b| *b != 0).then_some(id)
}

/// The relay route on the KMS card's `agent.mgmt` (SEAM-17 §3.21.3; the agent's `kms_relay::ADMIN_REQUESTS_PATH`).
pub const ADMIN_REQUESTS_PATH: &str = "/v1/system/kms/admin-requests";

/// The environment variable naming the KMS card's endpoint record (module docs, "Endpoint source").
pub const ENV_KMS_ENDPOINT_RECORD: &str = "NVSTX_CP023_KMS_ENDPOINT_RECORD";
/// The environment variable naming CP-023's credential directory: `keys/` (a SEAM-13 `FileKeyStore` holding
/// [`CLIENT_KEY_NAME`]) and `service_cert_chain.pem` (its `svc` chain, leaf first).
pub const ENV_CREDENTIAL_DIR: &str = "NVSTX_CP023_CREDENTIAL_DIR";
/// CP-023's `svc` leaf key in its key store.
pub const CLIENT_KEY_NAME: &str = "cp-023-service";

/// The longest one POST may take, whatever deadline the dispatch carries (inside the agent's dispatch budget).
pub const POST_CAP: Duration = Duration::from_secs(8);
/// The largest relay answer read (head and body).
const MAX_ANSWER: usize = 64 << 10;
/// The largest endpoint record read.
const MAX_RECORD: u64 = 4096;

/// The op of `operation`'s key route, if it is one.
#[must_use]
pub fn key_op_of(operation: &str) -> Option<u32> {
    KEY_ROUTES
        .iter()
        .find(|(o, _)| *o == operation)
        .map(|(_, op)| *op)
}

/// Whether `operation` is a key route this module serves.
#[must_use]
pub fn serves(operation: &str) -> bool {
    key_op_of(operation).is_some()
}

/// The field gate (module docs, R1b (3) and (4)) for one routed request: `Ok(None)` for a route that is no key route
/// and carries no hop, `Ok(Some(hop))` for a key route carrying its own op within bounds.
///
/// # Errors
/// The code to refuse with: `ERR_MALFORMED_MESSAGE` (a hop on another route), `AUZ_DENIED` (a key route without a hop,
/// or with another op), `ERR_LIMIT_EXCEEDED` (a body or an assertion over its bound, or empty).
pub fn gate(request: &DispatchRequest) -> Result<Option<&KmsAdminHop>, ErrorCode> {
    let hop = request.kms_admin.as_ref();
    match (key_op_of(&request.operation), hop) {
        (None, None) => Ok(None),
        // Rule (SEAM-16 provider egress, CP-023 KMS hop): field 15 rides only on a key route
        (None, Some(_)) => Err(err::ERR_MALFORMED_MESSAGE),
        // Rule (SEAM-16 provider egress, CP-023 KMS hop): a key route never posts without the agent's hop
        (Some(_), None) => Err(auz::AUZ_DENIED),
        (Some(op), Some(h)) => {
            // Rule (SEAM-16 provider egress, CP-023 KMS hop): the hop's op is exactly the route's
            if h.kms_op != op {
                return Err(auz::AUZ_DENIED);
            }
            // Rule (SEAM-16 provider egress, CP-023 KMS hop): bounded before anything is copied
            if !(1..=MAX_OP_BODY).contains(&h.op_body.len())
                || !(1..=MAX_ASSERTION).contains(&h.authorization_assertion.len())
            {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            Ok(Some(h))
        }
    }
}

/// The KMS card's `agent.mgmt` endpoint: its address and the identity its server certificate must carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsEndpoint {
    /// The `agent.mgmt` listener's address.
    pub address: SocketAddr,
    /// The card's `NodeId` and `MK` fingerprint (SEAM-13 `mgmt-tls-v1` pin).
    pub node_id: NodeId,
    /// `NodeFingerprint` display form (`nvfp1:…`).
    pub fingerprint: NodeFingerprint,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointRecord {
    node_id: String,
    mk_fingerprint: String,
    address: String,
}

impl KmsEndpoint {
    /// The record at `path` (module docs, "Endpoint source"): at most 4 KiB of JSON, every member required.
    ///
    /// # Errors
    /// The reason, never the record's contents.
    pub fn from_record(path: &Path) -> Result<Self, &'static str> {
        use rustix::fs::{Mode, OFlags};
        use std::os::unix::fs::MetadataExt;
        // the record pins the KMS card's identity: a symlink is never followed and the opened file itself is judged
        // (fstat on the descriptor, no window between the check and the read)
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| "unreadable")?;
        let f = std::fs::File::from(fd);
        let meta = f.metadata().map_err(|_| "unreadable")?;
        record_trusted(meta.uid(), meta.mode(), rustix::process::geteuid().as_raw())?;
        let mut b = Vec::new();
        f.take(MAX_RECORD + 1)
            .read_to_end(&mut b)
            .map_err(|_| "unreadable")?;
        if b.len() as u64 > MAX_RECORD {
            return Err("too large");
        }
        let r: EndpointRecord = serde_json::from_slice(&b).map_err(|_| "not a record")?;
        Ok(Self {
            address: r.address.parse().map_err(|_| "address")?,
            node_id: NodeId::parse_text(&r.node_id).map_err(|_| "node_id")?,
            fingerprint: NodeFingerprint::parse_display(&r.mk_fingerprint)
                .map_err(|_| "mk_fingerprint")?,
        })
    }

    fn pin(&self) -> MgmtPin {
        MgmtPin {
            node_id: self.node_id,
            fingerprint: self.fingerprint,
        }
    }
}

/// The endpoint record's file-trust check (nv-stx6's SEAM-16 condition on #2748): a regular file owned by root or by
/// this process's own account, and not group- or other-writable. Anyone else who could write it could point the key
/// routes' mTLS pin at a card of their choosing.
///
/// # Errors
/// The reason, never the record's contents.
pub(crate) fn record_trusted(uid: u32, mode: u32, own_uid: u32) -> Result<(), &'static str> {
    const S_IFMT: u32 = 0o170_000;
    const S_IFREG: u32 = 0o100_000;
    const GROUP_OR_OTHER_WRITE: u32 = 0o022;
    if mode & S_IFMT != S_IFREG {
        return Err("not a regular file");
    }
    if uid != 0 && uid != own_uid {
        return Err("owner");
    }
    if mode & GROUP_OR_OTHER_WRITE != 0 {
        return Err("group or other writable");
    }
    Ok(())
}

/// CP-023's own client leaf: its `svc` chain and the key in its own store (never carried in a dispatch).
pub struct ClientLeaf {
    chain: Vec<CertificateDer<'static>>,
    store: Arc<dyn ServiceKeyStore + Send + Sync>,
}

impl fmt::Debug for ClientLeaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientLeaf")
            .field("chain_len", &self.chain.len())
            .finish_non_exhaustive()
    }
}

impl ClientLeaf {
    /// The leaf over `store`'s [`CLIENT_KEY_NAME`] with `chain` (DER, leaf first).
    #[must_use]
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        store: Arc<dyn ServiceKeyStore + Send + Sync>,
    ) -> Self {
        Self { chain, store }
    }

    /// The leaf in credential directory `dir` (`keys/`, `service_cert_chain.pem`).
    ///
    /// # Errors
    /// The reason, when the store or the chain is missing or unreadable.
    pub fn load(dir: &Path) -> Result<Self, &'static str> {
        let store = FileKeyStore::open(dir.join("keys")).map_err(|_| "key store")?;
        store
            .public_key_spki(CLIENT_KEY_NAME)
            .map_err(|_| "client key")?;
        let pem = std::fs::read(dir.join("service_cert_chain.pem")).map_err(|_| "chain")?;
        let chain = nv_stx_identity::cert::pem_certificates(&pem).map_err(|_| "chain")?;
        if chain.is_empty() {
            return Err("chain");
        }
        Ok(Self::new(chain, Arc::new(store)))
    }
}

/// Why a POST did not answer (logged by its name only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostFailure {
    /// No client leaf (R1b (2)): never an anonymous handshake.
    NoLeaf,
    /// No KMS card endpoint resolved.
    NoEndpoint,
    /// The dispatch's deadline had passed.
    Deadline,
    /// The card could not be reached, or the exchange broke or timed out.
    Unreachable,
    /// The server is not the KMS card's agent (the handshake's pin check refused it).
    ServerIdentity,
    /// The relay answered a status other than 200 (redirects included: never followed).
    Status(u16),
    /// The answer is not an HTTP/1.1 response with a `KmsAdminResult` body.
    Malformed,
}

impl PostFailure {
    /// The log form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoLeaf => "no_client_leaf",
            Self::NoEndpoint => "no_kms_endpoint",
            Self::Deadline => "deadline",
            Self::Unreachable => "unreachable",
            Self::ServerIdentity => "server_identity",
            Self::Status(_) => "relay_status",
            Self::Malformed => "malformed_answer",
        }
    }
}

/// The one POST of an encoded `KmsAdminRequest` to the KMS card's relay; the relay's 200 body.
pub trait KmsRelay: Send + Sync {
    /// Posts `body` within `budget`.
    ///
    /// # Errors
    /// [`PostFailure`].
    fn post(&self, body: &[u8], budget: Duration) -> Result<Vec<u8>, PostFailure>;
}

/// The product relay client (module docs, "Egress").
pub struct MtlsRelay {
    endpoint: Option<KmsEndpoint>,
    leaf: Option<ClientLeaf>,
}

impl fmt::Debug for MtlsRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtlsRelay")
            .field("endpoint", &self.endpoint.as_ref().map(|e| e.address))
            .field("leaf", &self.leaf.is_some())
            .finish()
    }
}

impl MtlsRelay {
    /// A client for `endpoint` presenting `leaf` (either may be absent: every POST then fails closed).
    #[must_use]
    pub const fn new(endpoint: Option<KmsEndpoint>, leaf: Option<ClientLeaf>) -> Self {
        Self { endpoint, leaf }
    }

    /// The client the process environment names ([`ENV_KMS_ENDPOINT_RECORD`], [`ENV_CREDENTIAL_DIR`]); a missing or
    /// unreadable source is logged by name and leaves that half absent.
    #[must_use]
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Self {
        let endpoint = get(ENV_KMS_ENDPOINT_RECORD).and_then(|p| {
            KmsEndpoint::from_record(&PathBuf::from(p))
                .map_err(|why| {
                    tracing::warn!(
                        provider = "cp-023",
                        reason = why,
                        "KMS endpoint record refused; key routes answer 503"
                    );
                })
                .ok()
        });
        let leaf = get(ENV_CREDENTIAL_DIR).and_then(|d| {
            ClientLeaf::load(&PathBuf::from(d))
                .map_err(|why| {
                    tracing::warn!(
                        provider = "cp-023",
                        reason = why,
                        "client leaf not loaded; key routes answer 503"
                    );
                })
                .ok()
        });
        Self::new(endpoint, leaf)
    }
}

impl KmsRelay for MtlsRelay {
    fn post(&self, body: &[u8], budget: Duration) -> Result<Vec<u8>, PostFailure> {
        // Rule (SEAM-16 provider egress, CP-023 KMS hop): no leaf, no handshake (never anonymous TLS)
        let leaf = self.leaf.as_ref().ok_or(PostFailure::NoLeaf)?;
        let endpoint = self.endpoint.as_ref().ok_or(PostFailure::NoEndpoint)?;
        let started = Instant::now();
        let key = KeyStoreTlsKey::new(Arc::clone(&leaf.store), CLIENT_KEY_NAME)
            .map_err(|_| PostFailure::NoLeaf)?;
        // Rule (SEAM-16 provider egress, CP-023 KMS hop): the server is that card's agent, by its mgmt pin
        let tls = mgmt_client_config_with_leaf(endpoint.pin(), leaf.chain.clone(), key)
            .map_err(|_| PostFailure::NoLeaf)?;
        let tcp = TcpStream::connect_timeout(&endpoint.address, budget)
            .map_err(|_| PostFailure::Unreachable)?;
        let left = budget
            .checked_sub(started.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or(PostFailure::Deadline)?;
        tcp.set_read_timeout(Some(left))
            .and_then(|()| tcp.set_write_timeout(Some(left)))
            .map_err(|_| PostFailure::Unreachable)?;
        let conn = rustls::ClientConnection::new(
            Arc::new(tls),
            ServerName::IpAddress(endpoint.address.ip().into()),
        )
        .map_err(|_| PostFailure::Unreachable)?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        post_over(&mut stream, &endpoint.address, body, started, budget)
    }
}

/// One HTTP/1.1 POST of `body` to [`ADMIN_REQUESTS_PATH`] on `stream`, `Connection: close`; the 200 body.
fn post_over(
    stream: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    authority: &SocketAddr,
    body: &[u8],
    started: Instant,
    budget: Duration,
) -> Result<Vec<u8>, PostFailure> {
    let head = format!(
        "POST {ADMIN_REQUESTS_PATH} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/octet-stream\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let io = |e: std::io::Error| match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::InvalidCertificate(_)) => PostFailure::ServerIdentity,
        _ => PostFailure::Unreachable,
    };
    stream.write_all(head.as_bytes()).map_err(io)?;
    stream.write_all(body).map_err(io)?;
    stream.flush().map_err(io)?;
    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if started.elapsed() > budget {
            return Err(PostFailure::Deadline);
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                answer.extend_from_slice(buf.get(..n).ok_or(PostFailure::Malformed)?);
                if answer.len() > MAX_ANSWER {
                    return Err(PostFailure::Malformed);
                }
                if let Some(done) = complete(&answer) {
                    answer.truncate(done);
                    break;
                }
            }
            // a peer that closes without close_notify after a complete answer still answered
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(io(e)),
        }
    }
    parse_answer(&answer)
}

/// The end of a complete response in `b` (head and `Content-Length` body), if it is complete.
fn complete(b: &[u8]) -> Option<usize> {
    let end = b
        .windows(4)
        .position(|w| w == b"\r\n\r\n")?
        .checked_add(4)?;
    let len = content_length(b.get(..end)?)?;
    let total = end.checked_add(len)?;
    (b.len() >= total).then_some(total)
}

fn content_length(head: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(head).ok()?;
    text.split("\r\n").find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse().ok())
            .flatten()
    })
}

/// A complete response's 200 body (module docs: any other status, a redirect included, is an answer, never followed).
fn parse_answer(b: &[u8]) -> Result<Vec<u8>, PostFailure> {
    let end = b
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(PostFailure::Malformed)?;
    let head = std::str::from_utf8(b.get(..end).ok_or(PostFailure::Malformed)?)
        .map_err(|_| PostFailure::Malformed)?;
    let status: u16 = head
        .strip_prefix("HTTP/1.1 ")
        .and_then(|r| r.get(..3))
        .and_then(|s| s.parse().ok())
        .ok_or(PostFailure::Malformed)?;
    if status != 200 {
        return Err(PostFailure::Status(status));
    }
    let len = content_length(head.as_bytes()).ok_or(PostFailure::Malformed)?;
    let start = end.checked_add(4).ok_or(PostFailure::Malformed)?;
    b.get(start..start.checked_add(len).ok_or(PostFailure::Malformed)?)
        .map(<[u8]>::to_vec)
        .ok_or(PostFailure::Malformed)
}

/// The request's namespace: its target chain `[tenant, namespace]`.
fn namespace_of(request: &DispatchRequest) -> Option<NamespaceScope> {
    let [t, n] = request.target_chain.as_slice() else {
        return None;
    };
    (t.kind == ScopeKind::Tenant as i32 && n.kind == ScopeKind::Namespace as i32).then_some(())?;
    Some(NamespaceScope {
        tenant: TenantId::from_bytes(<[u8; 16]>::try_from(t.id.as_slice()).ok()?).ok()?,
        namespace: NamespaceId::from_bytes(<[u8; 16]>::try_from(n.id.as_slice()).ok()?).ok()?,
    })
}

/// The relay's statement of the caller in the `KmsAdminRequest` (never an authorization: the KMS reads the assertion).
fn principal_of(request: &DispatchRequest) -> Option<kms::PrincipalContext> {
    let p = request.principal.as_ref()?;
    let a = p.authority.as_ref()?;
    Some(kms::PrincipalContext {
        principal_id: p.principal_id.clone(),
        roles: Vec::new(),
        session_id: p.credential_id.clone(),
        authority: Some(kms::AuthorityScope {
            kind: u32::try_from(a.kind).ok()?,
            id: a.id.clone(),
        }),
    })
}

/// The POST's budget: [`POST_CAP`]. CP-023 reads no wall clock (SEAM-06: no untrusted time), and the agent sends
/// `DEADLINE_NO_WALL_CLOCK` (XO ruling TT-A1), so the cap alone bounds the hop, inside the `DISPATCH`'s own budget. A
/// dispatch that names a wall-clock deadline is refused, never guessed against.
fn budget_of(deadline_unix_ms: u64) -> Option<Duration> {
    (deadline_unix_ms == dispatch::DEADLINE_NO_WALL_CLOCK).then_some(POST_CAP)
}

fn problem(code: ErrorCode, request: &DispatchRequest) -> DispatchResponse {
    let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap_or([0; 16]);
    dispatch::problem_response(code, &id).unwrap_or(DispatchResponse {
        status: 500,
        body: Vec::new(),
        etag_revision: None,
        audit_ref: Vec::new(),
    })
}

/// One key route (the request already passed [`gate`] with `Some`): build the `KmsAdminRequest`, post it through
/// `relay`, and answer the `KmsAdminResult` unchanged (module docs).
#[must_use]
pub fn route(mut request: DispatchRequest, relay: &dyn KmsRelay) -> DispatchResponse {
    let Some(mut hop) = request.kms_admin.take() else {
        return problem(auz::AUZ_DENIED, &request);
    };
    let (Some(scope), Some(principal)) = (namespace_of(&request), principal_of(&request)) else {
        return problem(err::ERR_MALFORMED_MESSAGE, &request);
    };
    let Some(budget) = budget_of(request.deadline_unix_ms) else {
        tracing::warn!(
            provider = "cp-023",
            reason = PostFailure::Deadline.as_str(),
            "KMS hop not posted"
        );
        return problem(err::ERR_DEPENDENCY_UNAVAILABLE, &request);
    };
    // S4.14 PR B: a keyed route's KMS request is named by the caller's Idempotency-Key, so a retry is deduplicated by
    // the KMS (SEAM-22 RequestDedup); a keyed route without its binding is not the host's request (ERR_MALFORMED_MESSAGE)
    let request_id = if KEYED_KEY_ROUTES.contains(&request.operation.as_str()) {
        match kms_request_id(&request) {
            Some(id) => id,
            None => return problem(err::ERR_MALFORMED_MESSAGE, &request),
        }
    } else {
        request.request_id.clone()
    };
    let mut msg = KmsAdminRequest {
        admin_version: kms::ADMIN_VERSION,
        request_id,
        principal: Some(principal),
        // moved, never copied: the hop keeps no second copy of the assertion
        authorization_assertion: std::mem::take(&mut hop.authorization_assertion),
        scope: Some(KmsAdminRequest::namespace_scope(&scope)),
        op: hop.kms_op,
        op_body: std::mem::take(&mut hop.op_body),
        approval_id: Vec::new(),
        trace_context: Vec::new(),
    };
    let encoded = msg.encode_body();
    // Rule (SEAM-16 provider egress, CP-023 KMS hop): the assertion is wiped as soon as the POST body exists
    zeroize::Zeroize::zeroize(&mut msg.authorization_assertion);
    drop(msg);
    let body: Zeroizing<Vec<u8>> = match encoded {
        Ok(b) => b,
        Err(_) => return problem(err::ERR_MALFORMED_MESSAGE, &request),
    };
    let answer = relay.post(&body, budget);
    drop(body);
    match answer {
        Ok(result) => {
            // the KMS's answer, unchanged (a refusal included); only its shape is checked, never its meaning
            if KmsAdminResult::decode_body(&result).is_err() {
                tracing::warn!(
                    provider = "cp-023",
                    reason = PostFailure::Malformed.as_str(),
                    "KMS hop answer refused"
                );
                return problem(err::ERR_DEPENDENCY_UNAVAILABLE, &request);
            }
            tracing::info!(
                provider = "cp-023",
                op = hop.kms_op,
                result_len = result.len(),
                "KMS hop answered"
            );
            DispatchResponse {
                status: 200,
                body: result,
                etag_revision: None,
                audit_ref: Vec::new(),
            }
        }
        Err(why) => {
            let status = if let PostFailure::Status(s) = why {
                s
            } else {
                0
            };
            tracing::warn!(
                provider = "cp-023",
                reason = why.as_str(),
                status,
                "KMS hop failed; 503"
            );
            problem(err::ERR_DEPENDENCY_UNAVAILABLE, &request)
        }
    }
}

/// One forwarded inner registration request: the open dispatch's caller (fields 4, 9 and 14, the request ID and chain)
/// byte for byte, and the forward body `{op_body, assertion, kms_audit_index}`.
fn sdr_inner(
    request: &DispatchRequest,
    operation: &str,
    op_body: &[u8],
    assertion: &[u8],
    kms_audit_index: u64,
) -> DispatchRequest {
    let body = prost::Message::encode_to_vec(
        &nv_stx_metadata::records::security_domain_registration::RegistrationForward {
            op_body: op_body.to_vec(),
            assertion: assertion.to_vec(),
            kms_audit_index,
        },
    );
    DispatchRequest {
        request_id: request.request_id.clone(),
        operation: operation.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        body,
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    }
}

/// Forwards `inner` once, then wipes its body (it holds the assertion).
fn forward_wiped(
    forward: &dyn crate::security_profile::MetadataForward,
    mut inner: DispatchRequest,
) -> crate::security_profile::Forwarded {
    let answer = forward.forward(&inner);
    zeroize::Zeroize::zeroize(&mut inner.body);
    answer
}

/// [`route`], with (S4.10b2-1b) the security-domain registration's two metadata forwards around its KMS post (every
/// other key route is [`route`] as it is):
///
/// 1. **Check** ([`SDR_CHECK_OPERATION`]) before the KMS is asked (nv-stx3's SEAM-17 ruling Q5 (b)): storage verifies
///    the assertion and reads the record. Its 204 (nothing recorded) goes on; any other answer is final and the KMS is
///    never asked: the same key's first answer replayed, an identical registration (`changed: false`), a different one
///    (409 `KMS_STATE_CONFLICT`), a refusal. A check that was not answered is 503 (a read: nothing to reconcile).
/// 2. **KMS** ([`route`]): the KMS `request_id` is the key fingerprint's, so a retry is the KMS's committed answer. A
///    KMS refusal is answered unchanged and nothing is forwarded.
/// 3. **Record** ([`SDR_RECORD_OPERATION`]) only after `STATUS_OK`, with the KMS audit index. CP-023 keeps its own copy
///    of the assertion for this forward (wiped when the route returns); storage's answer is the route's, its error
///    included (the retry with the same key replays op `0x0201` and writes the record); a 200 with an audit reference
///    must name this namespace's T1 row, and an unanswered forward is `ERR_OUTCOME_UNKNOWN` by the key fingerprint.
#[must_use]
pub fn route_forwarded(
    mut request: DispatchRequest,
    relay: &dyn KmsRelay,
    forward: &dyn crate::security_profile::MetadataForward,
) -> DispatchResponse {
    use crate::security_profile::{Forwarded, outcome_unknown, unknown};
    if request.operation != KEYS_SECURITY_DOMAINS_REGISTER_OPERATION {
        return route(request, relay);
    }
    let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap_or([0; 16]);
    let (Some(hop), Some(fp), Some(scope)) = (
        request.kms_admin.as_ref(),
        request
            .idempotency
            .as_ref()
            .and_then(dispatch::IdempotencyBinding::fingerprint),
        namespace_of(&request),
    ) else {
        return problem(err::ERR_MALFORMED_MESSAGE, &request);
    };
    // Rule (SEAM-16 provider egress, CP-023 KMS hop): CP-023's own copy, kept only until the record forward
    let assertion = Zeroizing::new(hop.authorization_assertion.clone());
    let op_body = hop.op_body.clone();
    match forward_wiped(
        forward,
        sdr_inner(&request, SDR_CHECK_OPERATION, &op_body, &assertion, 0),
    ) {
        Forwarded::Answered(r) if r.status == 204 => {}
        Forwarded::Answered(r) => {
            tracing::info!(
                provider = "cp-023",
                status = r.status,
                "security domain registration answered by the check; the KMS is not asked"
            );
            return r;
        }
        Forwarded::NotSent | Forwarded::Unknown => {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, &request);
        }
    }
    let kms = route(request.clone(), relay);
    // the hop's own copy goes with the POST; CP-023's copy above is the forward's
    if let Some(h) = request.kms_admin.as_mut() {
        zeroize::Zeroize::zeroize(&mut h.authorization_assertion);
    }
    let ok = kms.status == 200
        && KmsAdminResult::decode_body(&kms.body).is_ok_and(|r| r.status == kms::STATUS_OK);
    if !ok {
        return kms;
    }
    let Ok(result) = KmsAdminResult::decode_body(&kms.body) else {
        return problem(err::ERR_DEPENDENCY_UNAVAILABLE, &request);
    };
    match forward_wiped(
        forward,
        sdr_inner(
            &request,
            SDR_RECORD_OPERATION,
            &op_body,
            &assertion,
            result.audit_index,
        ),
    ) {
        Forwarded::Answered(r) if r.status == 200 => {
            // SEAM-17 INV-MGT-12: this key's registration carries this namespace's T1 audit row
            if !r.audit_ref.is_empty()
                && dispatch::check_route_audit(
                    &r,
                    scope.tenant.as_bytes(),
                    scope.namespace.as_bytes(),
                )
                .is_err()
            {
                tracing::error!(
                    provider = "cp-023",
                    "security domain registration: the record's 200 names another audit row"
                );
                return unknown(&id, &fp);
            }
            r
        }
        // SEAM-20 INV-ERR-13: an unknown effect names the caller's own idempotency record
        Forwarded::Answered(r) if outcome_unknown(&r) => unknown(&id, &fp),
        Forwarded::Answered(r) => r,
        Forwarded::NotSent => problem(err::ERR_DEPENDENCY_UNAVAILABLE, &request),
        Forwarded::Unknown => {
            tracing::warn!(
                provider = "cp-023",
                "security domain registration record forwarded with no answer"
            );
            unknown(&id, &fp)
        }
    }
}

#[cfg(test)]
#[path = "kms_admin_tests.rs"]
mod tests;
