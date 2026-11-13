//! The `agent.svcadmit.local` frame and message codec (WP-D3-17 B3; operator ruling q74 (c): a supervised service's
//! development leaf is issued on the card by nv-stx-agent from its development root). Moved here from nv-stx-agent's
//! `service_admission` (XO decision, 9 November 2026) so the agent (server) and each supervised service (client, first
//! `nv-stx-kms serve`) share one codec. Pure and feature-free: no socket, no clock, no key; the only I/O is
//! [`read_frame`] and [`write_frame`] over a caller's `Read`/`Write` (the caller sets the stream's deadlines).
//! **Code first; the SEAM-17 (local socket and messages) and SEAM-13 (issuance path, codes) rows are owed.**
//!
//! * **Frame.** An 8-byte header (`"NVSA"`, version [`VERSION`], [`Kind`], body length u16 big-endian), then one
//!   canonical protobuf body: [`decode_canonical`] refuses a body that does not re-encode to the same bytes (an unknown
//!   field, a repeated field, a non-minimal varint, a default value written out). The header is checked before the body
//!   is read ([`parse_header`]); a request body is at most [`MAX_REQUEST_BODY`] bytes, a reply body at most
//!   [`MAX_REPLY_BODY`].
//! * **Exchange** (one connection, two requests, then closed by the agent).
//!   1. [`Kind::NonceRequest`] ([`NonceRequest`], empty) → [`Kind::Nonce`] ([`NonceReply`]): the development root's
//!      fresh 32-byte nonce, the root's trust domain (`dev-<id>`) and the node's `NodeId` text, so the client builds
//!      `cert::dev_root::pop_message(trust domain, node, role, nonce)` from the reply alone ([`NonceReply::grant`]).
//!   2. [`Kind::IssueRequest`] ([`IssueRequest`]: uncompressed P-256 point, ASN.1 DER ECDSA P-256 SHA-256 proof,
//!      optional SEAM-02 role code) → [`Kind::Issued`] ([`IssueReply`]: `[leaf, root certificate]`, DER).
//!
//!   Any refusal is one [`Kind::Refusal`] frame ([`RefusalBody`]) carrying a [`RefusalCode`] name, then the connection
//!   closes.
//! * **The nonce reply's trust domain and node (XO, 9 November 2026)** are fields 2 and 3 of [`NonceReply`] at frame
//!   version 1, with no version change: no client of the version without them was ever released (#1608 was unmerged),
//!   and that version's strict decoder refuses the new reply loudly (fields 2 and 3 are unknown to it, so the body does
//!   not re-encode to the same bytes), never accepts it silently; a reply without them fails [`NonceReply::grant`].
//!   The client still checks the issued leaf against both (it trusts neither field for more than building its proof).
//! * **Service admission** (WP-D3-17 L2; the lead's ruling (i): this socket, both directions, no file written into a
//!   role's directory). One connection, two requests, then closed by the agent:
//!   1. [`Kind::AdmissionParamsRequest`] (empty) → [`Kind::AdmissionParams`] ([`AdmissionParams`]): the trust domain,
//!      the node and the device lineage (§3.10 key 3) of the device decision the agent holds, so the role builds
//!      `cert::dev_root::svc_pop_message` from the reply alone ([`AdmissionParams::grant`]).
//!   2. [`Kind::ServicePop`] ([`ServicePop`]: the role's uncompressed P-256 point, its ASN.1 DER proof over that
//!      message, the role code and the configuration generation) → [`Kind::ServiceDecision`]
//!      ([`ServiceDecisionReply`]: the role's current signed kind-2 decision), or [`RefusalCode::AdmissionMissing`]
//!      while the agent holds none for that key.
//!
//!   The role signs its proof once per key and parameters ([`PopCache`]) and sends it with every poll, so an agent
//!   restart needs no separate registration; [`fetch_service_decision`] is the role side, over the caller's stream.
//!   The role verifies the decision itself before it uses it, and refuses one whose `not_after` is further ahead than
//!   [`SERVICE_TTL_MAX_MS`] + [`SERVICE_TTL_SKEW_SLACK_MS`] ([`served_not_after_ok`]).
// The codec reads untrusted peer bytes: no panic, truncation or overflow (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::io::{self, Read, Write};

use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;

use crate::cert::dev_root::{NONCE_LEN, P256_POINT_LEN, svc_pop_message};
use crate::evidence::IdCode;
use crate::names::{is_dev_trust_domain, is_trust_domain};

/// The decision lifetimes, one constant set (`decision::ttl`), re-exported for the roles that fetch through this socket.
pub use crate::decision::ttl::{
    SERVICE_TTL_MAX_MS, SERVICE_TTL_MIN_MS, SERVICE_TTL_SKEW_SLACK_MS, served_not_after_ok,
};

/// The largest signed decision a [`ServiceDecisionReply`] carries (SEAM-13 §3.10: at most 4 KiB).
pub const MAX_DECISION_LEN: usize = 4096;

/// The longest wait between a role's polls (the lead's L2a ruling: a fetch on the local socket is cheap, so a renewed
/// decision reaches its role within about a minute).
pub const POLL_MAX_MS: u64 = 60_000;

/// How long a role waits between polls for a decision issued at `issued_at_ms` and valid until `not_after_ms`: the
/// smaller of a sixth of its lifetime and [`POLL_MAX_MS`] (at least 100 ms), jittered uniformly into its upper half so
/// the roles of many cards do not poll in step. The agent renews at 2/3, so a role holds the renewed decision well
/// before the old one's 5/6 point.
pub fn poll_interval_ms(issued_at_ms: u64, not_after_ms: u64) -> u64 {
    use aws_lc_rs::rand::SecureRandom as _;
    let base = (not_after_ms.saturating_sub(issued_at_ms) / 6).clamp(100, POLL_MAX_MS);
    let mut b = [0u8; 8];
    let r = aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut b)
        .map_or(0, |()| u64::from_le_bytes(b));
    let half = base / 2;
    let span = base.saturating_sub(half).saturating_add(1);
    half.saturating_add(r.checked_rem(span).unwrap_or(0))
}

#[cfg(test)]
mod tests;

/// The frame magic.
pub const MAGIC: [u8; 4] = *b"NVSA";
/// The only frame version.
pub const VERSION: u8 = 1;
/// The frame header length.
pub const HEADER_LEN: usize = 8;
/// The largest request body: a 65-byte point, a 72-byte proof and a role code are under 150 bytes.
pub const MAX_REQUEST_BODY: u16 = 256;
/// The largest reply body a client accepts: two development certificates are under 2 KiB.
pub const MAX_REPLY_BODY: u16 = 16 * 1024;
/// The shortest proof: an ASN.1 DER ECDSA signature is at least 8 bytes.
pub const MIN_POP_LEN: usize = 8;
/// The longest ECDSA P-256 ASN.1 DER signature.
pub const MAX_POP_LEN: usize = 72;

/// A frame kind.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The unit asks for a nonce ([`NonceRequest`], empty body).
    NonceRequest = 0x01,
    /// [`NonceReply`].
    Nonce = 0x02,
    /// [`IssueRequest`].
    IssueRequest = 0x03,
    /// [`IssueReply`].
    Issued = 0x04,
    /// The role asks for the service-admission parameters ([`AdmissionParamsRequest`], empty body).
    AdmissionParamsRequest = 0x05,
    /// [`AdmissionParams`].
    AdmissionParams = 0x06,
    /// [`ServicePop`].
    ServicePop = 0x07,
    /// [`ServiceDecisionReply`].
    ServiceDecision = 0x08,
    /// [`RefusalBody`].
    Refusal = 0x7F,
}

impl Kind {
    /// The kind of a header's kind byte, or `None`.
    pub const fn from_code(c: u8) -> Option<Kind> {
        match c {
            0x01 => Some(Kind::NonceRequest),
            0x02 => Some(Kind::Nonce),
            0x03 => Some(Kind::IssueRequest),
            0x04 => Some(Kind::Issued),
            0x05 => Some(Kind::AdmissionParamsRequest),
            0x06 => Some(Kind::AdmissionParams),
            0x07 => Some(Kind::ServicePop),
            0x08 => Some(Kind::ServiceDecision),
            0x7F => Some(Kind::Refusal),
            _ => None,
        }
    }

    /// The kind byte.
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// The nonce request (frame 0x01): no fields.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NonceRequest {}

/// The nonce (frame 0x02).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NonceReply {
    /// `DevRoot::nonce()`, [`NONCE_LEN`] bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub nonce: Vec<u8>,
    /// The development root's trust domain, `dev-<id>` (§3.12 L1106).
    #[prost(string, tag = "2")]
    pub trust_domain: String,
    /// The node's `NodeId` in canonical text (`nd_…`, SEAM-02 §3.2).
    #[prost(string, tag = "3")]
    pub node: String,
}

/// What a client may build its proof from: a [`NonceReply`] whose every field is well formed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonceGrant {
    /// The nonce the proof signs.
    pub nonce: [u8; NONCE_LEN],
    /// The development trust domain the agent's root names.
    pub trust_domain: String,
    /// The node the agent issues for.
    pub node: NodeId,
}

impl NonceReply {
    /// The reply for `nonce`, `trust_domain` and `node`.
    pub fn new(nonce: &[u8; NONCE_LEN], trust_domain: &str, node: &NodeId) -> Self {
        Self {
            nonce: nonce.to_vec(),
            trust_domain: trust_domain.to_owned(),
            node: node.to_text(),
        }
    }

    /// The grant, or `None` unless the nonce is [`NONCE_LEN`] bytes, the trust domain is a `dev-<id>` domain and the
    /// node is a `NodeId` in canonical text.
    pub fn grant(&self) -> Option<NonceGrant> {
        let nonce: [u8; NONCE_LEN] = self.nonce.as_slice().try_into().ok()?;
        // SEAM-13 INV-ID-17: this endpoint speaks for a development root only; a prod or malformed domain is refused
        if !is_dev_trust_domain(&self.trust_domain) {
            return None;
        }
        let node = NodeId::parse_text(&self.node).ok()?;
        Some(NonceGrant {
            nonce,
            trust_domain: self.trust_domain.clone(),
            node,
        })
    }
}

/// The issue request (frame 0x03).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IssueRequest {
    /// The service's public key, an uncompressed P-256 point ([`P256_POINT_LEN`] bytes).
    #[prost(bytes = "vec", tag = "1")]
    pub public_key: Vec<u8>,
    /// ECDSA P-256 SHA-256 (ASN.1 DER) by that key over `cert::dev_root::pop_message`.
    #[prost(bytes = "vec", tag = "2")]
    pub pop: Vec<u8>,
    /// The SEAM-02 `ServiceRole` code the unit expects, or 0; never selects the role.
    #[prost(uint32, tag = "3")]
    pub role: u32,
}

impl IssueRequest {
    /// Whether the key is [`P256_POINT_LEN`] bytes and the proof [`MIN_POP_LEN`]..=[`MAX_POP_LEN`] bytes (the shape
    /// only: the issuer checks the point and the proof).
    pub fn shape_ok(&self) -> bool {
        self.public_key.len() == P256_POINT_LEN
            && (MIN_POP_LEN..=MAX_POP_LEN).contains(&self.pop.len())
    }
}

/// The issued chain (frame 0x04): the leaf, then the development root certificate, DER.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IssueReply {
    /// `[leaf, root]`.
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub chain: Vec<Vec<u8>>,
}

/// The service-admission parameters request (frame 0x05): no fields.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AdmissionParamsRequest {}

/// The service-admission parameters (frame 0x06): what the role's proof signs besides its role and configuration
/// generation.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AdmissionParams {
    /// The trust domain of the agent's device decision.
    #[prost(string, tag = "1")]
    pub trust_domain: String,
    /// The node's `NodeId` in canonical text.
    #[prost(string, tag = "2")]
    pub node: String,
    /// The device lineage (SEAM-13 §3.10 key 3) of the agent's current device decision, 16 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub device_admission: Vec<u8>,
}

/// What a role may build its proof from: an [`AdmissionParams`] whose every field is well formed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamsGrant {
    /// The trust domain.
    pub trust_domain: String,
    /// The node.
    pub node: NodeId,
    /// The device lineage.
    pub device_admission: [u8; 16],
}

impl AdmissionParams {
    /// The parameters for `trust_domain`, `node` and `device_admission`.
    pub fn new(trust_domain: &str, node: &NodeId, device_admission: &[u8; 16]) -> Self {
        Self {
            trust_domain: trust_domain.to_owned(),
            node: node.to_text(),
            device_admission: device_admission.to_vec(),
        }
    }

    /// The grant, or `None` unless the trust domain is a §3.12 trust domain, the node a `NodeId` in canonical text and
    /// the lineage 16 bytes.
    pub fn grant(&self) -> Option<ParamsGrant> {
        if !is_trust_domain(&self.trust_domain) {
            return None;
        }
        Some(ParamsGrant {
            trust_domain: self.trust_domain.clone(),
            node: NodeId::parse_text(&self.node).ok()?,
            device_admission: self.device_admission.as_slice().try_into().ok()?,
        })
    }
}

/// The role's service key and its proof of possession (frame 0x07).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ServicePop {
    /// The role's public key, an uncompressed P-256 point ([`P256_POINT_LEN`] bytes).
    #[prost(bytes = "vec", tag = "1")]
    pub public_key: Vec<u8>,
    /// ECDSA P-256 SHA-256 (ASN.1 DER) by that key over `cert::dev_root::svc_pop_message`.
    #[prost(bytes = "vec", tag = "2")]
    pub pop: Vec<u8>,
    /// The SEAM-02 `ServiceRole` code the unit expects, or 0; never selects the role.
    #[prost(uint32, tag = "3")]
    pub role: u32,
    /// The configuration generation the proof signs (decision key 37), at least 1.
    #[prost(uint64, tag = "4")]
    pub config_generation: u64,
}

impl ServicePop {
    /// Whether the key is [`P256_POINT_LEN`] bytes, the proof [`MIN_POP_LEN`]..=[`MAX_POP_LEN`] bytes and the
    /// configuration generation non-zero (the shape only: the issuer checks the point and the proof).
    pub fn shape_ok(&self) -> bool {
        self.public_key.len() == P256_POINT_LEN
            && (MIN_POP_LEN..=MAX_POP_LEN).contains(&self.pop.len())
            && self.config_generation != 0
    }
}

/// The role's current service decision (frame 0x08): the signed kind-2 decision, 1..=[`MAX_DECISION_LEN`] bytes.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ServiceDecisionReply {
    /// The COSE_Sign1 decision.
    #[prost(bytes = "vec", tag = "1")]
    pub decision: Vec<u8>,
}

/// A refusal (frame 0x7F).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RefusalBody {
    /// A [`RefusalCode`] name (a registered SEAM-20 code).
    #[prost(string, tag = "1")]
    pub code: String,
}

/// The codes a refusal frame carries: registered SEAM-20 codes, reused (their SEAM-13/SEAM-17 rows are owed).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RefusalCode {
    /// The peer is not a supervised unit of an issuable role, or names another role.
    RoleMismatch,
    /// Too many connections in flight.
    Overloaded,
    /// Not the expected frame, or a field out of its bounds.
    Malformed,
    /// The node is not in `Development`.
    DevelopmentModeForbidden,
    /// The development root is missing or damaged.
    DependencyUnavailable,
    /// The nonce is not the root's outstanding one.
    NonceMismatch,
    /// The key or its proof of possession is invalid.
    KeyPossessionFailed,
    /// The development root has expired.
    CertExpired,
    /// The issuer failed.
    Internal,
    /// The agent holds no current service decision for the role's key (none yet, or delivery stopped).
    AdmissionMissing,
    /// The verifier revoked the node, its device lineage or the role; delivery stopped.
    AdmissionRevoked,
}

impl RefusalCode {
    /// Every code.
    pub const ALL: [RefusalCode; 11] = [
        RefusalCode::RoleMismatch,
        RefusalCode::Overloaded,
        RefusalCode::Malformed,
        RefusalCode::DevelopmentModeForbidden,
        RefusalCode::DependencyUnavailable,
        RefusalCode::NonceMismatch,
        RefusalCode::KeyPossessionFailed,
        RefusalCode::CertExpired,
        RefusalCode::Internal,
        RefusalCode::AdmissionMissing,
        RefusalCode::AdmissionRevoked,
    ];

    /// The registered code name.
    pub const fn as_str(self) -> &'static str {
        match self {
            RefusalCode::RoleMismatch => IdCode::RoleMismatch.as_str(),
            RefusalCode::Overloaded => IdCode::VerifierOverloaded.as_str(),
            RefusalCode::Malformed => "ERR_MALFORMED_MESSAGE",
            RefusalCode::DevelopmentModeForbidden => IdCode::DevelopmentModeForbidden.as_str(),
            RefusalCode::DependencyUnavailable => "ERR_DEPENDENCY_UNAVAILABLE",
            RefusalCode::NonceMismatch => IdCode::EvidenceNonceMismatch.as_str(),
            RefusalCode::KeyPossessionFailed => IdCode::KeyPossessionFailed.as_str(),
            RefusalCode::CertExpired => IdCode::CertExpired.as_str(),
            RefusalCode::Internal => "ERR_INTERNAL",
            RefusalCode::AdmissionMissing => IdCode::AdmissionMissing.as_str(),
            RefusalCode::AdmissionRevoked => IdCode::AdmissionRevoked.as_str(),
        }
    }

    /// The code a refusal frame names, or `None` for a name outside [`RefusalCode::ALL`].
    pub fn from_name(name: &str) -> Option<RefusalCode> {
        Self::ALL.into_iter().find(|c| c.as_str() == name)
    }

    /// The refusal frame naming this code.
    pub fn frame(self) -> Option<Vec<u8>> {
        encode_frame(
            Kind::Refusal,
            &RefusalBody {
                code: self.as_str().to_owned(),
            },
        )
    }
}

/// One frame: `kind` and `body`'s encoding, or `None` for a body over 65535 bytes.
pub fn encode_frame(kind: Kind, body: &impl prost::Message) -> Option<Vec<u8>> {
    let b = body.encode_to_vec();
    let len = u16::try_from(b.len()).ok()?;
    let mut f = Vec::with_capacity(HEADER_LEN.saturating_add(b.len()));
    f.extend_from_slice(&MAGIC);
    f.push(VERSION);
    f.push(kind.code());
    f.extend_from_slice(&len.to_be_bytes());
    f.extend_from_slice(&b);
    Some(f)
}

/// Why a frame could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// The deadline passed, or the stream ended or failed: closed, nothing rendered.
    Closed,
    /// Not a frame this side accepts: refused.
    Malformed,
}

/// The kind and body length of `head`, refused ([`ReadError::Malformed`]) unless the magic and version are this
/// codec's, the kind is one of `accept` and the length is at most `max_body`.
///
/// # Errors
/// [`ReadError::Malformed`].
pub fn parse_header(
    head: [u8; HEADER_LEN],
    accept: &[Kind],
    max_body: u16,
) -> Result<(Kind, u16), ReadError> {
    let [m0, m1, m2, m3, version, kind, l0, l1] = head;
    if [m0, m1, m2, m3] != MAGIC || version != VERSION {
        return Err(ReadError::Malformed);
    }
    let kind = Kind::from_code(kind)
        .filter(|k| accept.contains(k))
        .ok_or(ReadError::Malformed)?;
    let len = u16::from_be_bytes([l0, l1]);
    if len > max_body {
        return Err(ReadError::Malformed);
    }
    Ok((kind, len))
}

/// Reads one frame of a kind in `accept` with a body of at most `max_body` from `r`: the header is checked
/// ([`parse_header`]) before the body is read. The body is returned raw; decode it with [`decode_canonical`]. The
/// stream's timeouts are the caller's.
///
/// # Errors
/// [`ReadError::Closed`] when the stream ends or fails (a timeout included); [`ReadError::Malformed`].
pub fn read_frame<R: Read>(
    r: &mut R,
    accept: &[Kind],
    max_body: u16,
) -> Result<(Kind, Vec<u8>), ReadError> {
    let mut head = [0u8; HEADER_LEN];
    r.read_exact(&mut head).map_err(|_| ReadError::Closed)?;
    let (kind, len) = parse_header(head, accept, max_body)?;
    let mut body = vec![0u8; usize::from(len)];
    r.read_exact(&mut body).map_err(|_| ReadError::Closed)?;
    Ok((kind, body))
}

/// Writes one encoded frame to `w` and flushes it (the stream's timeouts are the caller's).
///
/// # Errors
/// The stream's.
pub fn write_frame<W: Write>(w: &mut W, frame: &[u8]) -> io::Result<()> {
    w.write_all(frame)?;
    w.flush()
}

/// `body` as `M`, refused unless it re-encodes to the same bytes (no unknown field, no repeat, no non-minimal form).
pub fn decode_canonical<M: prost::Message + Default>(body: &[u8]) -> Option<M> {
    let m = M::decode(body).ok()?;
    (m.encode_to_vec() == body).then_some(m)
}

/// A role's signed proof, kept while the message it signs is unchanged (the role signs once per key and parameters).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PopCache {
    msg: Vec<u8>,
    pop: Vec<u8>,
}

/// Why [`fetch_service_decision`] returned no decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The agent refused, with this code (an unknown name is [`FetchError::Malformed`]).
    Refused(RefusalCode),
    /// The stream ended, failed or timed out.
    Closed,
    /// The agent's answer was not a frame or message this side accepts.
    Malformed,
    /// The role's key did not sign the proof.
    Sign,
}

/// The kinds a role reads after a request.
fn read_reply<S: Read, M: prost::Message + Default>(
    s: &mut S,
    want: Kind,
) -> Result<M, FetchError> {
    let (kind, body) =
        read_frame(s, &[want, Kind::Refusal], MAX_REPLY_BODY).map_err(|e| match e {
            ReadError::Closed => FetchError::Closed,
            ReadError::Malformed => FetchError::Malformed,
        })?;
    if kind == Kind::Refusal {
        let r: RefusalBody = decode_canonical(&body).ok_or(FetchError::Malformed)?;
        return Err(
            RefusalCode::from_name(&r.code).map_or(FetchError::Malformed, FetchError::Refused)
        );
    }
    decode_canonical(&body).ok_or(FetchError::Malformed)
}

/// The role side of the service-admission exchange (module docs) over `s` (the caller connects it and sets its
/// deadlines): the parameters, then `public_key` (uncompressed P-256) and its proof for `role` and
/// `config_generation` signed by `sign` (ASN.1 DER ECDSA P-256 SHA-256 by the role's key store; called only when the
/// message differs from `cache`'s), then the decision bytes. The decision is unverified: the caller checks it in full.
///
/// # Errors
/// [`FetchError`].
pub fn fetch_service_decision<S: Read + Write>(
    s: &mut S,
    role: ServiceRole,
    public_key: &[u8],
    config_generation: u64,
    cache: &mut Option<PopCache>,
    sign: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, FetchError> {
    let ask = encode_frame(Kind::AdmissionParamsRequest, &AdmissionParamsRequest {})
        .ok_or(FetchError::Malformed)?;
    write_frame(s, &ask).map_err(|_| FetchError::Closed)?;
    let params: AdmissionParams = read_reply(s, Kind::AdmissionParams)?;
    let g = params.grant().ok_or(FetchError::Malformed)?;
    let msg = svc_pop_message(
        &g.trust_domain,
        &g.node,
        role,
        &g.device_admission,
        config_generation,
    );
    let pop = match cache.as_ref().filter(|c| c.msg == msg) {
        Some(c) => c.pop.clone(),
        None => {
            let pop = sign(&msg).ok_or(FetchError::Sign)?;
            *cache = Some(PopCache {
                msg,
                pop: pop.clone(),
            });
            pop
        }
    };
    let req = ServicePop {
        public_key: public_key.to_vec(),
        pop,
        role: u32::from(role.code()),
        config_generation,
    };
    if !req.shape_ok() {
        return Err(FetchError::Sign);
    }
    let f = encode_frame(Kind::ServicePop, &req).ok_or(FetchError::Malformed)?;
    write_frame(s, &f).map_err(|_| FetchError::Closed)?;
    let d: ServiceDecisionReply = read_reply(s, Kind::ServiceDecision)?;
    if d.decision.is_empty() || d.decision.len() > MAX_DECISION_LEN {
        return Err(FetchError::Malformed);
    }
    Ok(d.decision)
}
