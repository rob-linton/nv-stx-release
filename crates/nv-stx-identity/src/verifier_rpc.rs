//! The `nvid/1` verifier RPC codec (SEAM-13 §3.17 "Verifier RPC"; `schemas/rpc/id/v1/verifier.proto`; SEAM-01 assigns
//! it here, never to `nv-stx-rpc`). No feature gate: the verifier serves it and its callers link it.
//!
//! WP-D3-17 slice 1 carries the two calls an `MK`-authenticated caller may make before admission (INV-ID-44):
//! `OpenChallenge` and `SubmitEvidence`, and the refusal; slice 2 adds `RequestServiceAdmission` (frames 0x05/0x06),
//! which only a card's `agent` leaf may call. Every message is one frame: a 24-byte big-endian
//! [`FrameHeader`] ("NVID", version 1, type, flags 0, request id, body length, reserved 0) and one protobuf body.
//! [`FrameHeader::decode`] refuses a bad header, including a body over [`MAX_BODY`], before the caller allocates the
//! body. [`decode_body`] decodes by the header's type, refuses a body that is not canonical (an unknown field, a
//! repeated scalar, fields out of order or a non-minimal encoding: it must re-encode to the same bytes) and checks
//! each field's bounds. The bodies are written by hand from the `.proto` until an `xtask codegen` generator exists;
//! the golden tests below, hand-encoded from the `.proto`, hold the two together.

use crate::evidence::bundle::{BundleWire, FORWARDER_SIG_LEN, MAX_MANIFEST_LEN};
use crate::evidence::limits::{MAX_CERT_LEN, MAX_CHAIN_CERTS, MAX_VENDOR_EVIDENCE};
use crate::evidence::wire::MAX_CHALLENGE_LEN;
use core::fmt;
use prost::Message as _;

/// The TLS ALPN protocol ID of the verifier RPC (SEAM-13 §3.13 ALPN row).
pub const ALPN: &[u8] = b"nvid/1";
/// The frame magic "NVID" (`4E 56 49 44`).
pub const MAGIC: [u8; 4] = *b"NVID";
/// The only frame version this codec speaks.
pub const FRAME_VERSION: u8 = 1;
/// The frame header length in bytes.
pub const HEADER_LEN: usize = 24;
/// The largest body: a `SubmitEvidenceRequest` at its field bounds (8 KiB manifest, 64-byte signature, 256 KiB
/// evidence, 8 x 8 KiB chain) is under 330 KiB.
pub const MAX_BODY: u32 = 512 * 1024;
/// The largest signed decision (SEAM-13 §3.10, the codec's 4096-byte cap).
pub const MAX_DECISION_LEN: usize = 4096;
/// The 16-byte SEAM-02 `NodeId` length.
pub const NODE_ID_LEN: usize = 16;
/// The most evidence formats an `OpenChallengeRequest` may list.
pub const MAX_FORMATS: usize = 8;
/// The longest refusal code name.
pub const MAX_CODE_LEN: usize = 64;
/// An uncompressed P-256 point: a service key (`0x04 ‖ x ‖ y`).
pub const SERVICE_KEY_LEN: usize = 65;
/// The longest ECDSA P-256 ASN.1 DER signature (the service key's proof of possession).
pub const MAX_POP_LEN: usize = 72;
/// The longest service qualifier (SEAM-13 §3.12 `q/<qualifier>`).
pub const MAX_QUALIFIER_LEN: usize = 128;
/// The most certificates of an issued chain.
pub const MAX_ISSUED_CHAIN: usize = 4;
/// The longest issued certificate.
pub const MAX_ISSUED_CERT_LEN: usize = 8 * 1024;

/// A frame type (`verifier.proto` header comment).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// `OpenChallengeRequest`.
    OpenChallenge = 0x01,
    /// `OpenChallengeResponse`.
    Challenge = 0x02,
    /// `SubmitEvidenceRequest`.
    SubmitEvidence = 0x03,
    /// `SubmitEvidenceResponse`.
    Decision = 0x04,
    /// `ServiceAdmissionRequest` (`RequestServiceAdmission`, WP-D3-17 slice 2).
    ServiceAdmission = 0x05,
    /// `ServiceAdmissionResponse`.
    ServiceDecision = 0x06,
    /// `GetRevocationSnapshotRequest` (WP-D3-17 task 2).
    GetRevocationSnapshot = 0x07,
    /// `RevocationFeedMessage`: a snapshot, a delta or a heartbeat (the answer to 0x07 and the stream of 0x09).
    RevocationFeed = 0x08,
    /// `WatchRevocationsRequest`.
    WatchRevocations = 0x09,
    /// `Refusal`.
    Refusal = 0x7F,
}

impl FrameType {
    /// The wire code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The type of a wire code, or `None` for an unknown one.
    pub const fn from_code(code: u8) -> Option<FrameType> {
        match code {
            0x01 => Some(FrameType::OpenChallenge),
            0x02 => Some(FrameType::Challenge),
            0x03 => Some(FrameType::SubmitEvidence),
            0x04 => Some(FrameType::Decision),
            0x05 => Some(FrameType::ServiceAdmission),
            0x06 => Some(FrameType::ServiceDecision),
            0x07 => Some(FrameType::GetRevocationSnapshot),
            0x08 => Some(FrameType::RevocationFeed),
            0x09 => Some(FrameType::WatchRevocations),
            0x7F => Some(FrameType::Refusal),
            _ => None,
        }
    }

    /// Whether a client sends this type (a request) rather than the verifier (a response).
    pub const fn is_request(self) -> bool {
        matches!(
            self,
            FrameType::OpenChallenge
                | FrameType::SubmitEvidence
                | FrameType::ServiceAdmission
                | FrameType::GetRevocationSnapshot
                | FrameType::WatchRevocations
        )
    }
}

/// Why a frame was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The magic is not "NVID".
    BadMagic,
    /// A frame version other than [`FRAME_VERSION`].
    BadVersion(u8),
    /// An unknown frame type.
    UnknownType(u8),
    /// A non-zero `flags` (no flag is defined).
    FlagsSet(u16),
    /// A non-zero `reserved`.
    ReservedSet,
    /// A body longer than [`MAX_BODY`].
    Oversize(u32),
    /// The body's length differs from the header's `body_len`.
    LengthMismatch,
    /// The body is not a protobuf message of the header's type.
    Body,
    /// The body decoded but is not in canonical form.
    NotCanonical,
    /// A field is out of its bounds.
    Field(&'static str),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::BadMagic => f.write_str("nvid/1: bad magic"),
            FrameError::BadVersion(v) => write!(f, "nvid/1: unsupported frame version {v}"),
            FrameError::UnknownType(t) => write!(f, "nvid/1: unknown frame type {t:#04x}"),
            FrameError::FlagsSet(x) => write!(f, "nvid/1: undefined flags {x:#06x}"),
            FrameError::ReservedSet => f.write_str("nvid/1: reserved field not zero"),
            FrameError::Oversize(n) => write!(f, "nvid/1: body of {n} bytes exceeds {MAX_BODY}"),
            FrameError::LengthMismatch => {
                f.write_str("nvid/1: body length differs from the header")
            }
            FrameError::Body => f.write_str("nvid/1: body does not decode"),
            FrameError::NotCanonical => f.write_str("nvid/1: body is not canonical"),
            FrameError::Field(n) => write!(f, "nvid/1: field {n} out of bounds"),
        }
    }
}

impl std::error::Error for FrameError {}

/// A decoded frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// The frame type.
    pub frame_type: FrameType,
    /// The request this frame belongs to; a response repeats its request's.
    pub request_id: u64,
    /// The body length, at most [`MAX_BODY`].
    pub body_len: u32,
}

impl FrameHeader {
    /// The header's 24 bytes.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(&MAGIC);
        b[4] = FRAME_VERSION;
        b[5] = self.frame_type.code();
        // b[6..8] flags = 0
        b[8..16].copy_from_slice(&self.request_id.to_be_bytes());
        b[16..20].copy_from_slice(&self.body_len.to_be_bytes());
        // b[20..24] reserved = 0
        b
    }

    /// Decode and check a header before any body is read.
    pub fn decode(b: &[u8; HEADER_LEN]) -> Result<FrameHeader, FrameError> {
        if b[0..4] != MAGIC {
            return Err(FrameError::BadMagic);
        }
        if b[4] != FRAME_VERSION {
            return Err(FrameError::BadVersion(b[4]));
        }
        let frame_type = FrameType::from_code(b[5]).ok_or(FrameError::UnknownType(b[5]))?;
        let flags = u16::from_be_bytes([b[6], b[7]]);
        if flags != 0 {
            return Err(FrameError::FlagsSet(flags));
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&b[8..16]);
        let body_len = u32::from_be_bytes([b[16], b[17], b[18], b[19]]);
        if b[20..24] != [0u8; 4] {
            return Err(FrameError::ReservedSet);
        }
        if body_len > MAX_BODY {
            return Err(FrameError::Oversize(body_len));
        }
        Ok(FrameHeader {
            frame_type,
            request_id: u64::from_be_bytes(id),
            body_len,
        })
    }
}

/// `OpenChallengeRequest` (frame type 0x01).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OpenChallengeRequest {
    /// 16-byte `NodeId`.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// `ChallengePurpose` wire code.
    #[prost(uint64, tag = "2")]
    pub purpose: u64,
    /// `EvidenceFormat` wire codes, 1 to [`MAX_FORMATS`].
    #[prost(uint64, repeated, packed = "true", tag = "3")]
    pub formats_supported: Vec<u64>,
}

/// `OpenChallengeResponse` (frame type 0x02).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OpenChallengeResponse {
    /// The challenge wire v2 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub challenge: Vec<u8>,
}

/// `SubmitEvidenceRequest` (frame type 0x03): the four parts of a [`BundleWire`].
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct SubmitEvidenceRequest {
    /// The manifest.
    #[prost(bytes = "vec", tag = "1")]
    pub manifest: Vec<u8>,
    /// `MK`'s forwarder signature.
    #[prost(bytes = "vec", tag = "2")]
    pub forwarder_sig: Vec<u8>,
    /// The vendor evidence.
    #[prost(bytes = "vec", tag = "3")]
    pub vendor_evidence: Vec<u8>,
    /// The DER device chain, leaf first.
    #[prost(bytes = "vec", repeated, tag = "4")]
    pub vendor_cert_chain: Vec<Vec<u8>>,
}

impl fmt::Debug for SubmitEvidenceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Raw evidence needs its own grant (INV-ID-35): lengths only, as `BundleWire`.
        f.debug_struct("SubmitEvidenceRequest")
            .field("manifest_len", &self.manifest.len())
            .field("forwarder_sig_len", &self.forwarder_sig.len())
            .field("vendor_evidence_len", &self.vendor_evidence.len())
            .field("vendor_cert_chain_len", &self.vendor_cert_chain.len())
            .finish()
    }
}

impl From<BundleWire> for SubmitEvidenceRequest {
    fn from(w: BundleWire) -> SubmitEvidenceRequest {
        SubmitEvidenceRequest {
            manifest: w.manifest,
            forwarder_sig: w.forwarder_sig,
            vendor_evidence: w.vendor_evidence,
            vendor_cert_chain: w.vendor_cert_chain,
        }
    }
}

impl From<SubmitEvidenceRequest> for BundleWire {
    fn from(r: SubmitEvidenceRequest) -> BundleWire {
        BundleWire {
            manifest: r.manifest,
            forwarder_sig: r.forwarder_sig,
            vendor_evidence: r.vendor_evidence,
            vendor_cert_chain: r.vendor_cert_chain,
        }
    }
}

/// `SubmitEvidenceResponse` (frame type 0x04).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SubmitEvidenceResponse {
    /// The signed decision.
    #[prost(bytes = "vec", tag = "1")]
    pub decision: Vec<u8>,
}

/// `ServiceAdmissionRequest` (frame type 0x05): a service key's admission, sent by the card's agent with its `agent`
/// leaf (never an `MK` session, INV-ID-44).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ServiceAdmissionRequest {
    /// The service's public key, an uncompressed P-256 point.
    #[prost(bytes = "vec", tag = "1")]
    pub service_key: Vec<u8>,
    /// ECDSA P-256 SHA-256 (ASN.1 DER) by `service_key` over `cert::dev_root::svc_pop_message`.
    #[prost(bytes = "vec", tag = "2")]
    pub pop: Vec<u8>,
    /// SEAM-02 `ServiceRole` code.
    #[prost(uint64, tag = "3")]
    pub role: u64,
    /// The service qualifier (`q/<qualifier>`); empty for none.
    #[prost(string, tag = "4")]
    pub qualifier: String,
    /// The node's current device decision (COSE_Sign1) from `SubmitEvidence`; empty when the caller has none.
    #[prost(bytes = "vec", tag = "5")]
    pub device_decision: Vec<u8>,
    /// The service's configuration generation (decision key 37).
    #[prost(uint64, tag = "6")]
    pub config_generation: u64,
}

/// `ServiceAdmissionResponse` (frame type 0x06).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ServiceAdmissionResponse {
    /// The signed service decision (COSE_Sign1), at most 4096 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub decision: Vec<u8>,
    /// The issued certificate chain, leaf first.
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub chain: Vec<Vec<u8>>,
}

/// `GetRevocationSnapshotRequest` (frame type 0x07; WP-D3-17 task 2): no fields.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetRevocationSnapshotRequest {}

/// `RevocationFeedMessage` (frame type 0x08): one signed feed message (`revocation-feed.v1.cddl`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RevocationFeedMessage {
    /// The COSE_Sign1 feed bytes, at most [`crate::revocation::FEED_CAP`].
    #[prost(bytes = "vec", tag = "1")]
    pub feed: Vec<u8>,
}

/// `WatchRevocationsRequest` (frame type 0x09): deltas from `from_generation`, then heartbeats.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct WatchRevocationsRequest {
    /// The generation the consumer holds; 0 when it holds none (a snapshot comes first).
    #[prost(uint64, tag = "1")]
    pub from_generation: u64,
}

/// `Refusal` (frame type 0x7F).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Refusal {
    /// A registered SEAM-20 code name.
    #[prost(string, tag = "1")]
    pub code: String,
}

/// One `nvid/1` message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// 0x01.
    OpenChallenge(OpenChallengeRequest),
    /// 0x02.
    Challenge(OpenChallengeResponse),
    /// 0x03.
    SubmitEvidence(SubmitEvidenceRequest),
    /// 0x04.
    Decision(SubmitEvidenceResponse),
    /// 0x05.
    ServiceAdmission(ServiceAdmissionRequest),
    /// 0x06.
    ServiceDecision(ServiceAdmissionResponse),
    /// 0x07.
    GetRevocationSnapshot(GetRevocationSnapshotRequest),
    /// 0x08.
    RevocationFeed(RevocationFeedMessage),
    /// 0x09.
    WatchRevocations(WatchRevocationsRequest),
    /// 0x7F.
    Refusal(Refusal),
}

impl Message {
    /// The frame type that carries this message.
    pub const fn frame_type(&self) -> FrameType {
        match self {
            Message::OpenChallenge(_) => FrameType::OpenChallenge,
            Message::Challenge(_) => FrameType::Challenge,
            Message::SubmitEvidence(_) => FrameType::SubmitEvidence,
            Message::Decision(_) => FrameType::Decision,
            Message::ServiceAdmission(_) => FrameType::ServiceAdmission,
            Message::ServiceDecision(_) => FrameType::ServiceDecision,
            Message::GetRevocationSnapshot(_) => FrameType::GetRevocationSnapshot,
            Message::RevocationFeed(_) => FrameType::RevocationFeed,
            Message::WatchRevocations(_) => FrameType::WatchRevocations,
            Message::Refusal(_) => FrameType::Refusal,
        }
    }

    /// A refusal carrying `code`.
    pub fn refusal(code: &str) -> Message {
        Message::Refusal(Refusal {
            code: code.to_owned(),
        })
    }

    fn check(&self) -> Result<(), FrameError> {
        match self {
            Message::OpenChallenge(m) => {
                if m.node_id.len() != NODE_ID_LEN || m.node_id.iter().all(|b| *b == 0) {
                    return Err(FrameError::Field("node_id"));
                }
                if m.formats_supported.is_empty() || m.formats_supported.len() > MAX_FORMATS {
                    return Err(FrameError::Field("formats_supported"));
                }
            }
            Message::Challenge(m) => {
                if m.challenge.is_empty() || m.challenge.len() > MAX_CHALLENGE_LEN {
                    return Err(FrameError::Field("challenge"));
                }
            }
            Message::SubmitEvidence(m) => {
                if m.manifest.is_empty() || m.manifest.len() > MAX_MANIFEST_LEN {
                    return Err(FrameError::Field("manifest"));
                }
                if m.forwarder_sig.len() != FORWARDER_SIG_LEN {
                    return Err(FrameError::Field("forwarder_sig"));
                }
                if m.vendor_evidence.len() > MAX_VENDOR_EVIDENCE {
                    return Err(FrameError::Field("vendor_evidence"));
                }
                if m.vendor_cert_chain.len() > MAX_CHAIN_CERTS
                    || m.vendor_cert_chain
                        .iter()
                        .any(|c| c.is_empty() || c.len() > MAX_CERT_LEN)
                {
                    return Err(FrameError::Field("vendor_cert_chain"));
                }
            }
            Message::Decision(m) => {
                if m.decision.is_empty() || m.decision.len() > MAX_DECISION_LEN {
                    return Err(FrameError::Field("decision"));
                }
            }
            Message::ServiceAdmission(m) => {
                if m.service_key.len() != SERVICE_KEY_LEN || m.service_key.first() != Some(&0x04) {
                    return Err(FrameError::Field("service_key"));
                }
                if m.pop.is_empty() || m.pop.len() > MAX_POP_LEN {
                    return Err(FrameError::Field("pop"));
                }
                if m.role == 0 || m.role > u64::from(u16::MAX) {
                    return Err(FrameError::Field("role"));
                }
                if m.qualifier.len() > MAX_QUALIFIER_LEN {
                    return Err(FrameError::Field("qualifier"));
                }
                // empty is allowed here: the verifier answers a missing decision with ID_ADMISSION_MISSING
                if m.device_decision.len() > MAX_DECISION_LEN {
                    return Err(FrameError::Field("device_decision"));
                }
                if m.config_generation == 0 {
                    return Err(FrameError::Field("config_generation"));
                }
            }
            Message::ServiceDecision(m) => {
                if m.decision.is_empty() || m.decision.len() > MAX_DECISION_LEN {
                    return Err(FrameError::Field("decision"));
                }
                if m.chain.is_empty()
                    || m.chain.len() > MAX_ISSUED_CHAIN
                    || m.chain
                        .iter()
                        .any(|c| c.is_empty() || c.len() > MAX_ISSUED_CERT_LEN)
                {
                    return Err(FrameError::Field("chain"));
                }
            }
            Message::GetRevocationSnapshot(_) | Message::WatchRevocations(_) => {}
            Message::RevocationFeed(m) => {
                if m.feed.is_empty() || m.feed.len() > crate::revocation::FEED_CAP {
                    return Err(FrameError::Field("feed"));
                }
            }
            Message::Refusal(m) => {
                if m.code.is_empty()
                    || m.code.len() > MAX_CODE_LEN
                    || !m
                        .code
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                {
                    return Err(FrameError::Field("code"));
                }
            }
        }
        Ok(())
    }

    fn body(&self) -> Vec<u8> {
        match self {
            Message::OpenChallenge(m) => m.encode_to_vec(),
            Message::Challenge(m) => m.encode_to_vec(),
            Message::SubmitEvidence(m) => m.encode_to_vec(),
            Message::Decision(m) => m.encode_to_vec(),
            Message::ServiceAdmission(m) => m.encode_to_vec(),
            Message::ServiceDecision(m) => m.encode_to_vec(),
            Message::GetRevocationSnapshot(m) => m.encode_to_vec(),
            Message::RevocationFeed(m) => m.encode_to_vec(),
            Message::WatchRevocations(m) => m.encode_to_vec(),
            Message::Refusal(m) => m.encode_to_vec(),
        }
    }
}

/// Encode `msg` as one frame (header and body) for `request_id`. Refuses a message out of its field bounds, so a
/// sender never emits what a receiver refuses.
pub fn encode_frame(request_id: u64, msg: &Message) -> Result<Vec<u8>, FrameError> {
    msg.check()?;
    let body = msg.body();
    let body_len = u32::try_from(body.len())
        .ok()
        .filter(|n| *n <= MAX_BODY)
        .ok_or(FrameError::Oversize(u32::MAX))?;
    let header = FrameHeader {
        frame_type: msg.frame_type(),
        request_id,
        body_len,
    };
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode the body that followed `header`: the header's type, canonical form and field bounds.
pub fn decode_body(header: &FrameHeader, body: &[u8]) -> Result<Message, FrameError> {
    if u32::try_from(body.len()).ok() != Some(header.body_len) {
        return Err(FrameError::LengthMismatch);
    }
    let msg = match header.frame_type {
        FrameType::OpenChallenge => Message::OpenChallenge(
            OpenChallengeRequest::decode(body).map_err(|_| FrameError::Body)?,
        ),
        FrameType::Challenge => {
            Message::Challenge(OpenChallengeResponse::decode(body).map_err(|_| FrameError::Body)?)
        }
        FrameType::SubmitEvidence => Message::SubmitEvidence(
            SubmitEvidenceRequest::decode(body).map_err(|_| FrameError::Body)?,
        ),
        FrameType::Decision => {
            Message::Decision(SubmitEvidenceResponse::decode(body).map_err(|_| FrameError::Body)?)
        }
        FrameType::ServiceAdmission => Message::ServiceAdmission(
            ServiceAdmissionRequest::decode(body).map_err(|_| FrameError::Body)?,
        ),
        FrameType::ServiceDecision => Message::ServiceDecision(
            ServiceAdmissionResponse::decode(body).map_err(|_| FrameError::Body)?,
        ),
        FrameType::GetRevocationSnapshot => Message::GetRevocationSnapshot(
            GetRevocationSnapshotRequest::decode(body).map_err(|_| FrameError::Body)?,
        ),
        FrameType::RevocationFeed => Message::RevocationFeed(
            RevocationFeedMessage::decode(body).map_err(|_| FrameError::Body)?,
        ),
        FrameType::WatchRevocations => Message::WatchRevocations(
            WatchRevocationsRequest::decode(body).map_err(|_| FrameError::Body)?,
        ),
        FrameType::Refusal => {
            Message::Refusal(Refusal::decode(body).map_err(|_| FrameError::Body)?)
        }
    };
    if msg.body() != body {
        return Err(FrameError::NotCanonical);
    }
    msg.check()?;
    Ok(msg)
}

/// Decode one whole frame held in `bytes` (header and exactly its body).
pub fn decode_frame(bytes: &[u8]) -> Result<(FrameHeader, Message), FrameError> {
    let (head, body) = bytes
        .split_first_chunk::<HEADER_LEN>()
        .ok_or(FrameError::LengthMismatch)?;
    let header = FrameHeader::decode(head)?;
    let msg = decode_body(&header, body)?;
    Ok((header, msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node() -> Vec<u8> {
        (1u8..=16).collect()
    }

    fn evidence_request() -> SubmitEvidenceRequest {
        SubmitEvidenceRequest {
            manifest: vec![0xA1, 0x01, 0x02],
            forwarder_sig: vec![7u8; FORWARDER_SIG_LEN],
            vendor_evidence: vec![],
            vendor_cert_chain: vec![vec![0x30, 0x00]],
        }
    }

    #[test]
    fn every_message_round_trips_with_its_request_id() {
        let msgs = [
            Message::OpenChallenge(OpenChallengeRequest {
                node_id: node(),
                purpose: 1,
                formats_supported: vec![3, 4],
            }),
            Message::Challenge(OpenChallengeResponse {
                challenge: vec![0xA0],
            }),
            Message::SubmitEvidence(evidence_request()),
            Message::Decision(SubmitEvidenceResponse {
                decision: vec![0xD2, 0x84],
            }),
            Message::ServiceAdmission(service_request()),
            Message::ServiceDecision(ServiceAdmissionResponse {
                decision: vec![0xD2, 0x84],
                chain: vec![vec![0x30, 0x00]],
            }),
            Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {}),
            Message::RevocationFeed(RevocationFeedMessage {
                feed: vec![0x84, 0x40],
            }),
            Message::WatchRevocations(WatchRevocationsRequest {
                from_generation: 1_700_000_000_000,
            }),
            Message::refusal("ID_SELF_APPROVAL_FORBIDDEN"),
        ];
        for (i, m) in msgs.iter().enumerate() {
            let id = 0x0102_0304_0506_0700 + i as u64;
            let f = encode_frame(id, m).unwrap();
            let (h, back) = decode_frame(&f).unwrap();
            assert_eq!((h.request_id, h.frame_type, &back), (id, m.frame_type(), m));
        }
    }

    // Golden: hand-encoded from verifier.proto (field 1 bytes = 0x0A len, field 2 varint = 0x10, field 3 packed
    // uint64 = 0x1A len), independent of prost.
    #[test]
    fn golden_open_challenge_frame_matches_the_proto() {
        let m = Message::OpenChallenge(OpenChallengeRequest {
            node_id: node(),
            purpose: 1,
            formats_supported: vec![3, 4],
        });
        let mut want = vec![
            b'N', b'V', b'I', b'D', 1, 0x01, 0, 0, // magic, version, type, flags
            0, 0, 0, 0, 0, 0, 0, 9, // request_id 9
            0, 0, 0, 24, // body_len
            0, 0, 0, 0, // reserved
            0x0A, 16, // node_id
        ];
        want.extend(1u8..=16);
        want.extend([0x10, 1, 0x1A, 2, 3, 4]);
        assert_eq!(encode_frame(9, &m).unwrap(), want);
        assert_eq!(decode_frame(&want).unwrap().1, m);
    }

    #[test]
    fn golden_submit_evidence_and_refusal_bodies_match_the_proto() {
        let f = encode_frame(1, &Message::SubmitEvidence(evidence_request())).unwrap();
        let mut want = vec![0x0A, 3, 0xA1, 0x01, 0x02, 0x12, 64];
        want.extend([7u8; 64]);
        want.extend([0x22, 2, 0x30, 0x00]); // field 3 empty is omitted; field 4 bytes
        assert_eq!(&f[HEADER_LEN..], &want[..]);
        let r = encode_frame(1, &Message::refusal("ID_X")).unwrap();
        assert_eq!(&r[HEADER_LEN..], &[0x0A, 4, b'I', b'D', b'_', b'X']);
    }

    // Golden (task 2): hand-encoded from verifier.proto: 0x07 has an empty body; 0x08 field 1 bytes (0x0A len);
    // 0x09 field 1 varint (0x08, 300 = 0xAC 0x02). An empty feed is refused on both sides.
    #[test]
    fn golden_revocation_frames_match_the_proto() {
        let s = encode_frame(
            3,
            &Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {}),
        )
        .unwrap();
        assert_eq!(
            (s[5], &s[16..20], s.len()),
            (0x07, &[0u8, 0, 0, 0][..], HEADER_LEN)
        );
        let f = encode_frame(
            3,
            &Message::RevocationFeed(RevocationFeedMessage {
                feed: vec![0x84, 0x40],
            }),
        )
        .unwrap();
        assert_eq!((f[5], &f[HEADER_LEN..]), (0x08, &[0x0A, 2, 0x84, 0x40][..]));
        let w = encode_frame(
            3,
            &Message::WatchRevocations(WatchRevocationsRequest {
                from_generation: 300,
            }),
        )
        .unwrap();
        assert_eq!((w[5], &w[HEADER_LEN..]), (0x09, &[0x08, 0xAC, 0x02][..]));
        let empty = Message::RevocationFeed(RevocationFeedMessage { feed: vec![] });
        assert_eq!(encode_frame(3, &empty), Err(FrameError::Field("feed")));
        let h = FrameHeader {
            frame_type: FrameType::RevocationFeed,
            request_id: 3,
            body_len: 0,
        };
        assert_eq!(decode_body(&h, &[]), Err(FrameError::Field("feed")));
    }

    fn service_request() -> ServiceAdmissionRequest {
        let mut key = vec![0x04];
        key.extend([0x11; 64]);
        ServiceAdmissionRequest {
            service_key: key,
            pop: vec![0x30, 0x02],
            role: 4,
            qualifier: String::new(),
            device_decision: vec![0xD2],
            config_generation: 3,
        }
    }

    // Golden (slice 2): hand-encoded from verifier.proto: field 1 bytes (0x0A 65), field 2 bytes (0x12 2), field 3
    // varint (0x18), field 4 empty string omitted, field 5 bytes (0x2A 1), field 6 varint (0x30); type 0x05 in the
    // header.
    #[test]
    fn golden_service_admission_frame_matches_the_proto() {
        let f = encode_frame(2, &Message::ServiceAdmission(service_request())).unwrap();
        assert_eq!((f[5], &f[16..20]), (0x05, &[0u8, 0, 0, 78][..]));
        let mut want = vec![0x0A, 65, 0x04];
        want.extend([0x11; 64]);
        want.extend([0x12, 2, 0x30, 0x02, 0x18, 4, 0x2A, 1, 0xD2, 0x30, 3]);
        assert_eq!(&f[HEADER_LEN..], &want[..]);
        let r = encode_frame(
            2,
            &Message::ServiceDecision(ServiceAdmissionResponse {
                decision: vec![0xD2],
                chain: vec![vec![0x30, 0x00]],
            }),
        )
        .unwrap();
        assert_eq!(r[5], 0x06);
        assert_eq!(&r[HEADER_LEN..], &[0x0A, 1, 0xD2, 0x12, 2, 0x30, 0x00]);
        // bounds: a compressed key, a zero config generation and an empty chain are refused on both sides
        for (m, field) in [
            (
                Message::ServiceAdmission(ServiceAdmissionRequest {
                    service_key: vec![0x02; 33],
                    ..service_request()
                }),
                "service_key",
            ),
            (
                Message::ServiceAdmission(ServiceAdmissionRequest {
                    config_generation: 0,
                    ..service_request()
                }),
                "config_generation",
            ),
            (
                Message::ServiceDecision(ServiceAdmissionResponse {
                    decision: vec![0xD2],
                    chain: vec![],
                }),
                "chain",
            ),
        ] {
            assert_eq!(encode_frame(1, &m), Err(FrameError::Field(field)));
            let body = m.body();
            let h = FrameHeader {
                frame_type: m.frame_type(),
                request_id: 1,
                body_len: body.len() as u32,
            };
            assert_eq!(decode_body(&h, &body), Err(FrameError::Field(field)));
        }
    }

    #[test]
    fn header_refusals_come_before_the_body() {
        let good = encode_frame(1, &Message::refusal("ID_X")).unwrap();
        let head = |f: &dyn Fn(&mut [u8; HEADER_LEN])| {
            let mut h = [0u8; HEADER_LEN];
            h.copy_from_slice(&good[..HEADER_LEN]);
            f(&mut h);
            FrameHeader::decode(&h)
        };
        assert_eq!(head(&|h| h[0] = b'X'), Err(FrameError::BadMagic));
        assert_eq!(head(&|h| h[4] = 2), Err(FrameError::BadVersion(2)));
        assert_eq!(head(&|h| h[5] = 0x0A), Err(FrameError::UnknownType(0x0A)));
        assert_eq!(head(&|h| h[7] = 1), Err(FrameError::FlagsSet(1)));
        assert_eq!(head(&|h| h[23] = 1), Err(FrameError::ReservedSet));
        let over = MAX_BODY + 1;
        assert_eq!(
            head(&|h| h[16..20].copy_from_slice(&over.to_be_bytes())),
            Err(FrameError::Oversize(over))
        );
        // At the limit is allowed by the header (the body check is the caller's read of exactly body_len).
        assert!(head(&|h| h[16..20].copy_from_slice(&MAX_BODY.to_be_bytes())).is_ok());
    }

    #[test]
    fn a_repeated_scalar_an_unknown_field_or_a_wrong_length_is_refused() {
        // purpose twice: prost would keep the last; the canonical check refuses it.
        let mut body = vec![0x0A, 16];
        body.extend(node());
        body.extend([0x10, 1, 0x10, 2, 0x1A, 1, 3]);
        let h = FrameHeader {
            frame_type: FrameType::OpenChallenge,
            request_id: 1,
            body_len: body.len() as u32,
        };
        assert_eq!(decode_body(&h, &body), Err(FrameError::NotCanonical));
        // An unknown field 9.
        let mut body = vec![0x0A, 1, 0xA0, 0x48, 1];
        let h = FrameHeader {
            frame_type: FrameType::Challenge,
            request_id: 1,
            body_len: body.len() as u32,
        };
        assert_eq!(decode_body(&h, &body), Err(FrameError::NotCanonical));
        body.truncate(3);
        assert_eq!(decode_body(&h, &body), Err(FrameError::LengthMismatch));
    }

    #[test]
    fn field_bounds_are_checked_on_both_sides() {
        let bad = [
            (
                Message::OpenChallenge(OpenChallengeRequest {
                    node_id: vec![0; 16],
                    purpose: 1,
                    formats_supported: vec![3],
                }),
                "node_id",
            ),
            (
                Message::OpenChallenge(OpenChallengeRequest {
                    node_id: node(),
                    purpose: 1,
                    formats_supported: vec![],
                }),
                "formats_supported",
            ),
            (
                Message::SubmitEvidence(SubmitEvidenceRequest {
                    forwarder_sig: vec![7; 63],
                    ..evidence_request()
                }),
                "forwarder_sig",
            ),
            (
                Message::SubmitEvidence(SubmitEvidenceRequest {
                    vendor_cert_chain: vec![vec![0x30]; MAX_CHAIN_CERTS + 1],
                    ..evidence_request()
                }),
                "vendor_cert_chain",
            ),
            (
                Message::Decision(SubmitEvidenceResponse {
                    decision: vec![1; MAX_DECISION_LEN + 1],
                }),
                "decision",
            ),
            (Message::refusal("id_lower"), "code"),
        ];
        for (m, field) in bad {
            assert_eq!(encode_frame(1, &m), Err(FrameError::Field(field)));
            // The receiver refuses the same body even from a sender that skipped the check.
            let body = m.body();
            let h = FrameHeader {
                frame_type: m.frame_type(),
                request_id: 1,
                body_len: body.len() as u32,
            };
            assert_eq!(decode_body(&h, &body), Err(FrameError::Field(field)));
        }
    }

    #[test]
    fn a_bundle_converts_both_ways_and_debug_shows_lengths_only() {
        let r = evidence_request();
        let w: BundleWire = r.clone().into();
        assert_eq!(SubmitEvidenceRequest::from(w), r);
        let d = format!("{r:?}");
        assert!(d.contains("forwarder_sig_len: 64") && !d.contains("7, 7"));
    }
}
