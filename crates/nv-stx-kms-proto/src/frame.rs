//! The `nvkms/1` frame header codec (SEAM-15 §3.12.3; OD-KEY-06 (a): a separate `NVKM` codec, never the
//! `nvrpc/1` decoder state).
//!
//! Every frame is a 24-byte big-endian header and one protobuf body (`schemas/rpc/kms/v1/*.proto`, the
//! [`crate::messages`] mirror):
//!
//! | Offset | Size | Field | Rule |
//! |---|---|---|---|
//! | 0 | 4 | `magic` | "NVKM"; a mismatch closes without reply |
//! | 4 | 1 | `frame_version` | 1; other: `VERSION_UNSUPPORTED` |
//! | 5 | 1 | `frame_type` | [`FrameType`]; unknown: `PROTOCOL_VIOLATION` |
//! | 6 | 2 | `flags` | `0x0001 END_STREAM`, `0x0002 SECRET_BODY`; any other bit is a violation |
//! | 8 | 8 | `stream_id` | 0 for session frames; a request and its response share one odd stream |
//! | 16 | 4 | `body_len` | at most the negotiated `max_body` (default 64 KiB, hard cap 256 KiB), refused before allocation |
//! | 20 | 4 | `reserved` | 0 |
//!
//! [`FrameHeader::decode`] applies every header rule before the caller reads or allocates the body.
//! [`decode_frame`] and [`decode_body`] then decode the body by the header's type, strictly (see
//! [`crate::messages`]). [`encode_frame`] refuses what a receiver would refuse, so a sender never emits a frame its
//! peer must reject. Encoded frames are [`WireFrame`]s, wiped on drop, whose `Debug` shows a length only.
//!
//! WP-D3-14 slice 1 carries the five frame types of session establishment and unary requests; `NOTICE`,
//! `NOTICE_ACK`, `PING`/`PONG` and `GOAWAY` (§3.12.3) arrive with their bodies, and until then this codec refuses
//! them as unknown.

use core::fmt;

use zeroize::Zeroizing;

use crate::messages::Message;
use crate::registry::KeyStatus;

/// The TLS ALPN protocol ID of the key protocol (SEAM-15 §3.12.1).
pub const ALPN: &[u8] = b"nvkms/1";
/// The frame magic "NVKM" (`4E 56 4B 4D`).
pub const MAGIC: [u8; 4] = *b"NVKM";
/// The only frame version this codec speaks.
pub const FRAME_VERSION: u8 = 1;
/// The header length in bytes.
pub const HEADER_LEN: usize = 24;
/// The `max_body` every frame obeys before `HELLO`/`HELLO_ACK` negotiate one (SEAM-15 §3.24: 64 KiB).
pub const DEFAULT_MAX_BODY: u32 = 65_536;
/// The `max_body` no negotiation may exceed (SEAM-15 §3.24: 256 KiB).
pub const HARD_MAX_BODY: u32 = 262_144;

/// A frame type (SEAM-15 §3.12.3 frame-type table).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// 0x01 `HELLO`, stream 0, body `Hello`.
    Hello = 0x01,
    /// 0x02 `HELLO_ACK`, stream 0, body `HelloAck`.
    HelloAck = 0x02,
    /// 0x10 `REQUEST`, a new stream, body `Request`.
    Request = 0x10,
    /// 0x11 `RESPONSE`, the request's stream, body `Response` (always `END_STREAM`; methods are unary).
    Response = 0x11,
    /// 0x41 `SESSION_ERROR`, stream 0, body `SessionError`; the sender closes.
    SessionError = 0x41,
}

impl FrameType {
    /// The wire code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The type of a wire code, or `None` for one this codec does not carry.
    pub const fn from_code(code: u8) -> Option<FrameType> {
        match code {
            0x01 => Some(FrameType::Hello),
            0x02 => Some(FrameType::HelloAck),
            0x10 => Some(FrameType::Request),
            0x11 => Some(FrameType::Response),
            0x41 => Some(FrameType::SessionError),
            _ => None,
        }
    }

    /// Whether this is a session frame (stream 0) rather than a request stream frame.
    pub const fn is_session(self) -> bool {
        !matches!(self, FrameType::Request | FrameType::Response)
    }
}

/// The header `flags` (SEAM-15 §3.12.3). Only the two defined bits can be represented.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Flags(u16);

impl Flags {
    /// No flag.
    pub const NONE: Flags = Flags(0);
    /// `0x0001 END_STREAM`.
    pub const END_STREAM: Flags = Flags(0x0001);
    /// `0x0002 SECRET_BODY`: the body carries key material.
    pub const SECRET_BODY: Flags = Flags(0x0002);
    const DEFINED: u16 = 0x0003;

    /// The flags of a wire value, or `None` if any undefined bit is set.
    pub const fn from_bits(bits: u16) -> Option<Flags> {
        if bits & !Self::DEFINED != 0 {
            None
        } else {
            Some(Flags(bits))
        }
    }

    /// The wire value.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Both sets of flags.
    pub const fn union(self, other: Flags) -> Flags {
        Flags(self.0 | other.0)
    }

    /// Whether every flag of `other` is set.
    pub const fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }
}

/// Why a frame was refused. [`FrameError::label`] is the stable name the golden fixtures use.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameError {
    /// The magic is not "NVKM"; the receiver closes without reply.
    BadMagic,
    /// A frame version other than [`FRAME_VERSION`].
    BadVersion(u8),
    /// A frame type this codec does not carry.
    UnknownType(u8),
    /// A flag bit outside `END_STREAM` and `SECRET_BODY`.
    UndefinedFlags(u16),
    /// A non-zero `reserved`.
    ReservedSet,
    /// A `body_len` above the negotiated `max_body` (or the hard cap), refused before allocation.
    Oversize(u32),
    /// A session frame off stream 0, or a request-stream frame on stream 0 or an even stream.
    StreamId,
    /// `END_STREAM` missing on a request or response, set on a session frame, or `SECRET_BODY` on a frame that is
    /// not a response.
    FlagPlacement,
    /// `SECRET_BODY` and the presence of lease material disagree.
    SecretFlag,
    /// Fewer body bytes than `body_len`.
    Truncated,
    /// More bytes than the header and `body_len` account for.
    LengthMismatch,
    /// The body is not a protobuf message of the header's type.
    Undecodable,
    /// The body decoded but is not canonical: an unknown field, a repeated singular field, fields out of order, an
    /// explicit default value or a non-minimal encoding.
    NotCanonical,
    /// A protocol major or minor version this codec does not speak.
    VersionUnsupported,
    /// A `required_features` bit this codec does not know.
    RequiredFeatureUnknown,
    /// A method code that is unknown, or whose body this codec does not carry yet.
    Method(u32),
    /// A field out of its bounds or inconsistent with another field.
    Field(&'static str),
}

impl FrameError {
    /// The stable name: the variant, with the field name for [`FrameError::Field`].
    pub fn label(&self) -> String {
        match self {
            FrameError::BadMagic => "BadMagic".into(),
            FrameError::BadVersion(_) => "BadVersion".into(),
            FrameError::UnknownType(_) => "UnknownType".into(),
            FrameError::UndefinedFlags(_) => "UndefinedFlags".into(),
            FrameError::ReservedSet => "ReservedSet".into(),
            FrameError::Oversize(_) => "Oversize".into(),
            FrameError::StreamId => "StreamId".into(),
            FrameError::FlagPlacement => "FlagPlacement".into(),
            FrameError::SecretFlag => "SecretFlag".into(),
            FrameError::Truncated => "Truncated".into(),
            FrameError::LengthMismatch => "LengthMismatch".into(),
            FrameError::Undecodable => "Undecodable".into(),
            FrameError::NotCanonical => "NotCanonical".into(),
            FrameError::VersionUnsupported => "VersionUnsupported".into(),
            FrameError::RequiredFeatureUnknown => "RequiredFeatureUnknown".into(),
            FrameError::Method(_) => "Method".into(),
            FrameError::Field(n) => format!("Field({n})"),
        }
    }

    /// The `SESSION_ERROR` status the receiver sends before it closes (SEAM-15 §3.12.3, §6), or `None` for a bad
    /// magic, which closes without reply.
    pub const fn key_status(&self) -> Option<KeyStatus> {
        match self {
            FrameError::BadMagic => None,
            FrameError::BadVersion(_)
            | FrameError::VersionUnsupported
            | FrameError::RequiredFeatureUnknown => Some(KeyStatus::VersionUnsupported),
            _ => Some(KeyStatus::ProtocolViolation),
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::BadMagic => f.write_str("nvkms/1: bad magic"),
            FrameError::BadVersion(v) => write!(f, "nvkms/1: unsupported frame version {v}"),
            FrameError::UnknownType(t) => write!(f, "nvkms/1: unknown frame type {t:#04x}"),
            FrameError::UndefinedFlags(x) => write!(f, "nvkms/1: undefined flags {x:#06x}"),
            FrameError::ReservedSet => f.write_str("nvkms/1: reserved field not zero"),
            FrameError::Oversize(n) => write!(f, "nvkms/1: body of {n} bytes exceeds max_body"),
            FrameError::StreamId => {
                f.write_str("nvkms/1: stream id not allowed for the frame type")
            }
            FrameError::FlagPlacement => {
                f.write_str("nvkms/1: flags not allowed for the frame type")
            }
            FrameError::SecretFlag => {
                f.write_str("nvkms/1: SECRET_BODY disagrees with the lease material")
            }
            FrameError::Truncated => f.write_str("nvkms/1: body shorter than body_len"),
            FrameError::LengthMismatch => f.write_str("nvkms/1: bytes beyond body_len"),
            FrameError::Undecodable => f.write_str("nvkms/1: body does not decode"),
            FrameError::NotCanonical => f.write_str("nvkms/1: body is not canonical"),
            FrameError::VersionUnsupported => f.write_str("nvkms/1: protocol version unsupported"),
            FrameError::RequiredFeatureUnknown => f.write_str("nvkms/1: unknown required feature"),
            FrameError::Method(m) => write!(f, "nvkms/1: method {m:#06x} not carried"),
            FrameError::Field(n) => write!(f, "nvkms/1: field {n} out of bounds"),
        }
    }
}

impl std::error::Error for FrameError {}

/// A decoded, checked frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// The frame type.
    pub frame_type: FrameType,
    /// The flags.
    pub flags: Flags,
    /// 0 for session frames; the request's odd stream for a request and its response.
    pub stream_id: u64,
    /// The body length.
    pub body_len: u32,
}

impl FrameHeader {
    /// The header's 24 bytes (`reserved` is always 0).
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let [m0, m1, m2, m3] = MAGIC;
        let [f0, f1] = self.flags.bits().to_be_bytes();
        let [s0, s1, s2, s3, s4, s5, s6, s7] = self.stream_id.to_be_bytes();
        let [l0, l1, l2, l3] = self.body_len.to_be_bytes();
        [
            m0,
            m1,
            m2,
            m3,
            FRAME_VERSION,
            self.frame_type.code(),
            f0,
            f1,
            s0,
            s1,
            s2,
            s3,
            s4,
            s5,
            s6,
            s7,
            l0,
            l1,
            l2,
            l3,
            0,
            0,
            0,
            0,
        ]
    }

    /// Decodes and checks a header before any body byte is read. `max_body` is the negotiated limit
    /// ([`DEFAULT_MAX_BODY`] before negotiation); a larger value is clamped to [`HARD_MAX_BODY`].
    ///
    /// # Errors
    /// The first rule broken, in header order: magic, version, type, flags, reserved, `body_len`, then the stream
    /// and flag placement for the type.
    pub fn decode(b: &[u8; HEADER_LEN], max_body: u32) -> Result<FrameHeader, FrameError> {
        let [
            m0,
            m1,
            m2,
            m3,
            version,
            ty,
            f0,
            f1,
            s0,
            s1,
            s2,
            s3,
            s4,
            s5,
            s6,
            s7,
            l0,
            l1,
            l2,
            l3,
            r0,
            r1,
            r2,
            r3,
        ] = *b;
        if [m0, m1, m2, m3] != MAGIC {
            return Err(FrameError::BadMagic);
        }
        if version != FRAME_VERSION {
            return Err(FrameError::BadVersion(version));
        }
        let frame_type = FrameType::from_code(ty).ok_or(FrameError::UnknownType(ty))?;
        let bits = u16::from_be_bytes([f0, f1]);
        // SEAM-15 INV-KEY-25: an undefined flag bit is a violation, never ignored.
        let flags = Flags::from_bits(bits).ok_or(FrameError::UndefinedFlags(bits))?;
        if [r0, r1, r2, r3] != [0; 4] {
            return Err(FrameError::ReservedSet);
        }
        let body_len = u32::from_be_bytes([l0, l1, l2, l3]);
        // The cap is checked here, from the header alone, so an oversized frame is refused before allocation.
        if body_len > max_body.min(HARD_MAX_BODY) {
            return Err(FrameError::Oversize(body_len));
        }
        let header = FrameHeader {
            frame_type,
            flags,
            stream_id: u64::from_be_bytes([s0, s1, s2, s3, s4, s5, s6, s7]),
            body_len,
        };
        header.check_placement()?;
        Ok(header)
    }

    /// Stream and flag placement for the type: session frames on stream 0 without flags (other than none); a
    /// request and its response on one odd (client-initiated) stream, always `END_STREAM`; `SECRET_BODY` only on a
    /// response.
    fn check_placement(&self) -> Result<(), FrameError> {
        if self.frame_type.is_session() {
            if self.stream_id != 0 {
                return Err(FrameError::StreamId);
            }
            if self.flags != Flags::NONE {
                return Err(FrameError::FlagPlacement);
            }
            return Ok(());
        }
        if self.stream_id & 1 != 1 {
            return Err(FrameError::StreamId);
        }
        if !self.flags.contains(Flags::END_STREAM) {
            return Err(FrameError::FlagPlacement);
        }
        if self.frame_type == FrameType::Request && self.flags.contains(Flags::SECRET_BODY) {
            return Err(FrameError::FlagPlacement);
        }
        Ok(())
    }
}

/// One encoded frame (header and body). The bytes are wiped on drop, since a `SECRET_BODY` frame holds key
/// material, and `Debug` shows only the length.
pub struct WireFrame(Zeroizing<Vec<u8>>);

impl WireFrame {
    /// The bytes to write to the session's TLS stream.
    pub fn wire(&self) -> &[u8] {
        &self.0
    }

    /// The frame length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the frame is empty (never true for a frame [`encode_frame`] built).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for WireFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-15 INV-KEY-27: a frame may carry key material, so Debug never prints body bytes.
        write!(f, "WireFrame({} bytes)", self.0.len())
    }
}

/// Encodes `msg` as one frame on `stream_id` (0 for a session frame, the request's odd stream otherwise). The flags
/// follow from the message: `END_STREAM` on a request or response, `SECRET_BODY` on a response carrying lease
/// material.
///
/// # Errors
/// What [`decode_frame`] would refuse: a field out of bounds, a stream id the type does not allow, or a body over
/// `max_body`.
pub fn encode_frame(stream_id: u64, msg: &Message, max_body: u32) -> Result<WireFrame, FrameError> {
    let body = msg.encode_body()?;
    let body_len = u32::try_from(body.len())
        .ok()
        .filter(|n| *n <= max_body.min(HARD_MAX_BODY))
        .ok_or(FrameError::Oversize(
            u32::try_from(body.len()).unwrap_or(u32::MAX),
        ))?;
    let header = FrameHeader {
        frame_type: msg.frame_type(),
        flags: msg.flags(),
        stream_id,
        body_len,
    };
    header.check_placement()?;
    let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN.saturating_add(body.len())));
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(&body);
    Ok(WireFrame(out))
}

/// Decodes the body that followed `header`: by the header's type, strictly, and with `SECRET_BODY` matching the
/// presence of lease material.
///
/// # Errors
/// [`FrameError::Truncated`] or [`FrameError::LengthMismatch`] when `body` is not exactly `body_len` bytes, then the
/// body's own refusal.
pub fn decode_body(header: &FrameHeader, body: &[u8]) -> Result<Message, FrameError> {
    let n = u32::try_from(body.len()).map_err(|_| FrameError::LengthMismatch)?;
    if n < header.body_len {
        return Err(FrameError::Truncated);
    }
    if n > header.body_len {
        return Err(FrameError::LengthMismatch);
    }
    let msg = Message::decode_body(header.frame_type, body)?;
    // SEAM-15 INV-KEY-12: a frame carrying Material is a SECRET_BODY frame, so the receiver can route it into
    // locked memory; a flag on a frame without material is refused as well, so the two never disagree.
    if header.flags.contains(Flags::SECRET_BODY) != msg.carries_material() {
        return Err(FrameError::SecretFlag);
    }
    Ok(msg)
}

/// Decodes one whole frame held in `bytes` (header and exactly its body).
///
/// # Errors
/// The header's refusal ([`FrameHeader::decode`]), [`FrameError::Truncated`] for fewer than 24 bytes, then
/// [`decode_body`]'s.
pub fn decode_frame(bytes: &[u8], max_body: u32) -> Result<(FrameHeader, Message), FrameError> {
    let (head, body) = bytes
        .split_first_chunk::<HEADER_LEN>()
        .ok_or(FrameError::Truncated)?;
    let header = FrameHeader::decode(head, max_body)?;
    let msg = decode_body(&header, body)?;
    Ok((header, msg))
}
