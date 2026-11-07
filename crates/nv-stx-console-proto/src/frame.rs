//! The `nvcc/1` frame header (SEAM-23 §3.9.1), the frame types (§3.9.2) and the pure stream-placement rule.
//!
//! The header is 24 bytes, big-endian: `magic` "NVCC", `frame_version` 1, `frame_type`, `flags` u16, `stream_id`
//! u64, `body_len` u32, `reserved` u32 = 0. [`FrameHeader::decode`] refuses a bad header before the caller allocates
//! any body (INV-CON-41). Session state (stream existence, strictly increasing IDs, windows) belongs to the channel
//! engine; [`check_stream`] is only the stateless part of the §3.9.2 Direction and Stream columns.

use core::fmt;

/// The four magic bytes "NVCC" (`4E 56 43 43`).
pub const MAGIC: [u8; 4] = *b"NVCC";
/// The only frame version this crate speaks.
pub const FRAME_VERSION: u8 = 1;
/// The header length in bytes.
pub const HEADER_LEN: usize = 24;
/// The default negotiated `max_frame_body` (§3.14.6).
pub const DEFAULT_MAX_FRAME_BODY: u32 = 256 * 1024;
/// The hard cap on `max_frame_body`, whatever was negotiated (§3.9.1, §3.14.6).
pub const HARD_MAX_FRAME_BODY: u32 = 1024 * 1024;

/// `END_STREAM`: the sender half-closed the stream.
pub const FLAG_END_STREAM: u16 = 0x0001;
/// `BODY_FOLLOWS`: `DATA` frames follow a `REQUEST` or `RESPONSE`.
pub const FLAG_BODY_FOLLOWS: u16 = 0x0002;
/// Every defined flag bit; all others are reserved.
pub const DEFINED_FLAGS: u16 = FLAG_END_STREAM | FLAG_BODY_FOLLOWS;

/// A §3.9.2 frame type (`schemas/rpc/console/v1/frame-types.toml`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// Card to console, stream 0: CBOR `hello` (§3.10.1).
    Hello = 0x01,
    /// Console to card, stream 0: CBOR `hello-ack` (§3.10.2).
    HelloAck = 0x02,
    /// Either side, opens a new stream: CBOR `channel-request`.
    Request = 0x10,
    /// Either side, existing stream: CBOR `channel-response`.
    Response = 0x11,
    /// Either side, existing stream: raw body bytes.
    Data = 0x12,
    /// Card to console, stream 0: CBOR `card-event`.
    Event = 0x13,
    /// The request sender, existing stream.
    Cancel = 0x20,
    /// Either side, an existing stream or stream 0.
    WindowUpdate = 0x21,
    /// Either side, stream 0.
    Ping = 0x30,
    /// Either side, stream 0.
    Pong = 0x31,
    /// Either side, stream 0.
    GoAway = 0x40,
    /// Either side, stream 0; the sender closes.
    SessionError = 0x41,
}

/// Who may send a frame type (the §3.9.2 Direction column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Only the card.
    CardToConsole,
    /// Only the console.
    ConsoleToCard,
    /// Either side.
    Either,
    /// The side that opened the stream (the request sender).
    RequestSender,
}

/// Which stream a frame type may use (the §3.9.2 Stream column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// Stream 0 only.
    Session,
    /// A non-zero stream the sender opens with its own parity.
    New,
    /// A non-zero stream.
    Existing,
    /// A non-zero stream or stream 0.
    ExistingOrSession,
}

impl FrameType {
    /// Every frame type, in code order.
    pub const ALL: [FrameType; 12] = [
        FrameType::Hello,
        FrameType::HelloAck,
        FrameType::Request,
        FrameType::Response,
        FrameType::Data,
        FrameType::Event,
        FrameType::Cancel,
        FrameType::WindowUpdate,
        FrameType::Ping,
        FrameType::Pong,
        FrameType::GoAway,
        FrameType::SessionError,
    ];

    /// The wire code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The §3.9.2 name.
    pub const fn name(self) -> &'static str {
        match self {
            FrameType::Hello => "HELLO",
            FrameType::HelloAck => "HELLO_ACK",
            FrameType::Request => "REQUEST",
            FrameType::Response => "RESPONSE",
            FrameType::Data => "DATA",
            FrameType::Event => "EVENT",
            FrameType::Cancel => "CANCEL",
            FrameType::WindowUpdate => "WINDOW_UPDATE",
            FrameType::Ping => "PING",
            FrameType::Pong => "PONG",
            FrameType::GoAway => "GOAWAY",
            FrameType::SessionError => "SESSION_ERROR",
        }
    }

    /// The §3.9.2 Direction column.
    pub const fn direction(self) -> Direction {
        match self {
            FrameType::Hello | FrameType::Event => Direction::CardToConsole,
            FrameType::HelloAck => Direction::ConsoleToCard,
            FrameType::Cancel => Direction::RequestSender,
            _ => Direction::Either,
        }
    }

    /// The §3.9.2 Stream column.
    pub const fn placement(self) -> Placement {
        match self {
            FrameType::Request => Placement::New,
            FrameType::Response | FrameType::Data | FrameType::Cancel => Placement::Existing,
            FrameType::WindowUpdate => Placement::ExistingOrSession,
            _ => Placement::Session,
        }
    }
}

impl TryFrom<u8> for FrameType {
    type Error = FrameError;

    fn try_from(code: u8) -> Result<Self, FrameError> {
        FrameType::ALL
            .into_iter()
            .find(|t| t.code() == code)
            .ok_or(FrameError::UnknownType(code))
    }
}

/// Why a header is refused (§3.9.1). The checks run in field order, so a header with two faults gets the first.
/// No variant carries body bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// `magic` is not "NVCC": close without reply.
    BadMagic,
    /// `frame_version` is not 1: `SESSION_ERROR(CON_PROTOCOL_VERSION)`, then close.
    BadVersion(u8),
    /// An unknown `frame_type`: `SESSION_ERROR(ERR_MALFORMED_MESSAGE)`, then close.
    UnknownType(u8),
    /// A flag bit outside [`DEFINED_FLAGS`]: protocol violation.
    UndefinedFlags(u16),
    /// `reserved` is not zero: protocol violation.
    NonZeroReserved(u32),
    /// `body_len` exceeds the negotiated limit or the hard cap.
    BodyTooLarge {
        /// The header's `body_len`.
        body_len: u32,
        /// The limit applied: `min(max_body, HARD_MAX_FRAME_BODY)`.
        limit: u32,
    },
}

impl FrameError {
    /// The class name the golden vectors use.
    pub fn class(&self) -> &'static str {
        match self {
            FrameError::BadMagic => "BadMagic",
            FrameError::BadVersion(_) => "BadVersion",
            FrameError::UnknownType(_) => "UnknownType",
            FrameError::UndefinedFlags(_) => "UndefinedFlags",
            FrameError::NonZeroReserved(_) => "NonZeroReserved",
            FrameError::BodyTooLarge { .. } => "BodyTooLarge",
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::BadMagic => write!(f, "nvcc/1 header: bad magic"),
            FrameError::BadVersion(v) => write!(f, "nvcc/1 header: frame_version {v}"),
            FrameError::UnknownType(t) => write!(f, "nvcc/1 header: unknown frame_type {t:#04x}"),
            FrameError::UndefinedFlags(fl) => write!(f, "nvcc/1 header: undefined flags {fl:#06x}"),
            FrameError::NonZeroReserved(_) => write!(f, "nvcc/1 header: reserved is not zero"),
            FrameError::BodyTooLarge { body_len, limit } => {
                write!(f, "nvcc/1 header: body_len {body_len} above {limit}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// A decoded, valid header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// The frame type.
    pub frame_type: FrameType,
    /// The flags; only [`DEFINED_FLAGS`] bits.
    pub flags: u16,
    /// The stream (0 = session).
    pub stream_id: u64,
    /// The body length that follows the header.
    pub body_len: u32,
}

fn be<const N: usize>(b: &[u8; HEADER_LEN], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(src) = b.get(at..at.saturating_add(N)) {
        out.copy_from_slice(src);
    }
    out
}

impl FrameHeader {
    /// Decode a header, refusing it before any body allocation.
    ///
    /// `max_body` is the negotiated `max_frame_body`; a value above [`HARD_MAX_FRAME_BODY`] is treated as the cap.
    ///
    /// # Errors
    /// The [`FrameError`] of the first field, in header order, that breaks a §3.9.1 rule.
    // SEAM-23 INV-CON-41: magic, version, type, flags, reserved and body_len are checked before any body allocation.
    pub fn decode(b: &[u8; HEADER_LEN], max_body: u32) -> Result<Self, FrameError> {
        if be::<4>(b, 0) != MAGIC {
            return Err(FrameError::BadMagic);
        }
        let [version] = be::<1>(b, 4);
        if version != FRAME_VERSION {
            return Err(FrameError::BadVersion(version));
        }
        let [code] = be::<1>(b, 5);
        let frame_type = FrameType::try_from(code)?;
        let flags = u16::from_be_bytes(be(b, 6));
        if flags & !DEFINED_FLAGS != 0 {
            return Err(FrameError::UndefinedFlags(flags));
        }
        let stream_id = u64::from_be_bytes(be(b, 8));
        let body_len = u32::from_be_bytes(be(b, 16));
        let reserved = u32::from_be_bytes(be(b, 20));
        if reserved != 0 {
            return Err(FrameError::NonZeroReserved(reserved));
        }
        let limit = max_body.min(HARD_MAX_FRAME_BODY);
        if body_len > limit {
            return Err(FrameError::BodyTooLarge { body_len, limit });
        }
        Ok(FrameHeader {
            frame_type,
            flags,
            stream_id,
            body_len,
        })
    }

    /// Encode the header; `reserved` is written as zero.
    pub fn encode(&self, out: &mut [u8; HEADER_LEN]) {
        let mut parts = [0u8; HEADER_LEN];
        let mut at = 0usize;
        for chunk in [
            &MAGIC[..],
            &[FRAME_VERSION, self.frame_type.code()][..],
            &self.flags.to_be_bytes()[..],
            &self.stream_id.to_be_bytes()[..],
            &self.body_len.to_be_bytes()[..],
            &0u32.to_be_bytes()[..],
        ] {
            let end = at.saturating_add(chunk.len());
            if let Some(dst) = parts.get_mut(at..end) {
                dst.copy_from_slice(chunk);
            }
            at = end;
        }
        *out = parts;
    }

    /// The encoded header.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        self.encode(&mut out);
        out
    }

    /// Whether `END_STREAM` is set.
    pub const fn end_stream(&self) -> bool {
        self.flags & FLAG_END_STREAM != 0
    }

    /// Whether `BODY_FOLLOWS` is set.
    pub const fn body_follows(&self) -> bool {
        self.flags & FLAG_BODY_FOLLOWS != 0
    }
}

/// A side of the channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The console; its streams are odd.
    Console,
    /// The card; its streams are even and non-zero.
    Card,
}

/// The side that opens `stream_id`: odd = console, even = card, `None` for stream 0 (the session).
pub const fn stream_opener(stream_id: u64) -> Option<Side> {
    if stream_id == 0 {
        None
    } else if stream_id & 1 == 1 {
        Some(Side::Console)
    } else {
        Some(Side::Card)
    }
}

/// Why a frame may not travel on a stream from a sender (the stateless §3.9.2 rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// The frame type comes only from the other side.
    WrongDirection,
    /// The frame type travels only on stream 0.
    SessionStreamOnly,
    /// The frame type needs a non-zero stream.
    StreamRequired,
    /// A `REQUEST` opens, and a `CANCEL` names, a stream of the sender's own parity.
    WrongParity,
}

impl StreamError {
    /// The class name the golden vectors use.
    pub fn class(&self) -> &'static str {
        match self {
            StreamError::WrongDirection => "WrongDirection",
            StreamError::SessionStreamOnly => "SessionStreamOnly",
            StreamError::StreamRequired => "StreamRequired",
            StreamError::WrongParity => "WrongParity",
        }
    }
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nvcc/1 stream rule: {}", self.class())
    }
}

impl std::error::Error for StreamError {}

/// Check that `sender` may send `frame_type` on `stream_id`: direction first, then stream 0 versus non-zero, then the
/// parity of a stream the sender opens or cancels. Whether the stream exists and whether its ID increases are
/// session state, checked by the engine.
///
/// # Errors
/// The first [`StreamError`] in that order.
pub fn check_stream(
    frame_type: FrameType,
    stream_id: u64,
    sender: Side,
) -> Result<(), StreamError> {
    match (frame_type.direction(), sender) {
        (Direction::CardToConsole, Side::Console) | (Direction::ConsoleToCard, Side::Card) => {
            return Err(StreamError::WrongDirection);
        }
        _ => {}
    }
    let opener = stream_opener(stream_id);
    match (frame_type.placement(), opener) {
        (Placement::Session, Some(_)) => Err(StreamError::SessionStreamOnly),
        (Placement::Session, None) | (Placement::ExistingOrSession, _) => Ok(()),
        (Placement::New | Placement::Existing, None) => Err(StreamError::StreamRequired),
        (Placement::Existing, Some(_)) if frame_type.direction() != Direction::RequestSender => {
            Ok(())
        }
        // a REQUEST opens, and a CANCEL comes from the opener of, a stream of the sender's parity
        (Placement::New | Placement::Existing, Some(side)) if side == sender => Ok(()),
        (Placement::New | Placement::Existing, Some(_)) => Err(StreamError::WrongParity),
    }
}
