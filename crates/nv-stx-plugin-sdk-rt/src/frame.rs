//! `nvwk/1` frame header, worker side (SEAM-16 0.3 §3.12.1-§3.12.2; SEAM-08 §3.3 layout).
//!
//! The same rules as the broker's codec (`nv-stx-extension::rpc::frame`); the SDK depends on no internal crate, so
//! the worker keeps its own copy, and both are held to `schemas/rpc/fixtures/ext-worker/frame-header.v1/`.

/// Header length.
pub const HEADER_LEN: usize = 24;
/// `NVWK`.
pub const MAGIC: [u8; 4] = *b"NVWK";
/// Frame version.
pub const FRAME_VERSION: u8 = 1;
/// Hard body cap.
pub const HARD_MAX_BODY: u32 = 1 << 20;
/// Default control body bound before `HELLO_ACK` (§3.12.3 step 5).
pub const DEFAULT_MAX_CONTROL_BODY: u32 = 64 * 1024;
/// `END_STREAM`, defined only on `DATA`.
pub const END_STREAM: u16 = 0x0001;

/// Frame types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// worker → broker
    Hello = 0x01,
    /// broker → worker
    HelloAck = 0x02,
    /// broker → worker, first message
    Launch = 0x03,
    /// broker → worker, new odd stream
    Invoke = 0x10,
    /// worker → broker
    InvokeResult = 0x11,
    /// broker → worker
    InvokeEvent = 0x12,
    /// either
    Data = 0x13,
    /// worker → broker, new even stream
    HostCall = 0x18,
    /// broker → worker
    HostResult = 0x19,
    /// broker → worker
    Cancel = 0x20,
    /// either
    Credit = 0x21,
    /// either
    Ping = 0x30,
    /// either
    Pong = 0x31,
    /// broker → worker
    GoAway = 0x40,
    /// either
    SessionError = 0x41,
}

impl FrameType {
    /// Every type.
    pub const ALL: [FrameType; 15] = [
        FrameType::Hello,
        FrameType::HelloAck,
        FrameType::Launch,
        FrameType::Invoke,
        FrameType::InvokeResult,
        FrameType::InvokeEvent,
        FrameType::Data,
        FrameType::HostCall,
        FrameType::HostResult,
        FrameType::Cancel,
        FrameType::Credit,
        FrameType::Ping,
        FrameType::Pong,
        FrameType::GoAway,
        FrameType::SessionError,
    ];

    /// Decodes a type byte.
    pub fn from_u8(b: u8) -> Option<FrameType> {
        FrameType::ALL.iter().copied().find(|t| *t as u8 == b)
    }

    /// Whether the broker may send this type (SEAM-16 §3.12.2 direction column).
    pub fn broker_may_send(self) -> bool {
        !matches!(
            self,
            FrameType::Hello | FrameType::InvokeResult | FrameType::HostCall
        )
    }

    /// Whether this type travels on stream 0.
    pub fn is_session_frame(self) -> bool {
        matches!(
            self,
            FrameType::Launch
                | FrameType::Hello
                | FrameType::HelloAck
                | FrameType::Ping
                | FrameType::Pong
                | FrameType::GoAway
                | FrameType::SessionError
        )
    }
}

/// A decoded header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// Type.
    pub frame_type: FrameType,
    /// Flags.
    pub flags: u16,
    /// Stream.
    pub stream_id: u64,
    /// Body length.
    pub body_len: u32,
}

/// Why a header was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Fewer than 24 bytes.
    Short,
    /// Not "NVWK".
    BadMagic,
    /// Version ≠ 1.
    VersionUnsupported,
    /// Unknown type.
    UnknownType,
    /// Undefined flag, or `END_STREAM` off `DATA`.
    UndefinedFlags,
    /// Body above the bound.
    BodyTooLarge,
    /// Reserved ≠ 0.
    ReservedNonZero,
}

/// Decodes and validates a header; `max_body` is clamped to [`HARD_MAX_BODY`].
pub fn decode_header(bytes: &[u8], max_body: u32) -> Result<FrameHeader, FrameError> {
    let h: &[u8; HEADER_LEN] = bytes
        .get(..HEADER_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(FrameError::Short)?;
    if h[0..4] != MAGIC {
        return Err(FrameError::BadMagic);
    }
    if h[4] != FRAME_VERSION {
        return Err(FrameError::VersionUnsupported);
    }
    let frame_type = FrameType::from_u8(h[5]).ok_or(FrameError::UnknownType)?;
    let flags = u16::from_be_bytes([h[6], h[7]]);
    if flags & !END_STREAM != 0 || (flags & END_STREAM != 0 && frame_type != FrameType::Data) {
        return Err(FrameError::UndefinedFlags);
    }
    let stream_id = u64::from_be_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
    let body_len = u32::from_be_bytes([h[16], h[17], h[18], h[19]]);
    if body_len > max_body.min(HARD_MAX_BODY) {
        return Err(FrameError::BodyTooLarge);
    }
    if h[20..24] != [0, 0, 0, 0] {
        return Err(FrameError::ReservedNonZero);
    }
    Ok(FrameHeader {
        frame_type,
        flags,
        stream_id,
        body_len,
    })
}

/// Encodes a header.
pub fn encode_header(h: &FrameHeader) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[0..4].copy_from_slice(&MAGIC);
    out[4] = FRAME_VERSION;
    out[5] = h.frame_type as u8;
    out[6..8].copy_from_slice(&h.flags.to_be_bytes());
    out[8..16].copy_from_slice(&h.stream_id.to_be_bytes());
    out[16..20].copy_from_slice(&h.body_len.to_be_bytes());
    out
}
