//! `nvpv/1` frame header codec (SEAM-16 §3.19.5): the `nvwk/1` 24-byte layout with magic `NVPV`.
//!
//! 24 bytes, big-endian: `magic` "NVPV" (4) · `frame_version` = 1 (1) · `frame_type` (1) · `flags` (2) ·
//! `stream_id` (8) · `body_len` (4) · `reserved` = 0 (4). Pure: no I/O and no allocation. Every check runs on the
//! fixed 24 header bytes **before** any body buffer could be allocated.

/// Header length in bytes.
pub const HEADER_LEN: usize = 24;
/// `NVPV` (4E 56 50 56).
pub const MAGIC: [u8; 4] = *b"NVPV";
/// The only frame version of `nvpv/1`.
pub const FRAME_VERSION: u8 = 1;
/// Hard cap on a frame body (as `nvwk/1`, SEAM-16 §3.30 "hard 1 MiB"); no negotiation can exceed it.
pub const HARD_MAX_BODY: u32 = 1 << 20;
/// The cap on a `HELLO` body: before `HELLO_ACK` there is no negotiated `max_body`.
pub const HELLO_MAX: u32 = 64 * 1024;
/// `max_body` the host grants by default (§3.19.5 `HELLO_ACK`).
pub const DEFAULT_MAX_BODY: u32 = 256 * 1024;
/// `END_STREAM`: the sender's half of a stream is closed (§3.19.5 flags).
pub const END_STREAM: u16 = 0x0001;
/// `BODY_FOLLOWS`: the body follows as `DATA` frames (§3.19.5 flags; not used in the 0.17 increment).
pub const BODY_FOLLOWS: u16 = 0x0002;
/// Flag bits `nvpv/1` defines. Any other set bit is a protocol violation (§3.19.5).
pub const DEFINED_FLAGS: u16 = END_STREAM | BODY_FOLLOWS;

/// `nvpv/1` frame types (SEAM-16 §3.19.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// provider → host, the first frame of a session
    Hello = 0x01,
    /// host → provider
    HelloAck = 0x02,
    /// host → provider
    ConfigApply = 0x08,
    /// host → provider, opens a stream
    Dispatch = 0x10,
    /// provider → host, terminal
    DispatchResult = 0x11,
    /// provider → host
    DispatchItem = 0x12,
    /// the sender of a body
    Data = 0x13,
    /// provider → host, opens a stream
    Request = 0x14,
    /// host → provider, terminal
    Response = 0x15,
    /// stream opener → peer
    Cancel = 0x20,
    /// stream receiver → sender
    Credit = 0x21,
    /// host → provider
    Health = 0x30,
    /// provider → host
    HealthResult = 0x31,
    /// host → provider
    Drain = 0x40,
    /// either; the sender closes
    SessionError = 0x41,
    /// host → provider
    Shutdown = 0x42,
}

impl FrameType {
    /// Every frame type §3.19.5 defines.
    pub const ALL: [FrameType; 16] = [
        FrameType::Hello,
        FrameType::HelloAck,
        FrameType::ConfigApply,
        FrameType::Dispatch,
        FrameType::DispatchResult,
        FrameType::DispatchItem,
        FrameType::Data,
        FrameType::Request,
        FrameType::Response,
        FrameType::Cancel,
        FrameType::Credit,
        FrameType::Health,
        FrameType::HealthResult,
        FrameType::Drain,
        FrameType::SessionError,
        FrameType::Shutdown,
    ];

    /// Decodes a frame type byte; `None` for an unknown type.
    pub fn from_u8(b: u8) -> Option<FrameType> {
        FrameType::ALL.iter().copied().find(|t| *t as u8 == b)
    }

    /// Whether the implemented subset carries this frame type: the 0.17 increment, plus `CONFIG_APPLY`, `REQUEST` and
    /// `RESPONSE` since S4.22 S2b-2 (CP-006's `nv-stx.telemetry-export.v1`, the first family with `host_methods`). The
    /// others are known and refused as a protocol violation (staged; §3.19.5).
    pub fn live(self) -> bool {
        matches!(
            self,
            FrameType::Hello
                | FrameType::HelloAck
                | FrameType::ConfigApply
                | FrameType::Dispatch
                | FrameType::DispatchResult
                | FrameType::Request
                | FrameType::Response
                | FrameType::SessionError
                | FrameType::Shutdown
        )
    }
}

/// A decoded header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// Frame type.
    pub frame_type: FrameType,
    /// Flags (only [`DEFINED_FLAGS`] bits may be set).
    pub flags: u16,
    /// Stream; 0 for session frames, odd for host-opened and even for provider-opened streams.
    pub stream_id: u64,
    /// Body length that follows the header.
    pub body_len: u32,
}

/// Why a header was rejected. Each maps to `SESSION_ERROR` (`protocol_violation`) and closing the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Fewer than 24 bytes.
    Short,
    /// Magic is not "NVPV".
    BadMagic,
    /// `frame_version` ≠ 1.
    VersionUnsupported,
    /// Unknown `frame_type`.
    UnknownType,
    /// A flag bit outside [`DEFINED_FLAGS`].
    UndefinedFlags,
    /// `body_len` above the caller's maximum (or the hard cap).
    BodyTooLarge,
    /// `reserved` ≠ 0.
    ReservedNonZero,
}

/// Decodes and validates a header. `max_body` is the caller's limit for this frame (`HELLO_MAX` before the
/// handshake, the negotiated `max_body` after); it is clamped to [`HARD_MAX_BODY`], so no caller can widen the bound.
pub fn decode_header(bytes: &[u8], max_body: u32) -> Result<FrameHeader, FrameError> {
    let h: &[u8; HEADER_LEN] = bytes
        .get(..HEADER_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(FrameError::Short)?;
    // SEAM-16 INV-EXT-05: unknown versions, types and flag bits are rejected, never ignored or stripped.
    if h[0..4] != MAGIC {
        return Err(FrameError::BadMagic);
    }
    if h[4] != FRAME_VERSION {
        return Err(FrameError::VersionUnsupported);
    }
    let frame_type = FrameType::from_u8(h[5]).ok_or(FrameError::UnknownType)?;
    let flags = u16::from_be_bytes([h[6], h[7]]);
    if flags & !DEFINED_FLAGS != 0 {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> [u8; HEADER_LEN] {
        encode_header(&FrameHeader {
            frame_type: FrameType::Dispatch,
            flags: 0,
            stream_id: 1,
            body_len: 512,
        })
    }

    /// The header refusals, each from the 24 header bytes alone (CT-EXT-89).
    #[test]
    fn ct_ext_89_frame_header_rejects() {
        let ok = valid();
        assert!(decode_header(&ok, DEFAULT_MAX_BODY).is_ok());
        assert_eq!(
            decode_header(&ok[..23], DEFAULT_MAX_BODY),
            Err(FrameError::Short)
        );
        let mut b = ok;
        b[0] = b'N';
        b[3] = b'K';
        assert_eq!(
            decode_header(&b, DEFAULT_MAX_BODY),
            Err(FrameError::BadMagic),
            "an nvwk/1 magic"
        );
        let mut b = ok;
        b[4] = 2;
        assert_eq!(
            decode_header(&b, DEFAULT_MAX_BODY),
            Err(FrameError::VersionUnsupported)
        );
        let mut b = ok;
        b[5] = 0x03;
        assert_eq!(
            decode_header(&b, DEFAULT_MAX_BODY),
            Err(FrameError::UnknownType)
        );
        let mut b = ok;
        b[7] = 0x04;
        assert_eq!(
            decode_header(&b, DEFAULT_MAX_BODY),
            Err(FrameError::UndefinedFlags)
        );
        let mut b = ok;
        b[23] = 1;
        assert_eq!(
            decode_header(&b, DEFAULT_MAX_BODY),
            Err(FrameError::ReservedNonZero)
        );
        // a HELLO declaring more than HELLO_MAX is refused from the header, before any body is read
        let big_hello = encode_header(&FrameHeader {
            frame_type: FrameType::Hello,
            flags: 0,
            stream_id: 0,
            body_len: HELLO_MAX + 1,
        });
        assert_eq!(
            decode_header(&big_hello, HELLO_MAX),
            Err(FrameError::BodyTooLarge)
        );
        // no caller can widen the hard cap
        let huge = encode_header(&FrameHeader {
            frame_type: FrameType::Dispatch,
            flags: 0,
            stream_id: 1,
            body_len: HARD_MAX_BODY + 1,
        });
        assert_eq!(
            decode_header(&huge, u32::MAX),
            Err(FrameError::BodyTooLarge)
        );
    }

    #[test]
    fn round_trip_and_staging() {
        for t in FrameType::ALL {
            let h = FrameHeader {
                frame_type: t,
                flags: END_STREAM,
                stream_id: 3,
                body_len: 9,
            };
            assert_eq!(decode_header(&encode_header(&h), DEFAULT_MAX_BODY), Ok(h));
        }
        let live: Vec<u8> = FrameType::ALL
            .iter()
            .filter(|t| t.live())
            .map(|t| *t as u8)
            .collect();
        assert_eq!(live, [0x01, 0x02, 0x08, 0x10, 0x11, 0x14, 0x15, 0x41, 0x42]);
    }
}
