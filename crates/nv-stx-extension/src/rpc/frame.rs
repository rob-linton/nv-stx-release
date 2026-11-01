//! `nvwk/1` frame header codec (SEAM-16 §3.12.1-§3.12.2; header layout of SEAM-08 §3.3).
//!
//! 24 bytes, big-endian: `magic` "NVWK" (4) · `frame_version` = 1 (1) · `frame_type` (1) · `flags` (2) ·
//! `stream_id` (8) · `body_len` (4) · `reserved` = 0 (4). Pure: no I/O and no allocation. Every check runs on the
//! fixed 24 header bytes **before** any body buffer could be allocated.

/// Header length in bytes.
pub const HEADER_LEN: usize = 24;
/// `NVWK`.
pub const MAGIC: [u8; 4] = *b"NVWK";
/// The only frame version of `nvwk/1`.
pub const FRAME_VERSION: u8 = 1;
/// Hard cap on a frame body (SEAM-16 §3.30 "hard 1 MiB").
pub const HARD_MAX_BODY: u32 = 1 << 20;
/// `END_STREAM`: the last `DATA` frame of a stream (SEAM-16 0.3 §3.12.2). Defined only on `DATA`.
pub const END_STREAM: u16 = 0x0001;
/// Flag bits `nvwk/1` defines. Any other set bit, and `END_STREAM` on a frame other than `DATA`, is a protocol
/// violation (SEAM-08 §3.3 rule "undefined bits set: PROTOCOL_VIOLATION").
pub const DEFINED_FLAGS: u16 = END_STREAM;

/// `nvwk/1` frame types (SEAM-16 §3.12.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// worker → broker
    Hello = 0x01,
    /// broker → worker
    HelloAck = 0x02,
    /// broker → worker, the first message, written by the supervisor before exec (carries the spawn nonce)
    Launch = 0x03,
    /// broker → worker, opens a stream
    Invoke = 0x10,
    /// worker → broker, terminal
    InvokeResult = 0x11,
    /// broker → worker
    InvokeEvent = 0x12,
    /// either direction, raw bytes
    Data = 0x13,
    /// worker → broker, opens a stream
    HostCall = 0x18,
    /// broker → worker, terminal
    HostResult = 0x19,
    /// broker → worker
    Cancel = 0x20,
    /// either direction
    Credit = 0x21,
    /// either direction
    Ping = 0x30,
    /// either direction
    Pong = 0x31,
    /// broker → worker
    GoAway = 0x40,
    /// either direction; sender closes
    SessionError = 0x41,
}

impl FrameType {
    /// Every frame type.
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

    /// Decodes a frame type byte; `None` for an unknown type.
    pub fn from_u8(b: u8) -> Option<FrameType> {
        FrameType::ALL.iter().copied().find(|t| *t as u8 == b)
    }
}

/// A decoded header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// Frame type.
    pub frame_type: FrameType,
    /// Flags (only [`DEFINED_FLAGS`] bits may be set).
    pub flags: u16,
    /// Stream; 0 for session frames.
    pub stream_id: u64,
    /// Body length that follows the header.
    pub body_len: u32,
}

/// Why a header was rejected. Each maps to `SESSION_ERROR` and closing the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Fewer than 24 bytes.
    Short,
    /// Magic is not "NVWK": close without reply.
    BadMagic,
    /// `frame_version` ≠ 1.
    VersionUnsupported,
    /// Unknown `frame_type`.
    UnknownType,
    /// A flag bit outside [`DEFINED_FLAGS`].
    UndefinedFlags,
    /// `body_len` above the negotiated maximum (or the hard cap).
    BodyTooLarge,
    /// `reserved` ≠ 0.
    ReservedNonZero,
}

/// Decodes and validates a header. `max_body` is the negotiated limit; it is clamped to [`HARD_MAX_BODY`] here, so
/// no caller can widen the bound.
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
    if flags & !DEFINED_FLAGS != 0 || (flags & END_STREAM != 0 && frame_type != FrameType::Data) {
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
            frame_type: FrameType::Invoke,
            flags: 0,
            stream_id: 7,
            body_len: 512,
        })
    }

    #[test]
    fn ct_ext_19_frame_header_rejects() {
        let ok = valid();
        assert!(decode_header(&ok, 65_536).is_ok());
        assert_eq!(decode_header(&ok[..23], 65_536), Err(FrameError::Short));
        let mut b = ok;
        b[0] = b'X';
        assert_eq!(decode_header(&b, 65_536), Err(FrameError::BadMagic));
        let mut b = ok;
        b[4] = 2;
        assert_eq!(
            decode_header(&b, 65_536),
            Err(FrameError::VersionUnsupported)
        );
        let mut b = ok;
        b[5] = 0x05;
        assert_eq!(decode_header(&b, 65_536), Err(FrameError::UnknownType));
        let mut b = ok;
        b[7] = 0x01;
        assert_eq!(
            decode_header(&b, 65_536),
            Err(FrameError::UndefinedFlags),
            "END_STREAM on INVOKE"
        );
        let mut b = ok;
        b[7] = 0x02;
        assert_eq!(decode_header(&b, 65_536), Err(FrameError::UndefinedFlags));
        // positive pair: END_STREAM on DATA is accepted
        let mut b = ok;
        b[5] = FrameType::Data as u8;
        b[7] = 0x01;
        assert_eq!(decode_header(&b, 65_536).map(|h| h.flags), Ok(END_STREAM));
        let mut b = ok;
        b[5] = FrameType::Data as u8;
        b[7] = 0x03;
        assert_eq!(decode_header(&b, 65_536), Err(FrameError::UndefinedFlags));
        let mut b = ok;
        b[23] = 1;
        assert_eq!(decode_header(&b, 65_536), Err(FrameError::ReservedNonZero));
        assert_eq!(decode_header(&ok, 511), Err(FrameError::BodyTooLarge));
    }

    #[test]
    fn ct_ext_19_hard_cap_cannot_be_widened() {
        let at_cap = encode_header(&FrameHeader {
            frame_type: FrameType::Data,
            flags: 0,
            stream_id: 3,
            body_len: HARD_MAX_BODY,
        });
        assert!(decode_header(&at_cap, u32::MAX).is_ok());
        let over = encode_header(&FrameHeader {
            frame_type: FrameType::Data,
            flags: 0,
            stream_id: 3,
            body_len: HARD_MAX_BODY + 1,
        });
        assert_eq!(
            decode_header(&over, u32::MAX),
            Err(FrameError::BodyTooLarge)
        );
    }

    #[test]
    fn ct_ext_19_byte_flip_sweep_never_panics_and_round_trips() {
        let ok = valid();
        for i in 0..HEADER_LEN {
            for bit in 0..8 {
                let mut b = ok;
                b[i] ^= 1 << bit;
                if let Ok(h) = decode_header(&b, HARD_MAX_BODY) {
                    assert_eq!(encode_header(&h), b, "byte {i} bit {bit}");
                }
            }
        }
        for t in FrameType::ALL {
            let h = FrameHeader {
                frame_type: t,
                flags: 0,
                stream_id: u64::MAX,
                body_len: 0,
            };
            assert_eq!(decode_header(&encode_header(&h), 0), Ok(h));
        }
    }
}
