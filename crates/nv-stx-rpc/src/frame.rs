//! The `nvrpc/1` frame header and the two frame decoders (SEAM-08 §3.3).
//!
//! Every message on C1-C4 is one frame: a 24-byte big-endian header and a protobuf body of `body_len` bytes. Over
//! Unix-domain `SOCK_SEQPACKET` one datagram is exactly one frame ([`decode_datagram`]); over TLS frames are cut from
//! the byte stream by `body_len` ([`StreamDecoder`]). Both decoders validate the header before they accept a single
//! body byte, and neither allocates per frame.
//!
//! Header checks run in offset order and stop at the first failure: magic, version, type, flags, stream class,
//! `body_len`, reserved. A failed check is always session-fatal; [`FrameError::disposition`] says whether the session
//! closes silently or after a `SESSION_ERROR`.

use crate::status::RpcStatus;

/// `NVRP`.
pub const MAGIC: [u8; 4] = *b"NVRP";
/// `frame_version`.
pub const FRAME_VERSION: u8 = 1;
/// Header length in bytes.
pub const HEADER_LEN: usize = 24;
/// `max_frame_body` before HELLO agrees another value.
pub const DEFAULT_MAX_FRAME_BODY: u32 = 64 * 1024;
/// No session may agree a larger body.
pub const HARD_MAX_FRAME_BODY: u32 = 1024 * 1024;
/// The sender's half of the stream is closed.
pub const END_STREAM: u16 = 0x0001;
/// The body carries a small payload inline; defined only with feature `inline.small-payload` (OD-RPC-04).
pub const INLINE_PAYLOAD: u16 = 0x0002;

/// Frame types (§3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    /// `HELLO`, stream 0.
    Hello = 0x01,
    /// `HELLO_ACK`, stream 0.
    HelloAck = 0x02,
    /// `HELLO_FINISH`, stream 0: the initiator's channel-binding proof (0.9, §3.6 rule 15).
    HelloFinish = 0x03,
    /// `REQUEST`, opens a stream.
    Request = 0x10,
    /// `RESPONSE`, existing stream.
    Response = 0x11,
    /// `EVENT`, existing stream.
    Event = 0x12,
    /// `CANCEL`, existing stream.
    Cancel = 0x20,
    /// `STREAM_CREDIT`, existing stream or 0.
    StreamCredit = 0x21,
    /// `PING`, stream 0.
    Ping = 0x30,
    /// `PONG`, stream 0.
    Pong = 0x31,
    /// `GOAWAY`, stream 0.
    GoAway = 0x40,
    /// `SESSION_ERROR`, stream 0; the sender then closes.
    SessionError = 0x41,
}

/// Which stream IDs a frame type may carry (the §3.3 Stream column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamClass {
    /// Stream 0 only.
    Session,
    /// A non-zero stream only.
    Stream,
    /// Either.
    Either,
}

impl StreamClass {
    /// Whether `stream_id` fits this class.
    pub fn admits(self, stream_id: u64) -> bool {
        match self {
            StreamClass::Session => stream_id == 0,
            StreamClass::Stream => stream_id != 0,
            StreamClass::Either => true,
        }
    }
}

impl FrameType {
    /// Every frame type.
    pub const ALL: [FrameType; 12] = [
        FrameType::Hello,
        FrameType::HelloAck,
        FrameType::HelloFinish,
        FrameType::Request,
        FrameType::Response,
        FrameType::Event,
        FrameType::Cancel,
        FrameType::StreamCredit,
        FrameType::Ping,
        FrameType::Pong,
        FrameType::GoAway,
        FrameType::SessionError,
    ];

    /// Decodes a type byte; an unknown byte is `None`.
    pub fn from_u8(b: u8) -> Option<FrameType> {
        FrameType::ALL.iter().copied().find(|t| *t as u8 == b)
    }

    /// The streams this type travels on.
    pub fn stream_class(self) -> StreamClass {
        match self {
            FrameType::Hello
            | FrameType::HelloAck
            | FrameType::HelloFinish
            | FrameType::Ping
            | FrameType::Pong
            | FrameType::GoAway
            | FrameType::SessionError => StreamClass::Session,
            FrameType::Request | FrameType::Response | FrameType::Event | FrameType::Cancel => {
                StreamClass::Stream
            }
            FrameType::StreamCredit => StreamClass::Either,
        }
    }
}

/// What the receiver has agreed, which decides header validity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeLimits {
    /// The session's `max_frame_body`; values above [`HARD_MAX_FRAME_BODY`] act as the hard cap.
    pub max_body: u32,
    /// Whether feature `inline.small-payload` is enabled, which defines [`INLINE_PAYLOAD`].
    pub inline_payload: bool,
}

impl DecodeLimits {
    /// The limits before HELLO completes: the default body bound, no optional feature.
    pub const PRE_HELLO: DecodeLimits = DecodeLimits {
        max_body: DEFAULT_MAX_FRAME_BODY,
        inline_payload: false,
    };

    /// The effective body bound.
    pub fn body_bound(self) -> u32 {
        self.max_body.min(HARD_MAX_FRAME_BODY)
    }

    fn allowed_flags(self) -> u16 {
        if self.inline_payload {
            END_STREAM | INLINE_PAYLOAD
        } else {
            END_STREAM
        }
    }
}

impl Default for DecodeLimits {
    fn default() -> DecodeLimits {
        DecodeLimits::PRE_HELLO
    }
}

/// The agreed `max_frame_body`: the minimum of both offers (§3.6), never above the hard cap.
pub fn agree_max_frame_body(ours: u32, theirs: u32) -> u32 {
    ours.min(theirs).min(HARD_MAX_FRAME_BODY)
}

/// Why a frame was refused. Every refusal ends the session ([`FrameError::disposition`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// A datagram shorter than the header.
    Short,
    /// Not `NVRP`.
    BadMagic,
    /// `frame_version` ≠ 1.
    VersionUnsupported,
    /// An unknown `frame_type`.
    UnknownType,
    /// A flag bit that is undefined, or `INLINE_PAYLOAD` without its feature.
    UndefinedFlags,
    /// A session frame on a stream, or a stream frame on stream 0.
    WrongStream,
    /// `body_len` above the agreed bound.
    BodyTooLarge,
    /// `reserved` ≠ 0.
    ReservedNonZero,
    /// A datagram with fewer body bytes than `body_len`.
    Truncated,
    /// A datagram with more bytes than one frame.
    TrailingBytes,
    /// [`StreamDecoder::commit`] was told of more bytes than [`StreamDecoder::spare`] offered.
    CommitOverrun,
}

/// What the receiver does after a [`FrameError`] (the §3.3 Rule column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// Close without a reply: the peer does not speak `nvrpc/1`.
    CloseSilently,
    /// Send `SESSION_ERROR` with this status, then close.
    SessionError(RpcStatus),
}

impl FrameError {
    /// The session's reaction.
    pub fn disposition(self) -> Disposition {
        match self {
            FrameError::BadMagic => Disposition::CloseSilently,
            FrameError::VersionUnsupported => {
                Disposition::SessionError(RpcStatus::VersionUnsupported)
            }
            FrameError::Short
            | FrameError::UnknownType
            | FrameError::UndefinedFlags
            | FrameError::WrongStream
            | FrameError::BodyTooLarge
            | FrameError::ReservedNonZero
            | FrameError::Truncated
            | FrameError::TrailingBytes => Disposition::SessionError(RpcStatus::ProtocolViolation),
            // Our own driver's fault, not the peer's: never blame the peer for it.
            FrameError::CommitOverrun => Disposition::SessionError(RpcStatus::Internal),
        }
    }

    /// A stable short name (used by the golden fixtures).
    pub fn name(self) -> &'static str {
        match self {
            FrameError::Short => "Short",
            FrameError::BadMagic => "BadMagic",
            FrameError::VersionUnsupported => "VersionUnsupported",
            FrameError::UnknownType => "UnknownType",
            FrameError::UndefinedFlags => "UndefinedFlags",
            FrameError::WrongStream => "WrongStream",
            FrameError::BodyTooLarge => "BodyTooLarge",
            FrameError::ReservedNonZero => "ReservedNonZero",
            FrameError::Truncated => "Truncated",
            FrameError::TrailingBytes => "TrailingBytes",
            FrameError::CommitOverrun => "CommitOverrun",
        }
    }
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "nvrpc/1 frame refused: {}", self.name())
    }
}

impl std::error::Error for FrameError {}

/// A validated frame header. Fields are private so that every header a writer encodes is one its peer accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    frame_type: FrameType,
    flags: u16,
    stream_id: u64,
    body_len: u32,
}

impl FrameHeader {
    /// Builds a header for sending, under the same rules [`FrameHeader::decode`] applies with `limits`.
    pub fn new(
        frame_type: FrameType,
        flags: u16,
        stream_id: u64,
        body_len: u32,
        limits: DecodeLimits,
    ) -> Result<FrameHeader, FrameError> {
        let h = FrameHeader {
            frame_type,
            flags,
            stream_id,
            body_len,
        };
        h.check(limits)?;
        Ok(h)
    }

    // The checks after the type byte, in offset order.
    fn check(&self, limits: DecodeLimits) -> Result<(), FrameError> {
        if self.flags & !limits.allowed_flags() != 0 {
            return Err(FrameError::UndefinedFlags);
        }
        // SEAM-08 INV-RPC-28: a flag outside its scope is refused from the header alone (0.2 §3.3): END_STREAM is
        // defined on stream frames only (a session frame, or STREAM_CREDIT on stream 0, has no stream half to close),
        // and INLINE_PAYLOAD on REQUEST and RESPONSE only.
        if self.flags & END_STREAM != 0
            && (self.frame_type.stream_class() == StreamClass::Session || self.stream_id == 0)
        {
            return Err(FrameError::UndefinedFlags);
        }
        if self.flags & INLINE_PAYLOAD != 0
            && !matches!(self.frame_type, FrameType::Request | FrameType::Response)
        {
            return Err(FrameError::UndefinedFlags);
        }
        if !self.frame_type.stream_class().admits(self.stream_id) {
            return Err(FrameError::WrongStream);
        }
        // SEAM-08 INV-RPC-28: an oversize body is refused from the header alone, before any allocation.
        if self.body_len > limits.body_bound() {
            return Err(FrameError::BodyTooLarge);
        }
        Ok(())
    }

    /// Decodes and validates a received header. Nothing of the body is read or allocated here.
    pub fn decode(b: &[u8; HEADER_LEN], limits: DecodeLimits) -> Result<FrameHeader, FrameError> {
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
            return Err(FrameError::VersionUnsupported);
        }
        // SEAM-08 INV-RPC-28: unknown frame types are refused.
        let frame_type = FrameType::from_u8(ty).ok_or(FrameError::UnknownType)?;
        let h = FrameHeader {
            frame_type,
            flags: u16::from_be_bytes([f0, f1]),
            stream_id: u64::from_be_bytes([s0, s1, s2, s3, s4, s5, s6, s7]),
            body_len: u32::from_be_bytes([l0, l1, l2, l3]),
        };
        h.check(limits)?;
        // SEAM-08 INV-RPC-28: non-zero reserved bits are refused.
        if [r0, r1, r2, r3] != [0; 4] {
            return Err(FrameError::ReservedNonZero);
        }
        Ok(h)
    }

    /// The 24 header bytes.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let [f0, f1] = self.flags.to_be_bytes();
        let [s0, s1, s2, s3, s4, s5, s6, s7] = self.stream_id.to_be_bytes();
        let [l0, l1, l2, l3] = self.body_len.to_be_bytes();
        let [m0, m1, m2, m3] = MAGIC;
        [
            m0,
            m1,
            m2,
            m3,
            FRAME_VERSION,
            self.frame_type as u8,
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

    /// The frame type.
    pub fn frame_type(&self) -> FrameType {
        self.frame_type
    }

    /// The flag bits.
    pub fn flags(&self) -> u16 {
        self.flags
    }

    /// Whether `END_STREAM` is set.
    pub fn end_stream(&self) -> bool {
        self.flags & END_STREAM != 0
    }

    /// The stream (0 for session frames).
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }

    /// The body length.
    pub fn body_len(&self) -> u32 {
        self.body_len
    }

    // A validated `body_len` is at most 1 MiB, so it fits `usize` on every supported target.
    fn body_usize(&self) -> usize {
        usize::try_from(self.body_len).unwrap_or(usize::MAX)
    }
}

/// Decodes one `SOCK_SEQPACKET` datagram, which must be exactly one frame. The body is a slice of `datagram`.
///
/// The caller must receive into a buffer at least one byte longer than `HEADER_LEN + max_body` (or check `MSG_TRUNC`):
/// a datagram the kernel truncated to the buffer would otherwise hide its trailing bytes.
pub fn decode_datagram(
    datagram: &[u8],
    limits: DecodeLimits,
) -> Result<(FrameHeader, &[u8]), FrameError> {
    let (head, body) = datagram
        .split_first_chunk::<HEADER_LEN>()
        .ok_or(FrameError::Short)?;
    let h = FrameHeader::decode(head, limits)?;
    match body.len().cmp(&h.body_usize()) {
        core::cmp::Ordering::Less => Err(FrameError::Truncated),
        core::cmp::Ordering::Greater => Err(FrameError::TrailingBytes),
        core::cmp::Ordering::Equal => Ok((h, body)),
    }
}

/// Why [`StreamDecoder::set_limits`] refused new limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitsRefused {
    /// Part of a frame is buffered; limits change only between frames.
    MidFrame,
    /// The decoder already refused a frame; the session is closing.
    Failed(FrameError),
}

/// Cuts frames from a TLS byte stream with one buffer, allocated at construction and never per frame.
///
/// Either let the transport read into [`spare`](Self::spare) and report the count with [`commit`](Self::commit), or
/// hand over plaintext chunks with [`feed`](Self::feed). [`spare`](Self::spare) is exactly what the current frame still
/// lacks, so a read never crosses a frame boundary, and until the header has been decoded and validated it offers
/// only header bytes: no body byte is accepted for a header that is refused. A refusal is sticky.
#[derive(Debug)]
pub struct StreamDecoder {
    buf: Vec<u8>,
    filled: usize,
    header: Option<FrameHeader>,
    limits: DecodeLimits,
    failed: Option<FrameError>,
}

impl StreamDecoder {
    /// A decoder for `limits` (normally [`DecodeLimits::PRE_HELLO`]).
    pub fn new(limits: DecodeLimits) -> StreamDecoder {
        StreamDecoder {
            buf: vec![0; Self::size_for(limits)],
            filled: 0,
            header: None,
            limits,
            failed: None,
        }
    }

    fn size_for(limits: DecodeLimits) -> usize {
        HEADER_LEN.saturating_add(usize::try_from(limits.body_bound()).unwrap_or(usize::MAX))
    }

    // End of the current frame in `buf`.
    fn target(&self) -> usize {
        match self.header {
            None => HEADER_LEN,
            Some(h) => HEADER_LEN.saturating_add(h.body_usize()),
        }
    }

    /// The bytes the current frame still lacks; empty once the frame is complete or after a refusal.
    pub fn spare(&mut self) -> &mut [u8] {
        if self.failed.is_some() {
            return &mut [];
        }
        let end = self.target();
        match self.buf.get_mut(self.filled..end) {
            Some(s) => s,
            None => &mut [],
        }
    }

    /// Records that `n` bytes were written to the front of [`spare`](Self::spare). The header is validated the moment
    /// its 24th byte arrives.
    pub fn commit(&mut self, n: usize) -> Result<(), FrameError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let room = self.target().saturating_sub(self.filled);
        if n > room {
            return Err(self.fail(FrameError::CommitOverrun));
        }
        self.filled = self.filled.saturating_add(n);
        if self.header.is_none() && self.filled == HEADER_LEN {
            let head = self
                .buf
                .first_chunk::<HEADER_LEN>()
                .ok_or(FrameError::Short);
            match head.and_then(|h| FrameHeader::decode(h, self.limits)) {
                Ok(h) => self.header = Some(h),
                Err(e) => return Err(self.fail(e)),
            }
        }
        Ok(())
    }

    /// Copies from `input` up to the end of the current frame and returns how many bytes it took. Call
    /// [`frame`](Self::frame) and [`consume`](Self::consume), then feed the rest.
    pub fn feed(&mut self, input: &[u8]) -> Result<usize, FrameError> {
        let mut used = 0usize;
        loop {
            let rest = input.get(used..).unwrap_or_default();
            let spare = self.spare();
            let n = spare.len().min(rest.len());
            if n == 0 {
                break;
            }
            if let (Some(dst), Some(src)) = (spare.get_mut(..n), rest.get(..n)) {
                dst.copy_from_slice(src);
            }
            self.commit(n)?;
            used = used.saturating_add(n);
        }
        match self.failed {
            Some(e) => Err(e),
            None => Ok(used),
        }
    }

    /// The complete current frame, if there is one.
    pub fn frame(&self) -> Option<(FrameHeader, &[u8])> {
        let h = self.header?;
        if self.failed.is_some() || self.filled != self.target() {
            return None;
        }
        let body = self.buf.get(HEADER_LEN..self.filled)?;
        Some((h, body))
    }

    /// Drops the complete current frame so the next one can start; `false` (and nothing changes) if the frame is not
    /// complete.
    pub fn consume(&mut self) -> bool {
        if self.frame().is_none() {
            return false;
        }
        self.filled = 0;
        self.header = None;
        true
    }

    /// Applies the limits HELLO agreed. Only between frames; the buffer grows at most to the hard cap and never shrinks.
    pub fn set_limits(&mut self, limits: DecodeLimits) -> Result<(), LimitsRefused> {
        if let Some(e) = self.failed {
            return Err(LimitsRefused::Failed(e));
        }
        if self.filled != 0 {
            return Err(LimitsRefused::MidFrame);
        }
        let want = Self::size_for(limits);
        if want > self.buf.len() {
            self.buf.resize(want, 0);
        }
        self.limits = limits;
        Ok(())
    }

    /// The limits in force.
    pub fn limits(&self) -> DecodeLimits {
        self.limits
    }

    /// The refusal that ended this decoder, if any.
    pub fn failure(&self) -> Option<FrameError> {
        self.failed
    }

    /// Bytes held by the decoder's buffer.
    pub fn buffer_len(&self) -> usize {
        self.buf.len()
    }

    fn fail(&mut self, e: FrameError) -> FrameError {
        self.failed = Some(e);
        e
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    fn hdr(t: FrameType, flags: u16, sid: u64, len: u32) -> FrameHeader {
        FrameHeader::new(t, flags, sid, len, DecodeLimits::PRE_HELLO).unwrap()
    }

    fn frame_bytes(h: FrameHeader, fill: u8) -> Vec<u8> {
        let mut v = h.encode().to_vec();
        v.extend(std::iter::repeat_n(fill, h.body_len() as usize));
        v
    }

    /// The §3.3 rule table, written out once more for the sweep, independently of `decode`'s code.
    fn table(
        h: &[u8; 24],
        max_body: u32,
        inline: bool,
    ) -> Result<(u8, u16, u64, u32), &'static str> {
        if h[0..4] != *b"NVRP" {
            return Err("BadMagic");
        }
        if h[4] != 1 {
            return Err("VersionUnsupported");
        }
        let t = h[5];
        let session = [0x01, 0x02, 0x03, 0x30, 0x31, 0x40, 0x41].contains(&t);
        let stream = [0x10, 0x11, 0x12, 0x20].contains(&t);
        if !session && !stream && t != 0x21 {
            return Err("UnknownType");
        }
        let flags = u16::from_be_bytes([h[6], h[7]]);
        let allowed: u16 = if inline { 3 } else { 1 };
        if flags & !allowed != 0 {
            return Err("UndefinedFlags");
        }
        let sid = u64::from_be_bytes(h[8..16].try_into().unwrap());
        // 0.2: END_STREAM only on a stream frame on a non-zero stream; INLINE_PAYLOAD only on REQUEST and RESPONSE.
        if flags & 1 != 0 && (session || sid == 0) {
            return Err("UndefinedFlags");
        }
        if flags & 2 != 0 && t != 0x10 && t != 0x11 {
            return Err("UndefinedFlags");
        }
        if (session && sid != 0) || (stream && sid == 0) {
            return Err("WrongStream");
        }
        let len = u32::from_be_bytes(h[16..20].try_into().unwrap());
        if len > max_body.min(1 << 20) {
            return Err("BodyTooLarge");
        }
        if h[20..24] != [0; 4] {
            return Err("ReservedNonZero");
        }
        Ok((t, flags, sid, len))
    }

    /// CT-RPC-02 (unit half): every single-byte value at every offset of three valid headers, under three limit sets.
    #[test]
    fn ct_rpc_02_frame_header_mutation_sweep() {
        let bases = [
            hdr(FrameType::Request, END_STREAM, 0x0102_0304_0506_0709, 4096).encode(),
            hdr(FrameType::Ping, 0, 0, 8).encode(),
            hdr(FrameType::StreamCredit, 0, 0, 0).encode(),
        ];
        let limits = [
            (DEFAULT_MAX_FRAME_BODY, false),
            (4096, true),
            (u32::MAX, true),
        ];
        let mut refused = std::collections::BTreeMap::<&str, usize>::new();
        let mut accepted = 0usize;
        for base in bases {
            for (max_body, inline) in limits {
                let lim = DecodeLimits {
                    max_body,
                    inline_payload: inline,
                };
                for at in 0..HEADER_LEN {
                    for v in 0..=255u8 {
                        let mut h = base;
                        h[at] = v;
                        let got = FrameHeader::decode(&h, lim);
                        let want = table(&h, max_body, inline);
                        match (got, want) {
                            (Ok(g), Ok((t, f, s, l))) => {
                                assert_eq!(
                                    (g.frame_type() as u8, g.flags(), g.stream_id(), g.body_len()),
                                    (t, f, s, l),
                                    "offset {at} value {v:#04x}"
                                );
                                assert_eq!(g.encode(), h, "re-encodes byte-exact");
                                accepted += 1;
                            }
                            (Err(e), Err(w)) => {
                                assert_eq!(e.name(), w, "offset {at} value {v:#04x}");
                                *refused.entry(w).or_default() += 1;
                            }
                            (g, w) => {
                                panic!("offset {at} value {v:#04x}: decode {g:?}, table {w:?}")
                            }
                        }
                    }
                }
            }
        }
        // Every refusal reason the header can produce was exercised, and so was acceptance.
        for reason in [
            "BadMagic",
            "VersionUnsupported",
            "UnknownType",
            "UndefinedFlags",
            "WrongStream",
            "BodyTooLarge",
            "ReservedNonZero",
        ] {
            assert!(
                refused.get(reason).copied().unwrap_or(0) > 0,
                "{reason} never hit"
            );
        }
        assert!(accepted > 3 * 3 * HEADER_LEN, "accepted {accepted}");
    }

    #[test]
    fn writer_never_builds_what_the_reader_rejects() {
        for limits in [
            DecodeLimits::PRE_HELLO,
            DecodeLimits {
                max_body: 100,
                inline_payload: true,
            },
        ] {
            for t in FrameType::ALL {
                for flags in [0u16, 1, 2, 3, 4, 0x8000, 0xFFFF] {
                    for sid in [0u64, 1, 2, u64::MAX] {
                        for len in [0u32, 1, 100, 101, DEFAULT_MAX_FRAME_BODY, u32::MAX] {
                            let built = FrameHeader::new(t, flags, sid, len, limits);
                            let mut raw = [0u8; 24];
                            raw[0..4].copy_from_slice(b"NVRP");
                            raw[4] = 1;
                            raw[5] = t as u8;
                            raw[6..8].copy_from_slice(&flags.to_be_bytes());
                            raw[8..16].copy_from_slice(&sid.to_be_bytes());
                            raw[16..20].copy_from_slice(&len.to_be_bytes());
                            let decoded = FrameHeader::decode(&raw, limits);
                            assert_eq!(built, decoded, "{t:?} {flags:#x} {sid} {len}");
                            if let Ok(b) = built {
                                assert_eq!(b.encode(), raw);
                            }
                        }
                    }
                }
            }
        }
        // A few named legal and illegal ones.
        assert!(FrameHeader::new(FrameType::Hello, 0, 0, 10, DecodeLimits::PRE_HELLO).is_ok());
        assert_eq!(
            FrameHeader::new(FrameType::Hello, 0, 1, 10, DecodeLimits::PRE_HELLO),
            Err(FrameError::WrongStream)
        );
        assert_eq!(
            FrameHeader::new(
                FrameType::Request,
                INLINE_PAYLOAD,
                1,
                10,
                DecodeLimits::PRE_HELLO
            ),
            Err(FrameError::UndefinedFlags)
        );
    }

    #[test]
    fn disposition_follows_the_rule_column() {
        assert_eq!(
            FrameError::BadMagic.disposition(),
            Disposition::CloseSilently
        );
        assert_eq!(
            FrameError::VersionUnsupported.disposition(),
            Disposition::SessionError(RpcStatus::VersionUnsupported)
        );
        for e in [
            FrameError::Short,
            FrameError::UnknownType,
            FrameError::UndefinedFlags,
            FrameError::WrongStream,
            FrameError::BodyTooLarge,
            FrameError::ReservedNonZero,
            FrameError::Truncated,
            FrameError::TrailingBytes,
        ] {
            assert_eq!(
                e.disposition(),
                Disposition::SessionError(RpcStatus::ProtocolViolation),
                "{e:?}"
            );
        }
        assert_eq!(
            FrameError::CommitOverrun.disposition(),
            Disposition::SessionError(RpcStatus::Internal)
        );
    }

    #[test]
    fn agreed_body_is_the_minimum_and_capped() {
        assert_eq!(agree_max_frame_body(65_536, 200_000), 65_536);
        assert_eq!(agree_max_frame_body(300_000, 200_000), 200_000);
        assert_eq!(
            agree_max_frame_body(u32::MAX, u32::MAX),
            HARD_MAX_FRAME_BODY
        );
        assert_eq!(agree_max_frame_body(0, 10), 0);
    }

    #[test]
    fn datagram_is_exactly_one_frame() {
        let h = hdr(FrameType::Event, 0, 3, 5);
        let mut d = frame_bytes(h, 0xAB);
        let (got, body) = decode_datagram(&d, DecodeLimits::PRE_HELLO).unwrap();
        assert_eq!(got, h);
        assert_eq!(body, &[0xAB; 5]);
        assert_eq!(
            body.as_ptr(),
            d[HEADER_LEN..].as_ptr(),
            "the body is a slice of the datagram"
        );
        d.push(0);
        assert_eq!(
            decode_datagram(&d, DecodeLimits::PRE_HELLO),
            Err(FrameError::TrailingBytes)
        );
        d.truncate(HEADER_LEN + 4);
        assert_eq!(
            decode_datagram(&d, DecodeLimits::PRE_HELLO),
            Err(FrameError::Truncated)
        );
        assert_eq!(
            decode_datagram(&d[..23], DecodeLimits::PRE_HELLO),
            Err(FrameError::Short)
        );
        assert_eq!(
            decode_datagram(&[], DecodeLimits::PRE_HELLO),
            Err(FrameError::Short)
        );
        // A body-less frame is exactly 24 bytes.
        let p = frame_bytes(hdr(FrameType::Ping, 0, 0, 0), 0);
        assert_eq!(
            decode_datagram(&p, DecodeLimits::PRE_HELLO).unwrap().1,
            &[] as &[u8]
        );
        // A header refusal wins over the length check.
        let mut bad = frame_bytes(h, 0);
        bad[20] = 1;
        assert_eq!(
            decode_datagram(&bad, DecodeLimits::PRE_HELLO),
            Err(FrameError::ReservedNonZero)
        );
    }

    fn sample_stream() -> (Vec<u8>, Vec<(FrameHeader, Vec<u8>)>) {
        let frames = [
            (hdr(FrameType::Hello, 0, 0, 40), 1u8),
            (hdr(FrameType::Request, 0, 1, 0), 2),
            (hdr(FrameType::Event, 0, 1, 300), 3),
            (hdr(FrameType::Response, END_STREAM, 1, 7), 4),
            (hdr(FrameType::Ping, 0, 0, 8), 5),
        ];
        let mut bytes = Vec::new();
        let mut want = Vec::new();
        for (h, fill) in frames {
            bytes.extend(frame_bytes(h, fill));
            want.push((h, vec![fill; h.body_len() as usize]));
        }
        (bytes, want)
    }

    fn drain(d: &mut StreamDecoder, out: &mut Vec<(FrameHeader, Vec<u8>)>) {
        if let Some((h, b)) = d.frame() {
            out.push((h, b.to_vec()));
            assert!(d.consume());
        }
    }

    fn feed_all(d: &mut StreamDecoder, mut chunk: &[u8], out: &mut Vec<(FrameHeader, Vec<u8>)>) {
        while !chunk.is_empty() || d.frame().is_some() {
            let n = d.feed(chunk).unwrap();
            chunk = &chunk[n..];
            let before = out.len();
            drain(d, out);
            if n == 0 && out.len() == before {
                break;
            }
        }
    }

    #[test]
    fn stream_decoder_reassembles_at_every_split() {
        let (bytes, want) = sample_stream();
        for cut in 0..=bytes.len() {
            let mut d = StreamDecoder::new(DecodeLimits::PRE_HELLO);
            let cap = d.buffer_len();
            let mut got = Vec::new();
            feed_all(&mut d, &bytes[..cut], &mut got);
            feed_all(&mut d, &bytes[cut..], &mut got);
            assert_eq!(got, want, "cut at {cut}");
            assert_eq!(d.buffer_len(), cap, "no allocation per frame");
        }
        // Byte by byte, through spare/commit as a transport would use it.
        let mut d = StreamDecoder::new(DecodeLimits::PRE_HELLO);
        let mut got = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            let spare = d.spare();
            assert!(!spare.is_empty());
            spare[0] = bytes[i];
            d.commit(1).unwrap();
            i += 1;
            drain(&mut d, &mut got);
        }
        assert_eq!(got, want);
    }

    #[test]
    fn spare_never_crosses_a_frame_boundary() {
        let (bytes, want) = sample_stream();
        let mut d = StreamDecoder::new(DecodeLimits::PRE_HELLO);
        let mut got = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            // A transport that fills as much as it is offered.
            let spare = d.spare();
            let n = spare.len().min(bytes.len() - i);
            spare[..n].copy_from_slice(&bytes[i..i + n]);
            d.commit(n).unwrap();
            i += n;
            drain(&mut d, &mut got);
        }
        assert_eq!(got, want, "every read ended on a header or frame boundary");
        // Before the header is complete, spare offers header bytes only.
        let mut d = StreamDecoder::new(DecodeLimits::PRE_HELLO);
        assert_eq!(d.spare().len(), HEADER_LEN);
        d.spare()[..10].copy_from_slice(&bytes[..10]);
        d.commit(10).unwrap();
        assert_eq!(d.spare().len(), HEADER_LEN - 10);
        assert_eq!(d.commit(HEADER_LEN), Err(FrameError::CommitOverrun));
        assert_eq!(d.failure(), Some(FrameError::CommitOverrun));
    }

    #[test]
    fn stream_decoder_rejects_oversize_before_any_body_byte() {
        let mut big = [0u8; 24];
        big[0..4].copy_from_slice(b"NVRP");
        big[4] = 1;
        big[5] = 0x10;
        big[15] = 1;
        big[16..20].copy_from_slice(&(DEFAULT_MAX_FRAME_BODY + 1).to_be_bytes());
        let mut stream = big.to_vec();
        stream.extend([7u8; 64]);

        let mut d = StreamDecoder::new(DecodeLimits::PRE_HELLO);
        let cap = d.buffer_len();
        assert_eq!(d.feed(&stream[..23]), Ok(23));
        assert_eq!(d.feed(&stream[23..]), Err(FrameError::BodyTooLarge));
        assert!(
            d.spare().is_empty(),
            "no body byte is offered after the refusal"
        );
        assert_eq!(
            d.feed(&stream[24..]),
            Err(FrameError::BodyTooLarge),
            "sticky"
        );
        assert_eq!(d.commit(0), Err(FrameError::BodyTooLarge));
        assert_eq!(d.frame(), None);
        assert!(!d.consume());
        assert_eq!(d.buffer_len(), cap, "nothing was allocated for the body");
        assert_eq!(
            d.set_limits(DecodeLimits::PRE_HELLO),
            Err(LimitsRefused::Failed(FrameError::BodyTooLarge))
        );

        // Paired positive: a body exactly at the bound is accepted on the same decoder kind.
        let at = hdr(FrameType::Request, 0, 1, DEFAULT_MAX_FRAME_BODY);
        let bytes = frame_bytes(at, 9);
        let mut d = StreamDecoder::new(DecodeLimits::PRE_HELLO);
        assert_eq!(d.feed(&bytes), Ok(bytes.len()));
        let (h, b) = d.frame().unwrap();
        assert_eq!(h, at);
        assert_eq!(b.len(), DEFAULT_MAX_FRAME_BODY as usize);
        assert_eq!(d.buffer_len(), cap);
    }

    #[test]
    fn stream_decoder_grows_once_on_new_limits() {
        let mut d = StreamDecoder::new(DecodeLimits::PRE_HELLO);
        let small = d.buffer_len();
        assert_eq!(small, HEADER_LEN + DEFAULT_MAX_FRAME_BODY as usize);
        let lim = DecodeLimits {
            max_body: 200_000,
            inline_payload: true,
        };
        // Refused mid-frame.
        assert_eq!(d.feed(&[0x4E, 0x56]), Ok(2));
        assert_eq!(d.set_limits(lim), Err(LimitsRefused::MidFrame));
        assert_eq!(d.limits(), DecodeLimits::PRE_HELLO);
        // Between frames it applies.
        let mut d = StreamDecoder::new(DecodeLimits::PRE_HELLO);
        d.set_limits(lim).unwrap();
        assert_eq!(d.buffer_len(), HEADER_LEN + 200_000);
        let h = FrameHeader::new(FrameType::Request, INLINE_PAYLOAD, 1, 200_000, lim).unwrap();
        let bytes = frame_bytes(h, 1);
        assert_eq!(d.feed(&bytes), Ok(bytes.len()));
        assert_eq!(d.frame().unwrap().0, h);
        assert!(d.consume());
        // A larger limit caps at the hard maximum; a smaller one keeps the buffer.
        d.set_limits(DecodeLimits {
            max_body: u32::MAX,
            inline_payload: false,
        })
        .unwrap();
        assert_eq!(d.buffer_len(), HEADER_LEN + HARD_MAX_FRAME_BODY as usize);
        d.set_limits(DecodeLimits::PRE_HELLO).unwrap();
        assert_eq!(d.buffer_len(), HEADER_LEN + HARD_MAX_FRAME_BODY as usize);
        // And the smaller limit is enforced again.
        let over = FrameHeader::new(FrameType::Request, 0, 3, 70_000, lim).unwrap();
        assert_eq!(d.feed(&over.encode()), Err(FrameError::BodyTooLarge));
    }
}
