//! NVJ1 record frame (SEAM-19 §3.20, the only definition of the host-journal bytes). Little-endian:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 4 | `magic` `0x314A564E` ("NVJ1") |
//! | 4 | 2 | `header_len` = 32 |
//! | 6 | 2 | `flags` (bit0 snapshot, bit1 audit, bit2 compaction tombstone, bit3 `batch_start`, bit4 `batch_end`) |
//! | 8 | 8 | `seq` |
//! | 16 | 2 | `record_type` (bit 15 = critical) |
//! | 18 | 2 | `payload_version` |
//! | 20 | 4 | `payload_len` ≤ 65 536 |
//! | 24 | 4 | `payload_crc32c` |
//! | 28 | 4 | `header_crc32c` of bytes 0..28 |
//! | 32 | n | payload (opaque here; deterministic CBOR per OD-DEP-10, or the exact audit bytes of `0x0100`) |
//!
//! The codec never panics on any input: on-disk bytes are untrusted at recovery.

use crate::crc32c::crc32c;

/// "NVJ1" read as a little-endian u32.
pub const MAGIC: u32 = 0x314A_564E;
/// Fixed header length.
pub const HEADER_LEN: usize = 32;
/// Largest payload a frame may carry.
pub const MAX_PAYLOAD: usize = 65_536;

/// Flag bits (SEAM-19 §3.20); every other bit must be 0.
pub const FLAG_SNAPSHOT: u16 = 1 << 0;
/// The frame carries an audit record.
pub const FLAG_AUDIT: u16 = 1 << 1;
/// A compaction tombstone.
pub const FLAG_TOMBSTONE: u16 = 1 << 2;
/// The first frame of a batch.
pub const FLAG_BATCH_START: u16 = 1 << 3;
/// The last frame of a batch.
pub const FLAG_BATCH_END: u16 = 1 << 4;
const FLAGS_KNOWN: u16 =
    FLAG_SNAPSHOT | FLAG_AUDIT | FLAG_TOMBSTONE | FLAG_BATCH_START | FLAG_BATCH_END;

/// Record-type bit 15: an unknown critical type makes the journal read-only for this version.
pub const CRITICAL: u16 = 0x8000;
/// `JournalHeader`, the first record of every segment.
pub const JOURNAL_HEADER: u16 = 0x8001;
/// `AuditRecord` (exact `nvstx.audit.v1` bytes, SEAM-18 §3.5): the one record type that carries [`FLAG_AUDIT`], and
/// every frame of it does (SEAM-19 §3.20 Recovery row, 0.41).
pub const AUDIT_RECORD: u16 = 0x0100;

/// One journal record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Flag bits.
    pub flags: u16,
    /// Sequence number, +1 per frame across the journal.
    pub seq: u64,
    /// Record type (bit 15 = critical).
    pub record_type: u16,
    /// Payload version of the record type.
    pub payload_version: u16,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

/// Why a frame was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// Not "NVJ1".
    Magic,
    /// `header_len` is not 32.
    HeaderLen,
    /// The header CRC does not match.
    HeaderCrc,
    /// A reserved flag bit is set.
    ReservedFlags,
    /// The payload is longer than [`MAX_PAYLOAD`].
    PayloadTooLong,
    /// The payload CRC does not match.
    PayloadCrc,
}

/// The outcome of decoding at the start of a buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded {
    /// A valid frame and its encoded length.
    Ok(Frame, usize),
    /// The buffer ends before the frame does (a short read).
    Short,
    /// The bytes are not a valid frame. `extent` is the frame length the header declares when the header itself is
    /// intact (so recovery can tell a damaged final frame from damage followed by more data), else `None`.
    Invalid {
        /// Why the frame was refused.
        why: Invalid,
        /// The frame length the intact header declares.
        extent: Option<usize>,
    },
}

impl Frame {
    /// Encodes the frame; refuses reserved flag bits and an oversized payload.
    ///
    /// # Errors
    /// [`Invalid::ReservedFlags`] or [`Invalid::PayloadTooLong`].
    pub fn encode(&self) -> Result<Vec<u8>, Invalid> {
        if self.flags & !FLAGS_KNOWN != 0 {
            return Err(Invalid::ReservedFlags);
        }
        if self.payload.len() > MAX_PAYLOAD {
            return Err(Invalid::PayloadTooLong);
        }
        let len = u32::try_from(self.payload.len()).map_err(|_| Invalid::PayloadTooLong)?;
        let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(self.payload.len()));
        out.extend_from_slice(&MAGIC.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.record_type.to_le_bytes());
        out.extend_from_slice(&self.payload_version.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&crc32c(&self.payload).to_le_bytes());
        let hcrc = crc32c(&out);
        out.extend_from_slice(&hcrc.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([*s.first()?, *s.get(1)?]))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(s))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    let s: [u8; 8] = b.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(s))
}

/// Decodes the frame at the start of `buf`.
pub fn decode(buf: &[u8]) -> Decoded {
    let Some(header) = buf.get(..HEADER_LEN) else {
        return Decoded::Short;
    };
    let field = |v: Option<u32>| v.unwrap_or(0);
    if field(u32_at(header, 0)) != MAGIC {
        return Decoded::Invalid {
            why: Invalid::Magic,
            extent: None,
        };
    }
    if u16_at(header, 4) != Some(32) {
        return Decoded::Invalid {
            why: Invalid::HeaderLen,
            extent: None,
        };
    }
    let stored_hcrc = field(u32_at(header, 28));
    if crc32c(header.get(..28).unwrap_or_default()) != stored_hcrc {
        return Decoded::Invalid {
            why: Invalid::HeaderCrc,
            extent: None,
        };
    }
    // the header is intact from here on, so its declared extent can be trusted
    let flags = u16_at(header, 6).unwrap_or(0);
    let payload_len = field(u32_at(header, 20)) as usize;
    let extent = HEADER_LEN.checked_add(payload_len);
    if flags & !FLAGS_KNOWN != 0 {
        return Decoded::Invalid {
            why: Invalid::ReservedFlags,
            extent,
        };
    }
    if payload_len > MAX_PAYLOAD {
        return Decoded::Invalid {
            why: Invalid::PayloadTooLong,
            extent,
        };
    }
    let Some(end) = extent else {
        return Decoded::Invalid {
            why: Invalid::PayloadTooLong,
            extent: None,
        };
    };
    let Some(payload) = buf.get(HEADER_LEN..end) else {
        return Decoded::Short;
    };
    if crc32c(payload) != field(u32_at(header, 24)) {
        return Decoded::Invalid {
            why: Invalid::PayloadCrc,
            extent,
        };
    }
    Decoded::Ok(
        Frame {
            flags,
            seq: u64_at(header, 8).unwrap_or(0),
            record_type: u16_at(header, 16).unwrap_or(0),
            payload_version: u16_at(header, 18).unwrap_or(0),
            payload: payload.to_vec(),
        },
        end,
    )
}

/// What [`read_frame`] found at the reader's position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadFrame {
    /// A valid frame and its encoded length.
    Frame(Frame, usize),
    /// The reader was at its end: no byte was read.
    End,
    /// The reader ended inside a frame.
    Short,
    /// The bytes are not a valid frame.
    Invalid(Invalid),
}

/// Reads one frame from `r`, reusing `buf` (it never holds more than one frame: at most 32 + 65,536 bytes), for the
/// streamed reads of `audit-` segments (SEAM-19 0.44): a file is never read whole.
///
/// # Errors
/// The reader's own I/O errors (an end of file is [`ReadFrame::End`] or [`ReadFrame::Short`], never an error).
pub fn read_frame<R: std::io::Read>(r: &mut R, buf: &mut Vec<u8>) -> std::io::Result<ReadFrame> {
    /// Fills `dst` from `r`: the bytes read (fewer than asked only at the end of the reader).
    fn fill<R: std::io::Read>(r: &mut R, dst: &mut [u8]) -> std::io::Result<usize> {
        let mut got = 0usize;
        while got < dst.len() {
            let n = match r.read(dst.get_mut(got..).unwrap_or_default()) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            got = got.saturating_add(n);
        }
        Ok(got)
    }
    buf.clear();
    buf.resize(HEADER_LEN, 0);
    let got = fill(r, buf.as_mut_slice())?;
    if got == 0 {
        return Ok(ReadFrame::End);
    }
    if got < HEADER_LEN {
        return Ok(ReadFrame::Short);
    }
    // the header alone decides the extent (or refuses): an intact header's declared payload is then read
    let extent = match decode(buf) {
        Decoded::Ok(f, n) => return Ok(ReadFrame::Frame(f, n)),
        Decoded::Invalid { why, .. } => return Ok(ReadFrame::Invalid(why)),
        Decoded::Short => {
            // an intact header whose payload is not in `buf` yet: its declared length is at bytes 20..24
            let len = u32_at(buf, 20).map_or(0, |l| l as usize);
            HEADER_LEN.saturating_add(len.min(MAX_PAYLOAD.saturating_add(1)))
        }
    };
    if extent > HEADER_LEN.saturating_add(MAX_PAYLOAD) {
        return Ok(ReadFrame::Invalid(Invalid::PayloadTooLong));
    }
    buf.resize(extent, 0);
    let want = extent.saturating_sub(HEADER_LEN);
    let got = fill(r, buf.get_mut(HEADER_LEN..).unwrap_or_default())?;
    if got < want {
        return Ok(ReadFrame::Short);
    }
    Ok(match decode(buf) {
        Decoded::Ok(f, n) => ReadFrame::Frame(f, n),
        Decoded::Invalid { why, .. } => ReadFrame::Invalid(why),
        Decoded::Short => ReadFrame::Short,
    })
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used
)]
mod tests {
    use super::*;

    /// Streams three frames back through one reused buffer, then `End`; a cut inside a frame is `Short`, a flipped
    /// payload byte `Invalid`, and the buffer never grows past one frame.
    #[test]
    fn read_frame_streams_frames_through_one_buffer() {
        let frames: Vec<Frame> = (1u8..=3)
            .map(|n| Frame {
                payload: vec![n; 100 * usize::from(n)],
                seq: u64::from(n),
                ..sample()
            })
            .collect();
        let bytes: Vec<u8> = frames.iter().flat_map(|f| f.encode().unwrap()).collect();
        let mut r = std::io::Cursor::new(bytes.clone());
        let mut buf = Vec::new();
        for f in &frames {
            let n = HEADER_LEN + f.payload.len();
            assert_eq!(
                read_frame(&mut r, &mut buf).unwrap(),
                ReadFrame::Frame(f.clone(), n)
            );
            assert!(buf.capacity() <= HEADER_LEN + MAX_PAYLOAD);
        }
        assert_eq!(read_frame(&mut r, &mut buf).unwrap(), ReadFrame::End);
        let mut cut = std::io::Cursor::new(bytes[..bytes.len() - 1].to_vec());
        for _ in 0..2 {
            assert!(matches!(
                read_frame(&mut cut, &mut buf).unwrap(),
                ReadFrame::Frame(..)
            ));
        }
        assert_eq!(read_frame(&mut cut, &mut buf).unwrap(), ReadFrame::Short);
        let mut flipped = bytes.clone();
        flipped[40] ^= 1;
        assert_eq!(
            read_frame(&mut std::io::Cursor::new(flipped), &mut buf).unwrap(),
            ReadFrame::Invalid(Invalid::PayloadCrc)
        );
        let mut head = bytes.clone();
        head[0] ^= 1;
        assert_eq!(
            read_frame(&mut std::io::Cursor::new(head), &mut buf).unwrap(),
            ReadFrame::Invalid(Invalid::Magic)
        );
    }

    fn sample() -> Frame {
        Frame {
            flags: FLAG_BATCH_START | FLAG_BATCH_END,
            seq: 0x0102_0304_0506_0708,
            record_type: 0x0042,
            payload_version: 3,
            payload: b"abc".to_vec(),
        }
    }

    /// The frame written out field by field from the SEAM-19 §3.20 offsets (not produced by `encode`), with the
    /// CRCs from the RFC 3720-checked function: decoding gives the frame, and `encode` gives the same bytes.
    #[test]
    fn hand_annotated_frame_matches_the_section_3_20_layout() {
        let mut b: Vec<u8> = Vec::new();
        b.extend_from_slice(&[0x4E, 0x56, 0x4A, 0x31]); // 0 magic "NVJ1"
        b.extend_from_slice(&[0x20, 0x00]); // 4 header_len 32
        b.extend_from_slice(&[0x18, 0x00]); // 6 flags: batch_start | batch_end
        b.extend_from_slice(&[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]); // 8 seq
        b.extend_from_slice(&[0x42, 0x00]); // 16 record_type 0x0042 (IdempotencyRecord, non-critical)
        b.extend_from_slice(&[0x03, 0x00]); // 18 payload_version 3
        b.extend_from_slice(&[0x03, 0x00, 0x00, 0x00]); // 20 payload_len 3
        b.extend_from_slice(&crc32c(b"abc").to_le_bytes()); // 24 payload_crc32c
        let h = crc32c(&b);
        b.extend_from_slice(&h.to_le_bytes()); // 28 header_crc32c of bytes 0..28
        b.extend_from_slice(b"abc"); // 32 payload
        assert_eq!(decode(&b), Decoded::Ok(sample(), 35));
        assert_eq!(sample().encode().unwrap(), b);
    }

    #[test]
    fn every_allowed_flag_combination_round_trips() {
        for flags in 0..=FLAGS_KNOWN {
            let f = Frame { flags, ..sample() };
            let b = f.encode().unwrap();
            assert_eq!(decode(&b), Decoded::Ok(f, b.len()));
        }
    }

    /// Each refusal against its accepted twin (PRESERVE: the unmodified frame decodes).
    #[test]
    fn damaged_frames_are_refused_and_the_intact_one_is_accepted() {
        let good = sample().encode().unwrap();
        assert!(matches!(decode(&good), Decoded::Ok(..)));
        let flip = |at: usize| {
            let mut b = good.clone();
            b[at] ^= 0x01;
            decode(&b)
        };
        assert_eq!(
            flip(0),
            Decoded::Invalid {
                why: Invalid::Magic,
                extent: None
            }
        );
        assert_eq!(
            flip(4),
            Decoded::Invalid {
                why: Invalid::HeaderLen,
                extent: None
            }
        );
        assert_eq!(
            flip(10),
            Decoded::Invalid {
                why: Invalid::HeaderCrc,
                extent: None
            }
        );
        assert_eq!(
            flip(33),
            Decoded::Invalid {
                why: Invalid::PayloadCrc,
                extent: Some(35)
            }
        );
        // reserved flag: encode refuses it, and a frame carrying it (with a valid header CRC) is refused
        assert_eq!(
            Frame {
                flags: 1 << 5,
                ..sample()
            }
            .encode(),
            Err(Invalid::ReservedFlags)
        );
        let mut b = good.clone();
        b[6] |= 1 << 5;
        let h = crc32c(&b[..28]);
        b[28..32].copy_from_slice(&h.to_le_bytes());
        assert_eq!(
            decode(&b),
            Decoded::Invalid {
                why: Invalid::ReservedFlags,
                extent: Some(35)
            }
        );
        // oversized payload: refused at encode, and at decode by its declared length
        let big = Frame {
            payload: vec![0; MAX_PAYLOAD + 1],
            ..sample()
        };
        assert_eq!(big.encode(), Err(Invalid::PayloadTooLong));
        let max = Frame {
            payload: vec![0; MAX_PAYLOAD],
            ..sample()
        };
        assert!(
            matches!(decode(&max.encode().unwrap()), Decoded::Ok(_, n) if n == HEADER_LEN + MAX_PAYLOAD)
        );
    }

    #[test]
    fn a_short_buffer_is_short_never_a_panic() {
        let good = sample().encode().unwrap();
        for n in 0..good.len() {
            assert_eq!(decode(&good[..n]), Decoded::Short, "prefix {n}");
        }
    }
}
