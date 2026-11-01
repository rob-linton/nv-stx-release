//! Window header v1 (SEAM-09 §3.13; `schemas/formats/transport-window-header.v1.md`): the 48-byte little-endian frame
//! header of the local IPC payload channel and the compatibility relay. Pure: no I/O.
//!
//! Credit accounting (§3.9) arrives with WP-M0-13 PR 2. The mapping of [`HeaderError`] to the `TR_*` registry
//! (SEAM-20, `schemas/errors/tr.v1.toml`) arrives with `error.rs`.

/// `NVTW`.
pub const MAGIC: [u8; 4] = *b"NVTW";
/// The only header version this build speaks.
pub const HEADER_VERSION: u16 = 1;
/// Header length in v1.
pub const HEADER_LEN: usize = 48;
/// The largest negotiable window (§3.9: power of two, 64 KiB minimum, 16 MiB maximum).
pub const MAX_WINDOW: u32 = 16 << 20;
/// The smallest negotiable window.
pub const MIN_WINDOW: u32 = 64 << 10;

/// Flag bit 0: the last frame of the stream.
pub const END_OF_STREAM: u16 = 1 << 0;
/// Flag bit 1: the stream is aborted.
pub const ABORT: u16 = 1 << 1;
/// Flag bit 2: the payload is an `SCM_RIGHTS` memfd (phase 2 loans, never accepted by this build).
pub const LOAN: u16 = 1 << 2;
/// Flag bit 3: `crc32c` holds the CRC-32C of the payload.
pub const HAS_CRC: u16 = 1 << 3;
/// Bits 0-7 are required: a receiver that does not know one rejects the frame.
const REQUIRED_MASK: u16 = 0x00FF;
const KNOWN_REQUIRED: u16 = END_OF_STREAM | ABORT | LOAN | HAS_CRC;

/// The SEAM-02 payload-class family 0x04: the codes a window may carry.
pub const CLASS_MIN: u16 = 0x0401;
/// See [`CLASS_MIN`].
pub const CLASS_MAX: u16 = 0x0404;

/// A decoded, validated header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowHeader {
    pub flags: u16,
    pub stream_id: u64,
    pub execution_gen: u64,
    pub window_seq: u32,
    pub class: u16,
    pub logical_offset: u64,
    pub payload_len: u32,
    pub crc32c: u32,
}

/// Why a header was refused, in the order [`WindowHeader::decode`] checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    Short,
    BadMagic,
    UnknownVersion(u16),
    BadHeaderLen(u16),
    UnknownRequiredFlag(u16),
    BadClass(u16),
    Oversize { payload_len: u32, window: u32 },
    CrcWithoutFlag,
}

impl WindowHeader {
    /// The 48 header bytes. The caller keeps `flags`, `class` and `payload_len` valid; [`Self::decode`] is the
    /// check a receiver applies.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(&MAGIC);
        b[4..6].copy_from_slice(&HEADER_VERSION.to_le_bytes());
        b[6..8].copy_from_slice(&self.flags.to_le_bytes());
        b[8..16].copy_from_slice(&self.stream_id.to_le_bytes());
        b[16..24].copy_from_slice(&self.execution_gen.to_le_bytes());
        b[24..28].copy_from_slice(&self.window_seq.to_le_bytes());
        b[28..30].copy_from_slice(&self.class.to_le_bytes());
        b[30..32].copy_from_slice(&(HEADER_LEN as u16).to_le_bytes());
        b[32..40].copy_from_slice(&self.logical_offset.to_le_bytes());
        b[40..44].copy_from_slice(&self.payload_len.to_le_bytes());
        b[44..48].copy_from_slice(&self.crc32c.to_le_bytes());
        b
    }

    /// Decodes and validates one header against the negotiated `window` size (itself at most [`MAX_WINDOW`]).
    pub fn decode(b: &[u8], window: u32) -> Result<Self, HeaderError> {
        if b.len() < HEADER_LEN {
            return Err(HeaderError::Short);
        }
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let u64_at = |i: usize| {
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[i..i + 8]);
            u64::from_le_bytes(a)
        };
        if b[0..4] != MAGIC {
            return Err(HeaderError::BadMagic);
        }
        let version = u16_at(4);
        if version != HEADER_VERSION {
            return Err(HeaderError::UnknownVersion(version));
        }
        let header_len = u16_at(30);
        if usize::from(header_len) != HEADER_LEN {
            return Err(HeaderError::BadHeaderLen(header_len));
        }
        let flags = u16_at(6);
        // SEAM-09 INV-TR-29: an unknown required flag bit is rejected, never stripped; bits 8-15 are optional.
        let unknown = flags & REQUIRED_MASK & !KNOWN_REQUIRED;
        if unknown != 0 {
            return Err(HeaderError::UnknownRequiredFlag(unknown));
        }
        let class = u16_at(28);
        // SEAM-09 INV-TR-29: only the SEAM-02 payload-class family 0x04 (0x0401-0x0404); 0x0000 is refused.
        if !(CLASS_MIN..=CLASS_MAX).contains(&class) {
            return Err(HeaderError::BadClass(class));
        }
        let payload_len = u32_at(40);
        let window = window.min(MAX_WINDOW);
        if payload_len > window {
            return Err(HeaderError::Oversize {
                payload_len,
                window,
            });
        }
        let crc32c = u32_at(44);
        if flags & HAS_CRC == 0 && crc32c != 0 {
            return Err(HeaderError::CrcWithoutFlag);
        }
        Ok(Self {
            flags,
            stream_id: u64_at(8),
            execution_gen: u64_at(16),
            window_seq: u32_at(24),
            class,
            logical_offset: u64_at(32),
            payload_len,
            crc32c,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> WindowHeader {
        WindowHeader {
            flags: HAS_CRC,
            stream_id: 7,
            execution_gen: 3,
            window_seq: 0,
            class: 0x0401,
            logical_offset: 0,
            payload_len: 4096,
            crc32c: 0xDEAD_BEEF,
        }
    }

    #[test]
    fn round_trip_and_optional_bits() {
        let h = sample();
        assert_eq!(WindowHeader::decode(&h.encode(), MAX_WINDOW), Ok(h));
        // An optional bit (8-15) is ignored, not refused.
        let mut b = h.encode();
        b[7] = 0x80;
        assert_eq!(
            WindowHeader::decode(&b, MAX_WINDOW).map(|d| d.flags),
            Ok(h.flags | 0x8000)
        );
    }

    #[test]
    fn window_bound_is_the_negotiated_size() {
        let h = sample();
        assert!(WindowHeader::decode(&h.encode(), 4096).is_ok());
        assert_eq!(
            WindowHeader::decode(&h.encode(), 4095),
            Err(HeaderError::Oversize {
                payload_len: 4096,
                window: 4095
            })
        );
    }
}
