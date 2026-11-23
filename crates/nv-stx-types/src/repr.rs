//! Representation tags (SEAM-02 §3.11, 0.10): `ReprTag { code, version }`, the high byte of `code` naming the family.
//!
//! The JSON registry (`schemas/records/dm/representation-codes.v1.json`) does not exist yet. The code sets a selection
//! admits (§3.10, §3.13) are written here from the §3.11 table, and a test parses that table from the document so the
//! two cannot drift.

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;

/// Compression `none` (§3.11). Never a selected codec; "no compression" is `Selection::None`.
pub const COMPRESSION_NONE: u16 = 0x0101;
/// Compression `lz4` (§3.11).
pub const COMPRESSION_LZ4: u16 = 0x0102;
/// Encryption `none` (§3.11). Never a bucket suite; it is `EncryptionSummary::None`.
pub const ENCRYPTION_NONE: u16 = 0x0201;
/// Encryption `aes-256-gcm` (§3.11), the first-party payload suite.
pub const ENCRYPTION_AES_256_GCM: u16 = 0x0202;
/// Encryption `aes-256-gcm-seg-v1` (§3.11): SEAM-24's backup-segment suite, never a bucket payload suite.
pub const ENCRYPTION_AES_256_GCM_SEG_V1: u16 = 0x0203;
/// Chunking `raw-framing` (§3.11): what `Selection::None` means for deduplication.
pub const CHUNKING_RAW_FRAMING: u16 = 0x0301;
/// Chunking `fixed-size` (§3.11), the only selectable deduplication chunking today.
pub const CHUNKING_FIXED_SIZE: u16 = 0x0302;
/// `fixed-size` version 1 (S4.9 slice 1): one chunk per record, the chunk size the PUT's record size (at most the
/// record payload bound), so a chunk boundary is a record boundary and a reused chunk is a whole stored record.
pub const FIXED_SIZE_V1: u16 = 1;
/// Fingerprint algorithm `nvstx-cp009-fp-v1` (S4.9 slice 1, the XO number register's grant of 22 November 2026):
/// HMAC-SHA-256 under the namespace's `fingerprint` key (SEAM-15 §3.4), over the CP-009 fingerprint input. Never a
/// representation a record carries and never selectable; it names the keyed fingerprint a FingerprintIndex entry and a
/// record's DEDUP_FINGERPRINT TLV hold.
pub const FINGERPRINT_NVSTX_CP009_V1: u16 = 0x0601;
/// `lz4` version 1 (§3.11, 0.11): one raw LZ4 block.
pub const LZ4_BLOCK: u16 = 1;
/// `lz4` version 2 (§3.11, 0.11): LZ4 frame, FLG `0x68`, BD `0x40`, no checksums.
pub const LZ4_FRAME: u16 = 2;
/// `lz4` version 3 (§3.11, 0.11): LZ4 frame, FLG `0x7C`, BD `0x40`, block and content checksums.
pub const LZ4_FRAME_CHECKSUMS: u16 = 3;

/// The family of a representation code: the high byte (§3.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    /// 0x01xx.
    Compression,
    /// 0x02xx.
    Encryption,
    /// 0x03xx.
    Chunking,
    /// 0x04xx.
    PayloadClass,
}

/// A representation tag (§3.11). `code` 0x0000 is invalid in every family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ReprTag {
    /// The representation code; the high byte is the family.
    pub code: u16,
    /// The code's version (its meaning is per code, §3.11).
    pub version: u16,
}

impl ReprTag {
    /// The family of `code`, or `None` for 0x0000 and the reserved and unknown families.
    pub fn family(self) -> Option<Family> {
        match self.code >> 8 {
            0x01 if self.code != 0x0100 => Some(Family::Compression),
            0x02 if self.code != 0x0200 => Some(Family::Encryption),
            0x03 if self.code != 0x0300 => Some(Family::Chunking),
            0x04 if self.code != 0x0400 => Some(Family::PayloadClass),
            _ => None,
        }
    }

    /// A selectable compression codec (§3.10 `CodecSelection`): `lz4` at one of its §3.11 versions (1 block, 2 frame,
    /// 3 frame with checksums; 0.11), or the admitted third-party range 0x0180-0x01FF (OD-DM-10; versions are the
    /// provider's). Never `none`, a reserved first-party code or another family.
    pub fn is_selectable_codec(self) -> bool {
        // SEAM-02 INV-DM-43: an lz4 version outside 1..=3 is unknown, never a guessed form
        (self.code == COMPRESSION_LZ4 && (LZ4_BLOCK..=LZ4_FRAME_CHECKSUMS).contains(&self.version))
            || (0x0180..=0x01FF).contains(&self.code)
    }

    /// A selectable deduplication chunking (§3.10 `DedupSelection`): `fixed-size` only. `raw-framing` is
    /// `Selection::None`; `content-defined` (0x0303) is reserved until measured; there is no third-party range.
    pub fn is_selectable_chunking(self) -> bool {
        self.code == CHUNKING_FIXED_SIZE
    }

    /// A bucket payload suite (§3.13 `EncryptionSummary::Encrypted`): `aes-256-gcm`, or third-party 0x0280-0x02FF.
    /// Never `none`, never the backup-segment suite 0x0203, never a reserved first-party code.
    pub fn is_payload_suite(self) -> bool {
        self.code == ENCRYPTION_AES_256_GCM || (0x0280..=0x02FF).contains(&self.code)
    }

    /// `self` if `admit` accepts it, else `UnknownRepresentation` (SEAM-02 INV-DM-43; never read as `none`).
    pub(crate) fn admitted_by(self, admit: fn(Self) -> bool) -> Result<Self, DomainError> {
        if admit(self) {
            Ok(self)
        } else {
            Err(DomainError::UnknownRepresentation { code: self.code })
        }
    }
}

impl Cbe for ReprTag {
    /// `code` u16 then `version` u16; no struct header (SEAM-02 §3.16, 0.10).
    fn encode(&self, w: &mut Writer) {
        w.u16(self.code);
        w.u16(self.version);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        // SEAM-02 INV-DM-15: code 0x0000 is invalid in every family; decoding it is `MissingRepresentation` (§3.11)
        let code = r.u16()?;
        if code == 0 {
            return Err(DomainError::MissingRepresentation);
        }
        Ok(Self {
            code,
            version: r.u16()?,
        })
    }
}
