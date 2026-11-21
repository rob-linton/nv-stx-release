//! SEAM-24 kind 13 EnvelopePart (S4.18 T2-1e-2, the SEAM-24 owner's rulings of 17 November 2026, envelope option
//! (D)): the envelopes of one checkpoint's encrypted records, carried beside their `rec/` images (which never hold
//! `WRAPPED_DEK`, SEAM-04 `record_image_v1`). Pure: no I/O, no crypto (the caller supplies SHA-256), and never a key:
//! an entry holds the stored `WRAPPED_DEK` value verbatim, a wrapped DEK, nothing unwrapped (SEAM-15 INV-KEY-27).
//!
//! - **Entry** ([`EnvelopeEntry`]): `record_id[16] ‖ len u16 ‖ WRAPPED_DEK value[len]`, big-endian; one per encrypted
//!   record, none for a record whose encryption is `none`.
//! - **Part** ([`encode_part`]): the entries of one part, strictly ascending by record ID, at most [`PART_BODY_MAX`]
//!   body bytes, never empty (a plaintext checkpoint writes no part). Key `env/<seq:016x>/<ck:032x>/<part:08x>.ev`
//!   ([`crate::verify::envelope_part_key`]), in the attempt's prefix.
//! - **Commitment** ([`EnvelopeCommitment`], the manifest's `KeyDependencies.envelopes`): the §3.10.3 Merkle root over
//!   every entry of the checkpoint, sorted, their count and the parts' receipts. A plaintext checkpoint commits to
//!   `{empty root, 0, no part}` ([`EnvelopeCommitment::empty`]).

use crate::container::{self, MerkleError};
use crate::receipt::ObjectReceipt;

/// The body bytes one part may hold: as an inventory part's (1,700 × 75), under the engine's 128 KiB inline bound
/// with the `NXBK` header and trailer.
pub const PART_BODY_MAX: usize = 127_500;
/// SEAM-04 §3.9: a `WRAPPED_DEK` value is at least 32 bytes.
pub const ENVELOPE_MIN: usize = 32;

/// One envelope entry (module docs).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeEntry {
    /// The record.
    pub record_id: [u8; 16],
    /// Its stored `WRAPPED_DEK` value, verbatim.
    pub envelope: Vec<u8>,
}

impl core::fmt::Debug for EnvelopeEntry {
    // SEAM-15 INV-KEY-27: a wrapped DEK is never printed, only its length
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EnvelopeEntry")
            .field("envelope_len", &self.envelope.len())
            .finish_non_exhaustive()
    }
}

impl EnvelopeEntry {
    /// The entry's bytes; `None` for an envelope shorter than [`ENVELOPE_MIN`] or longer than `u16::MAX`.
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let len = u16::try_from(self.envelope.len()).ok()?;
        if self.envelope.len() < ENVELOPE_MIN {
            return None;
        }
        let mut b = Vec::with_capacity(18 + self.envelope.len());
        b.extend_from_slice(&self.record_id);
        b.extend_from_slice(&len.to_be_bytes());
        b.extend_from_slice(&self.envelope);
        Some(b)
    }

    /// The entry's §3.10.3 leaf hash, `SHA-256(0x00 ‖ entry)`; `None` as [`Self::encode`].
    #[must_use]
    pub fn leaf_hash(&self, sha256: &dyn Fn(&[u8]) -> [u8; 32]) -> Option<[u8; 32]> {
        self.encode().map(|e| container::leaf_hash(&e, sha256))
    }
}

fn ascending(entries: &[EnvelopeEntry]) -> bool {
    entries.windows(2).all(|w| w[0].record_id < w[1].record_id)
}

/// The body of one part holding `entries`; `None` unless they are non-empty, strictly ascending by record ID, each
/// well-formed, and the body at most [`PART_BODY_MAX`].
#[must_use]
pub fn encode_part(entries: &[EnvelopeEntry]) -> Option<Vec<u8>> {
    if entries.is_empty() || !ascending(entries) {
        return None;
    }
    let mut b = Vec::new();
    for e in entries {
        b.extend_from_slice(&e.encode()?);
    }
    (b.len() <= PART_BODY_MAX).then_some(b)
}

/// The entries of part body `b`; `None` for an empty body, a body over [`PART_BODY_MAX`], an entry that runs past the
/// end or is shorter than [`ENVELOPE_MIN`], or entries that are not strictly ascending. Nothing is skipped.
#[must_use]
pub fn decode_part(b: &[u8]) -> Option<Vec<EnvelopeEntry>> {
    if b.is_empty() || b.len() > PART_BODY_MAX {
        return None;
    }
    let mut out = Vec::new();
    let mut rest = b;
    while !rest.is_empty() {
        let record_id: [u8; 16] = rest.get(..16)?.try_into().ok()?;
        let len = usize::from(u16::from_be_bytes(rest.get(16..18)?.try_into().ok()?));
        if len < ENVELOPE_MIN {
            return None;
        }
        let envelope = rest.get(18..18 + len)?.to_vec();
        rest = rest.get(18 + len..)?;
        out.push(EnvelopeEntry {
            record_id,
            envelope,
        });
    }
    ascending(&out).then_some(out)
}

/// The envelope root over every entry of a checkpoint (strictly ascending by record ID).
///
/// # Errors
/// `NotSorted` otherwise, or for an entry [`EnvelopeEntry::encode`] refuses.
pub fn merkle_root(
    entries: &[EnvelopeEntry],
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> Result<[u8; 32], MerkleError> {
    if !ascending(entries) {
        return Err(MerkleError::NotSorted);
    }
    let leaves = entries
        .iter()
        .map(|e| e.leaf_hash(sha256))
        .collect::<Option<Vec<_>>>()
        .ok_or(MerkleError::NotSorted)?;
    Ok(container::merkle_root_of_leaf_hashes(&leaves, sha256))
}

/// The manifest's and proposal's `KeyDependencies.envelopes` (module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeCommitment {
    /// §3.10.3 root over every envelope entry, sorted by record ID.
    pub merkle_root: [u8; 32],
    /// The encrypted records (entries).
    pub records: u64,
    /// The `env/` parts.
    pub parts: Vec<ObjectReceipt>,
}

impl EnvelopeCommitment {
    /// A plaintext checkpoint's commitment: the empty root, no record, no part (the owner's ruling: it writes no part).
    #[must_use]
    pub fn empty(sha256: &dyn Fn(&[u8]) -> [u8; 32]) -> Self {
        Self {
            merkle_root: sha256(container::MERKLE_EMPTY_PREIMAGE),
            records: 0,
            parts: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn sha(b: &[u8]) -> [u8; 32] {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
        d.as_ref().try_into().unwrap()
    }

    fn e(rid: u8, fill: u8, n: usize) -> EnvelopeEntry {
        EnvelopeEntry {
            record_id: [rid; 16],
            envelope: vec![fill; n],
        }
    }

    #[test]
    fn a_part_round_trips_and_its_root_is_the_tree_over_its_entries() {
        let entries = [e(1, 0xA1, 72), e(2, 0xA2, 92)];
        let body = encode_part(&entries).unwrap();
        // the oracle: the §3.10.3 layout written out by hand
        let mut want = vec![1u8; 16];
        want.extend_from_slice(&72u16.to_be_bytes());
        want.extend_from_slice(&[0xA1; 72]);
        want.extend_from_slice(&[2u8; 16]);
        want.extend_from_slice(&92u16.to_be_bytes());
        want.extend_from_slice(&[0xA2; 92]);
        assert_eq!(body, want);
        assert_eq!(decode_part(&body).unwrap(), entries);
        let leaves: Vec<&[u8]> = vec![&want[..90], &want[90..]];
        assert_eq!(
            merkle_root(&entries, &sha).unwrap(),
            container::merkle_root(&leaves, &sha).unwrap()
        );
        assert_eq!(
            EnvelopeCommitment::empty(&sha).merkle_root,
            merkle_root(&[], &sha).unwrap()
        );
    }

    #[test]
    fn a_part_that_is_empty_unsorted_short_or_truncated_is_refused() {
        assert!(encode_part(&[]).is_none());
        assert!(encode_part(&[e(2, 1, 40), e(1, 1, 40)]).is_none());
        assert!(encode_part(&[e(1, 1, 40), e(1, 2, 40)]).is_none());
        assert!(encode_part(&[e(1, 1, 31)]).is_none());
        let body = encode_part(&[e(1, 1, 40), e(2, 1, 40)]).unwrap();
        assert!(decode_part(&[]).is_none());
        assert!(decode_part(&body[..body.len() - 1]).is_none());
        let mut swapped = body[58..].to_vec();
        swapped.extend_from_slice(&body[..58]);
        assert!(decode_part(&swapped).is_none());
        let mut short = body[..58].to_vec();
        short[16..18].copy_from_slice(&31u16.to_be_bytes());
        assert!(decode_part(&short).is_none());
        assert!(merkle_root(&[e(2, 1, 40), e(1, 1, 40)], &sha).is_err());
    }

    #[test]
    fn an_entrys_debug_never_prints_its_envelope() {
        let text = format!("{:?}", e(1, 0xC7, 40));
        assert!(!text.contains("199"), "{text}");
        assert!(text.contains("envelope_len: 40"), "{text}");
    }
}
