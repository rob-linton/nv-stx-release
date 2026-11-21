//! SEAM-24 §3.10.3 kind 5 InventoryPart entries and the §3.8 commitments a `Full` checkpoint's records are held to (S4.18
//! T2-1e, the SEAM-24 owner's rulings R-e2..R-e5 of 17 November 2026). Pure: no I/O, no crypto (the caller supplies
//! SHA-256).
//!
//! - **Entry** ([`Entry`]): `record_id[16] ‖ stored_len u64 ‖ sha256[32] ‖ representation u16 ‖ security_domain[16] ‖
//!   op u8`, big-endian, 75 bytes. `sha256` is the digest of the record's `record_image_v1` (SEAM-04), `stored_len` the
//!   RecordDirectory row's `stored_length`, `representation` the record's SEAM-02 encryption code (explicit `none`
//!   `0x0201` in e-1), `op` 1 (present) in a `Full`.
//! - **Part** ([`encode_part`]): the entries of one part, strictly ascending by record ID, at most [`PART_ENTRIES`].
//! - **Inventory root** ([`merkle_root`]): `container::merkle_root` over every entry of the checkpoint, sorted.
//! - **Data** ([`data_commitment`]): `container::merkle_root` over `key ‖ sha256 ‖ size u64` of every `rec/` part the
//!   attempt put (new or found identical, R-e4), sorted by key; with their count and bytes.
//! - **Served set** ([`ServedSet`]): what the kernel itself served (`FetchRecords`) and stored (`rec/` puts) for one
//!   attempt; A13 holds the proposal's inventory and data to it ([`crate::proposal::validate`]).

use crate::container::{self, MerkleError};
use crate::proposal::{KeyDependency, ReceiptCommitment};

/// One entry's length.
pub const ENTRY_LEN: usize = 75;
/// `op` 1: the record is present (every entry of a `Full`).
pub const OP_PRESENT: u8 = 1;
/// `op` 2: the record was removed (an `Incremental` only).
pub const OP_REMOVED: u8 = 2;
/// §3.20: the most entries one part may hold.
pub const PART_ENTRIES_MAX: usize = 1_000_000;
/// The entries one loopback part holds: 1,700 × 75 = 127,500 body bytes, under the engine's 128 KiB inline bound (B4)
/// with the `NXBK` header and trailer.
pub const PART_ENTRIES: usize = 1_700;

/// One §3.10.3 inventory entry (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entry {
    /// The record.
    pub record_id: [u8; 16],
    /// Its RecordDirectory `stored_length`.
    pub stored_len: u64,
    /// SHA-256 of its `record_image_v1`.
    pub sha256: [u8; 32],
    /// Its SEAM-02 encryption code.
    pub representation: u16,
    /// Its security domain.
    pub security_domain: [u8; 16],
    /// [`OP_PRESENT`] or [`OP_REMOVED`].
    pub op: u8,
}

impl Entry {
    /// The entry's 75 bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; ENTRY_LEN] {
        let mut b = [0u8; ENTRY_LEN];
        let mut at = 0;
        let mut put = |x: &[u8]| {
            let end = at + x.len();
            b[at..end].copy_from_slice(x);
            at = end;
        };
        put(&self.record_id);
        put(&self.stored_len.to_be_bytes());
        put(&self.sha256);
        put(&self.representation.to_be_bytes());
        put(&self.security_domain);
        put(&[self.op]);
        b
    }

    /// The entry of exactly 75 bytes `b`; `None` for another length or an `op` other than 1 or 2.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let b: &[u8; ENTRY_LEN] = b.try_into().ok()?;
        let op = b[74];
        if op != OP_PRESENT && op != OP_REMOVED {
            return None;
        }
        Some(Self {
            record_id: b[0..16].try_into().ok()?,
            stored_len: u64::from_be_bytes(b[16..24].try_into().ok()?),
            sha256: b[24..56].try_into().ok()?,
            representation: u16::from_be_bytes(b[56..58].try_into().ok()?),
            security_domain: b[58..74].try_into().ok()?,
            op,
        })
    }
}

fn ascending(entries: &[Entry]) -> bool {
    entries.windows(2).all(|w| w[0].record_id < w[1].record_id)
}

/// The body of one part holding `entries`; `None` unless they are strictly ascending by record ID and at most
/// [`PART_ENTRIES_MAX`].
#[must_use]
pub fn encode_part(entries: &[Entry]) -> Option<Vec<u8>> {
    if entries.len() > PART_ENTRIES_MAX || !ascending(entries) {
        return None;
    }
    Some(entries.iter().flat_map(Entry::encode).collect())
}

/// The entries of part body `b`; `None` for a length that is not a whole number of entries, a bad entry, or entries
/// that are not strictly ascending.
#[must_use]
pub fn decode_part(b: &[u8]) -> Option<Vec<Entry>> {
    if !b.len().is_multiple_of(ENTRY_LEN) || b.len() / ENTRY_LEN > PART_ENTRIES_MAX {
        return None;
    }
    let out = b
        .chunks(ENTRY_LEN)
        .map(Entry::decode)
        .collect::<Option<Vec<_>>>()?;
    ascending(&out).then_some(out)
}

/// The inventory root over every entry of a checkpoint (strictly ascending by record ID).
///
/// # Errors
/// `NotSorted` otherwise.
pub fn merkle_root(
    entries: &[Entry],
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> Result<[u8; 32], MerkleError> {
    if !ascending(entries) {
        return Err(MerkleError::NotSorted);
    }
    let leaves: Vec<[u8; ENTRY_LEN]> = entries.iter().map(Entry::encode).collect();
    let refs: Vec<&[u8]> = leaves.iter().map(<[u8; ENTRY_LEN]>::as_slice).collect();
    container::merkle_root(&refs, sha256)
}

/// One stored `rec/` part as the data commitment counts it: its repository-relative key, SHA-256 and size.
pub type RecObject = (String, [u8; 32], u64);

/// The data leaf of one `rec/` part: `key ‖ sha256 ‖ size u64` (big-endian).
#[must_use]
pub fn data_leaf(key: &str, sha256: &[u8; 32], size: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(key.len() + 40);
    b.extend_from_slice(key.as_bytes());
    b.extend_from_slice(sha256);
    b.extend_from_slice(&size.to_be_bytes());
    b
}

/// The §3.8 `ReceiptCommitment` over `objects` (strictly ascending by key).
///
/// # Errors
/// `NotSorted` otherwise; a count or byte total past `u64` is refused the same way (it cannot be stored).
pub fn data_commitment(
    objects: &[RecObject],
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> Result<ReceiptCommitment, MerkleError> {
    if objects.windows(2).any(|w| w[0].0 >= w[1].0) {
        return Err(MerkleError::NotSorted);
    }
    let leaves: Vec<Vec<u8>> = objects
        .iter()
        .map(|(k, d, n)| data_leaf(k, d, *n))
        .collect();
    let refs: Vec<&[u8]> = leaves.iter().map(Vec::as_slice).collect();
    let bytes = objects
        .iter()
        .try_fold(0u64, |a, o| a.checked_add(o.2))
        .ok_or(MerkleError::NotSorted)?;
    Ok(ReceiptCommitment {
        merkle_root: container::merkle_root(&refs, sha256)?,
        objects: u64::try_from(objects.len()).map_err(|_| MerkleError::NotSorted)?,
        bytes,
    })
}

/// One record the kernel served to an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServedRecord {
    /// Its inventory entry.
    pub entry: Entry,
    /// The chunks it was served in; `rec/` part `i` is chunk `i`.
    pub parts: u32,
    /// The chunks cover its whole image.
    pub complete: bool,
    /// (S4.18 T2-1e-2) The key version its sealed header names; `None` for a record whose encryption is `none`.
    pub key: Option<KeyDependency>,
    /// (S4.18 T2-1e-2) The §3.10.3 leaf hash of its envelope entry ([`crate::envelope::EnvelopeEntry::leaf_hash`]);
    /// `None` exactly when `key` is.
    pub envelope: Option<[u8; 32]>,
}

/// One `env/` part the kernel stored for an attempt: its key, SHA-256, size and the records whose envelopes it holds
/// (its body was exactly their served envelopes at the put).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvObject {
    /// Repository-relative key.
    pub key: String,
    /// SHA-256 of the stored object.
    pub sha256: [u8; 32],
    /// Its size.
    pub size: u64,
    /// The records whose envelopes it holds, ascending.
    pub records: Vec<[u8; 16]>,
}

/// What the kernel served (`FetchRecords`) and stored (`rec/` and `env/` puts) for one attempt (module docs).
#[derive(Clone, Copy, Debug)]
pub struct ServedSet<'a> {
    /// Every served record, strictly ascending by record ID.
    pub records: &'a [ServedRecord],
    /// Every `rec/` part the attempt put (stored or found identical), strictly ascending by key.
    pub rec: &'a [RecObject],
    /// (S4.18 T2-1e-2) Every `env/` part the attempt put, strictly ascending by key.
    pub env: &'a [EnvObject],
}

#[cfg(test)]
#[path = "inventory_tests.rs"]
mod tests;
