//! S4.7 (WP-D3-07; SEAM-03 §3.16 `ReadPolicyState` [PROPOSED], agreed with the SEAM-03 owner, XO ruling of 13 November
//! 2026): the folder half of `ReadPolicyState`, which lets nv-stx-lb apply the Windows ACL layer (SEAM-14 §3.10 L3) to
//! a GetObject or HeadObject.
//!
//! - **Request** (field 6, `folder_prefixes`): the candidate explicit ancestors of ONE object key, every strict prefix
//!   of the key that ends in `/` ([`folder_chain`]), in strictly increasing length, each a prefix of the next, at most
//!   [`FOLDER_PREFIXES_MAX`]. Any other list is outside the fixed shape. Still a point read per prefix: no scan, no
//!   enumeration. A key with more candidates is refused by nv-stx-lb before it sends anything, never decided on a
//!   partial set.
//! - **Gate** (answer field 8, `bucket_has_folders`): the answered bucket's `BucketRecord.folders_ever`. The broker
//!   reads folders and identity rows only when it is true; otherwise the answer carries no folder and no mapping, even
//!   for a non-empty request (the hot path reads exactly what it read before).
//! - **Answer** (field 9, `folders`): with the gate open, one [`FolderAnswer`] per requested prefix, positionally, in
//!   request order: `Present` with the FolderSecurity `0x40` row's descriptor and guard generations, or `Absent`
//!   (discovery only, never bound, SEAM-14 OD-AUZ-28 (b)). Only the nearest `Present` ancestor (the last in request
//!   order) carries its SecurityDescriptor `0x41` `{generation, canonical}`, at most 60 KiB, at the folder's
//!   `descriptor_generation`.
//! - **Caller** (field 10, `caller_mapping`): the verified principal's IdentityMapping subject row (`0x07`) and its SID
//!   lookup row (`0xFF`), read only when at least one prefix is `Present`; no request field names a principal or SID.
//!   Groups are not held.
use core::num::NonZeroU64;

use nv_stx_types::FolderPrefix;
use nv_stx_types::id::DescriptorId;

use super::ShapeReject;
use crate::records::folder_security::{FOLDER_SEPARATOR, MAX_DESCRIPTOR_BYTES, is_exact_prefix};
use crate::records::identity_mapping::is_binary_sid;

/// §3.16 `ReadPolicyState.folder_prefixes`: at most 128 candidate ancestors of one key (S4.7, XO ruling).
pub const FOLDER_PREFIXES_MAX: usize = 128;

const OP: &str = "ReadPolicyState";

fn reject(why: &'static str) -> ShapeReject {
    ShapeReject::shape(OP, why)
}

/// Why a key's candidate ancestors cannot be sent: it has more than [`FOLDER_PREFIXES_MAX`] of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainTooLong;

/// The candidate explicit ancestors of object `key`: every strict prefix of the key that ends in
/// [`FOLDER_SEPARATOR`], shortest first (`a/b/c` has `a/` and `a/b/`; `a` has none, and `a/` has none, the key itself
/// never being its own ancestor). The order and the rule are the ones the broker checks ([`check_chain`]).
///
/// # Errors
/// [`ChainTooLong`] for a key with more than [`FOLDER_PREFIXES_MAX`] candidates: refused, never truncated.
pub fn folder_chain(key: &[u8]) -> Result<Vec<FolderPrefix>, ChainTooLong> {
    let last = key.len().saturating_sub(1);
    let mut out = Vec::new();
    for (i, b) in key.iter().enumerate() {
        // a strict prefix: the separator is not the key's own last byte
        if *b == FOLDER_SEPARATOR && i < last {
            // SEAM-14 §3.14: the decision never rests on a partial ancestor set
            if out.len() == FOLDER_PREFIXES_MAX {
                return Err(ChainTooLong);
            }
            let p = key
                .get(..=i)
                .and_then(|p| FolderPrefix::new(p).ok())
                .ok_or(ChainTooLong)?;
            out.push(p);
        }
    }
    Ok(out)
}

/// Whether `prefixes` is one key's ancestor chain: at most [`FOLDER_PREFIXES_MAX`], each 1..=1,024 bytes, strictly
/// increasing in length and each a prefix of the next (so no duplicates).
pub(crate) fn check_chain(prefixes: &[FolderPrefix]) -> Result<(), ShapeReject> {
    // SEAM-03 INV-MD-34: a fixed-shape point read per prefix; the bound holds before any read
    if prefixes.len() > FOLDER_PREFIXES_MAX {
        return Err(reject("more than 128 folder prefixes"));
    }
    if !prefixes.iter().all(|p| is_exact_prefix(p.as_bytes())) {
        return Err(reject("a folder prefix is not 1..=1024 bytes"));
    }
    // SEAM-03 INV-MD-34: ONE key's chain only, never an enumeration of a bucket's prefixes
    let chained = prefixes.windows(2).all(|w| match w {
        [a, b] => a.as_bytes().len() < b.as_bytes().len() && b.as_bytes().starts_with(a.as_bytes()),
        _ => true,
    });
    if !chained {
        return Err(reject(
            "the folder prefixes are not one key's ancestor chain",
        ));
    }
    Ok(())
}

/// What the FolderSecurity `0x40` row at one requested prefix holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderRead {
    /// An explicit folder: the descriptor it names and its own `Folder` guard generation.
    Present {
        descriptor_id: DescriptorId,
        descriptor_generation: NonZeroU64,
        guard_generation: NonZeroU64,
    },
    /// No record at that prefix: discovery only, never bound (SEAM-14 OD-AUZ-28 (b)).
    Absent,
}

/// The nearest explicit ancestor's SecurityDescriptor `0x41` row: its generation and canonical self-relative bytes.
/// `Debug` shows the length only (a descriptor's SIDs are tenant data).
#[derive(Clone, PartialEq, Eq)]
pub struct FolderDescriptor {
    pub generation: NonZeroU64,
    /// 1..=[`MAX_DESCRIPTOR_BYTES`] bytes; MD never parses them.
    pub canonical: Vec<u8>,
}

impl core::fmt::Debug for FolderDescriptor {
    // SEAM-18 INV-TEL-10: a descriptor's SIDs are tenant data; only its length shows
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FolderDescriptor")
            .field("generation", &self.generation)
            .field("canonical_len", &self.canonical.len())
            .finish()
    }
}

/// One requested prefix's answer, in request order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderAnswer {
    pub read: FolderRead,
    /// `Some` on the nearest `Present` ancestor only.
    pub descriptor: Option<FolderDescriptor>,
}

/// The caller's SID lookup row (`0xFF`, the mapping's SID) as the broker read it beside the subject row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidRowState {
    /// Wire 1: `Active` and naming the caller.
    Active,
    /// Wire 2: `Retired`.
    Retired,
    /// Wire 3: naming another subject.
    OtherSubject,
    /// Wire 4: no SID lookup row.
    Absent,
}

impl SidRowState {
    /// The wire code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Active => 1,
            Self::Retired => 2,
            Self::OtherSubject => 3,
            Self::Absent => 4,
        }
    }

    /// The state of a wire code.
    ///
    /// # Errors
    /// A `ShapeReject` for 0 and every unlisted code.
    pub fn from_code(c: u32) -> Result<Self, ShapeReject> {
        // SEAM-03 INV-MD-38: 0 and unknown codes are refused, never read as a default state
        match c {
            1 => Ok(Self::Active),
            2 => Ok(Self::Retired),
            3 => Ok(Self::OtherSubject),
            4 => Ok(Self::Absent),
            _ => Err(reject("sid_row unspecified or unknown")),
        }
    }
}

/// The verified caller's IdentityMapping subject row (`0x07`, subject kind Principal) and its SID row's state, read
/// at the answer's one timestamp. `Debug` redacts the SID (tenant data).
#[derive(Clone, PartialEq, Eq)]
pub struct CallerSidMapping {
    /// The subject row's SID, MS-DTYP binary form.
    pub sid: Vec<u8>,
    pub sid_row: SidRowState,
    pub valid_from_ms: u64,
    /// 0 = no end.
    pub valid_until_ms: u64,
}

impl core::fmt::Debug for CallerSidMapping {
    // SEAM-18 INV-TEL-10: a SID is tenant data; only its length shows
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerSidMapping")
            .field("sid_len", &self.sid.len())
            .field("sid_row", &self.sid_row)
            .field("valid_from_ms", &self.valid_from_ms)
            .field("valid_until_ms", &self.valid_until_ms)
            .finish()
    }
}

impl CallerSidMapping {
    /// The subject row's rules (identity-mapping body `check`): a binary SID, `valid_from_ms` ≥ 1 and an end of 0 or
    /// after it.
    pub(crate) fn check_shape(&self) -> Result<(), ShapeReject> {
        if !is_binary_sid(&self.sid) {
            return Err(reject("caller_mapping sid is not a binary SID"));
        }
        if self.valid_from_ms == 0
            || (self.valid_until_ms != 0 && self.valid_until_ms <= self.valid_from_ms)
        {
            return Err(reject("caller_mapping validity is not an interval"));
        }
        Ok(())
    }
}

/// The folder rules of an answer against its request (module docs): the gate, one answer per requested prefix in
/// order, the descriptor on the nearest `Present` only and at its generation, and a caller mapping only beside a
/// `Present` folder.
pub(crate) fn check_folders(
    has_bucket: bool,
    bucket_has_folders: bool,
    folders: &[FolderAnswer],
    caller: Option<&CallerSidMapping>,
    requested: &[FolderPrefix],
) -> Result<(), ShapeReject> {
    // SEAM-03 INV-MD-34: the flag travels with an answered bucket only, and a closed gate answers nothing
    if bucket_has_folders && !has_bucket {
        return Err(reject("bucket_has_folders without an answered bucket"));
    }
    if !bucket_has_folders {
        if !folders.is_empty() || caller.is_some() {
            return Err(reject("folder state behind a closed gate"));
        }
        return Ok(());
    }
    // SEAM-03 INV-MD-34: every requested prefix exactly once, in request order, and no other
    if folders.len() != requested.len() {
        return Err(reject("a folder answer per requested prefix"));
    }
    let nearest = folders
        .iter()
        .rposition(|f| matches!(f.read, FolderRead::Present { .. }));
    for (i, f) in folders.iter().enumerate() {
        match (Some(i) == nearest, &f.descriptor, f.read) {
            (false, None, _) => {}
            (false, Some(_), _) => {
                return Err(reject(
                    "a descriptor on a folder that is not the nearest present one",
                ));
            }
            (true, None, _) => {
                return Err(reject("the nearest present folder without its descriptor"));
            }
            (
                true,
                Some(d),
                FolderRead::Present {
                    descriptor_generation,
                    ..
                },
            ) => {
                // SEAM-03 INV-MD-38: the §3.6.10 bound (reused from the 0x41 record) holds at decode
                if d.canonical.is_empty() || d.canonical.len() > MAX_DESCRIPTOR_BYTES {
                    return Err(reject("folder descriptor canonical is not 1..=61440 bytes"));
                }
                // SEAM-14 INV-AUZ-27: a descriptor at another generation than its folder names is stale or torn
                if d.generation != descriptor_generation {
                    return Err(reject(
                        "folder descriptor generation differs from the folder's descriptor_generation",
                    ));
                }
            }
            (true, Some(_), FolderRead::Absent) => {
                return Err(reject("a descriptor on an absent folder"));
            }
        }
    }
    // SEAM-03 INV-MD-34: identity rows are read only when a folder applies
    if let Some(c) = caller {
        if nearest.is_none() {
            return Err(reject("a caller mapping with no present folder"));
        }
        c.check_shape()?;
    }
    Ok(())
}
