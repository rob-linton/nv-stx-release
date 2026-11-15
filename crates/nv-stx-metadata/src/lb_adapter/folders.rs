//! S4.7 (WP-D3-07; SEAM-03 §3.16 `ReadPolicyState` [PROPOSED], agreed with the SEAM-03 owner, XO ruling of 13 November
//! 2026): the folder half of `ReadPolicyState`, which lets nv-stx-lb apply the Windows ACL layer (SEAM-14 §3.10 L3) to
//! a GetObject or HeadObject.
//!
//! - **Request** (fields 6 `folder_key` and 7 `folder_lengths`, the SEAM-03/SEAM-08 owners' ruling (B) of 13 November
//!   2026): ONE object key, once, and the lengths of its candidate explicit ancestors ([`FolderChain`]): each
//!   ancestor is `key[..len]`. The lengths are strictly increasing, each at most the key's length and ending at a `/`
//!   (`key[len - 1] == b'/'`), at most [`FOLDER_PREFIXES_MAX`]; the key is at most 1,024 bytes of UTF-8, present
//!   exactly when a length is. Any other pair is malformed, never clamped. Still a point read per prefix: no scan, no
//!   enumeration. nv-stx-lb sends every strict prefix of the key ending in `/`; a key with more candidates is never
//!   sent a partial set (the lb refuses it in a bucket that has folders).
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
//! - **Owner** (S4.7 task 3, "owner-at-GET"; request field 8 `version_id`, answer field 12 `caller_is_owner`, the
//!   SEAM-14 owner's ruling "compare principals, not SIDs", which replaced the owner's mapping rows the SEAM-03 owner
//!   refused): whether the `owner_principal` of the version `version_id` names (absent: the current version) is the
//!   caller's principal, compared under the caller mapping's conditions (a `Present` folder, the same snapshot and
//!   namespace). No identity row of the owner is read. A request names a version only beside a non-empty chain.
//!   (The SEAM-14 rule, the existence-oracle fix) No object (no head, the selector finds no version, a token naming
//!   none) is `false`, "Other", so a missing key decides as another's key does; a delete marker compares its own owner.
//!   Absent is the read-error fallback only, and it is never `false`: the owner is then unknown, never guessed.
//! - **Container** (S4.7 folder ACL slice C, request field 9 `container`, the SEAM-03 owner's ruling of 16 November
//!   2026): a delimiter listing of prefix `P` (ending in `/`) asks `P`'s own chain, every prefix of `P` ending in `/`
//!   INCLUDING `P` ([`FolderChain::container_of`]), with the same one-batch point reads and the nearest present
//!   folder's descriptor and the caller's mapping. No owner and no version is read: fields 12-14 are never answered.
//!   A container with a `version_id`, or a `P` not ending in `/` (or a chain that is not exactly `P`'s), is refused
//!   `MD_KEY_MALFORMED` before any read ([`ShapeReject::is_key_malformed`]).
//! - **Pin** (S4.7 task 3, the answer oneof of field 13 `evaluated_generation` and field 14 `evaluated_none`, the
//!   orchestrator's MAJOR M1 fix, shape agreed with the SEAM-03 owner): what the head selected for the owner
//!   comparison, present exactly when field 12 is and the version was selected through the head (no `version_id`: the
//!   head's current version; `Null`: its null version or the unversioned-current rule). Field 13 is that version's
//!   `InternalGenerationId` (an object or a delete marker); field 14 (`true` only) says the head selected nothing, beside
//!   `false` only. Absent for a `Versioned` token, which already names its generation. Gated like field 12. nv-stx-lb
//!   pins it into `ResolveRead` (request oneof field 8 `expected_generation` / field 9 `expected_none`), so what it
//!   serves is what the owner was compared on, or nothing.
use core::num::NonZeroU64;

use nv_stx_types::FolderPrefix;
use nv_stx_types::id::DescriptorId;

use super::ShapeReject;
use crate::records::folder_security::{FOLDER_SEPARATOR, MAX_DESCRIPTOR_BYTES, MAX_PREFIX_BYTES};
use crate::records::identity_mapping::is_binary_sid;

/// §3.16 `ReadPolicyState.folder_lengths`: at most 128 candidate ancestors of one key (S4.7, XO ruling).
pub const FOLDER_PREFIXES_MAX: usize = 128;
/// §3.16 `ReadPolicyState.folder_key`: an object key, at most 1,024 bytes (the longest FolderSecurity prefix).
pub const FOLDER_KEY_MAX: usize = MAX_PREFIX_BYTES;

const OP: &str = "ReadPolicyState";

fn reject(why: &'static str) -> ShapeReject {
    ShapeReject::shape(OP, why)
}

/// Why a key's candidate ancestors cannot be sent: it has more than [`FOLDER_PREFIXES_MAX`] of them (or it is no
/// object key at all: over 1,024 bytes or not UTF-8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainTooLong;

/// One object key's candidate explicit ancestors as `ReadPolicyState` carries them (fields 6 and 7): the key once and
/// the length of each ancestor, shortest first; ancestor `i` is `key[..lengths[i]]`. The fields are private, so every
/// value holds the module's request rules: it is built only by [`FolderChain::of`] (nv-stx-lb) or
/// [`FolderChain::from_wire`] (the broker's decode). The default is the empty chain (nothing asked).
///
/// (S4.7 folder ACL slice C, request field 9 `container`, the SEAM-03 owner's ruling of 16 November 2026) A container
/// chain ([`FolderChain::container_of`], [`FolderChain::container_from_wire`]) is a listed prefix `P` ending in `/`
/// and every prefix of it ending in `/`, `P` itself INCLUDED (the self-exclusion of [`FolderChain::of`] is lifted on
/// this path only): the nearest present one is `P`'s own folder or its nearest explicit ancestor. It reads no owner
/// and no version.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FolderChain {
    key: Vec<u8>,
    lengths: Vec<u16>,
    container: bool,
}

impl core::fmt::Debug for FolderChain {
    // SEAM-18 INV-TEL-10: an object key is customer data; only its length and the count show
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FolderChain")
            .field("key_len", &self.key.len())
            .field("count", &self.lengths.len())
            .field("container", &self.container)
            .finish()
    }
}

impl FolderChain {
    /// (S4.7 folder ACL slice C) The container chain of listed prefix `prefix`: every prefix of it that ends in
    /// [`FOLDER_SEPARATOR`], shortest first, `prefix` itself last (`a/b/` has `a/` and `a/b/`).
    ///
    /// # Errors
    /// [`ChainTooLong`] for a prefix that is no container (empty, or not ending in `/`), one over [`FOLDER_KEY_MAX`]
    /// bytes or not UTF-8, and one with more than [`FOLDER_PREFIXES_MAX`] separators: refused, never truncated.
    pub fn container_of(prefix: &[u8]) -> Result<Self, ChainTooLong> {
        if prefix.last() != Some(&FOLDER_SEPARATOR)
            || prefix.len() > FOLDER_KEY_MAX
            || core::str::from_utf8(prefix).is_err()
        {
            return Err(ChainTooLong);
        }
        let mut lengths = Vec::new();
        for (i, b) in prefix.iter().enumerate() {
            if *b == FOLDER_SEPARATOR {
                // (SEAM-14 §3.14) the decision never rests on a partial ancestor set
                if lengths.len() == FOLDER_PREFIXES_MAX {
                    return Err(ChainTooLong);
                }
                lengths.push(u16::try_from(i.saturating_add(1)).map_err(|_| ChainTooLong)?);
            }
        }
        Ok(Self {
            key: prefix.to_vec(),
            lengths,
            container: true,
        })
    }

    /// (S4.7 folder ACL slice C) The container chain a request carries with field 9 set: the chain rules of
    /// [`FolderChain::from_wire`], and then the container's own (the SEAM-03 owner's ruling): `folder_key` is a listed
    /// prefix ending in `/`, and the lengths are exactly [`FolderChain::container_of`]'s, the prefix itself included.
    ///
    /// # Errors
    /// A `ShapeReject`, [`ShapeReject::is_key_malformed`] for the container's own rules (`MD_KEY_MALFORMED`).
    pub fn container_from_wire(key: Vec<u8>, lengths: &[u32]) -> Result<Self, ShapeReject> {
        // SEAM-03 INV-MD-34: (the SEAM-03 owner's ruling) a container is a prefix ending in '/': else nothing is read
        if key.last() != Some(&FOLDER_SEPARATOR) {
            return Err(ShapeReject::key(OP, "a container prefix not ending in '/'"));
        }
        let chain = Self::from_wire(key, lengths)?;
        // SEAM-03 INV-MD-34: the listed prefix and each of its own prefixes, once: the nearest present is never chosen
        // from a partial set
        match Self::container_of(&chain.key) {
            Ok(whole) if whole.lengths == chain.lengths => Ok(whole),
            _ => Err(ShapeReject::key(
                OP,
                "a container chain that is not the listed prefix's own prefixes",
            )),
        }
    }

    /// (S4.7 folder ACL slice C, request field 9) Whether this is a listed prefix's container chain (the prefix itself
    /// included, no owner read) rather than an object key's ancestors.
    #[must_use]
    pub fn is_container(&self) -> bool {
        self.container
    }

    /// The candidate explicit ancestors of object `key`: every strict prefix of the key that ends in
    /// [`FOLDER_SEPARATOR`], shortest first (`a/b/c` has `a/` and `a/b/`; `a` has none, and `a/` has none, the key
    /// itself never being its own ancestor). A key with none is the empty chain (the key is not kept). The object path
    /// keeps this exclusion; only a listing's [`FolderChain::container_of`] includes the prefix itself (S4.7 slice C).
    ///
    /// # Errors
    /// [`ChainTooLong`] for a key with more than [`FOLDER_PREFIXES_MAX`] candidates, refused and never truncated, and
    /// for a key the request cannot carry (over [`FOLDER_KEY_MAX`] bytes, or not UTF-8).
    pub fn of(key: &[u8]) -> Result<Self, ChainTooLong> {
        let last = key.len().saturating_sub(1);
        let mut lengths = Vec::new();
        for (i, b) in key.iter().enumerate() {
            // a strict prefix: the separator is not the key's own last byte
            if *b == FOLDER_SEPARATOR && i < last {
                // (SEAM-14 §3.14) the decision never rests on a partial ancestor set
                if lengths.len() == FOLDER_PREFIXES_MAX {
                    return Err(ChainTooLong);
                }
                lengths.push(u16::try_from(i.saturating_add(1)).map_err(|_| ChainTooLong)?);
            }
        }
        if lengths.is_empty() {
            return Ok(Self::default());
        }
        if key.len() > FOLDER_KEY_MAX || core::str::from_utf8(key).is_err() {
            return Err(ChainTooLong);
        }
        Ok(Self {
            key: key.to_vec(),
            lengths,
            container: false,
        })
    }

    /// The chain a request's fields 6 and 7 carry, under the broker's rules (module docs): at most
    /// [`FOLDER_PREFIXES_MAX`] lengths, strictly increasing, each at most the key's length with `key[len - 1] == b'/'`;
    /// a key of at most [`FOLDER_KEY_MAX`] bytes of UTF-8, present exactly when a length is.
    ///
    /// # Errors
    /// A `ShapeReject` for anything else: malformed, never clamped.
    pub fn from_wire(key: Vec<u8>, lengths: &[u32]) -> Result<Self, ShapeReject> {
        // SEAM-03 INV-MD-34: a fixed-shape point read per prefix; the bounds hold before any prefix is formed
        if lengths.len() > FOLDER_PREFIXES_MAX {
            return Err(reject("more than 128 folder lengths"));
        }
        if key.len() > FOLDER_KEY_MAX {
            return Err(reject("folder_key above 1024 bytes"));
        }
        if key.is_empty() != lengths.is_empty() {
            return Err(reject(
                "a folder_key without folder_lengths, or lengths without a key",
            ));
        }
        // SEAM-02 INV-DM-21: an object key is UTF-8, so every prefix cut after a '/' is a FolderPrefix
        if core::str::from_utf8(&key).is_err() {
            return Err(reject("folder_key is not UTF-8"));
        }
        let mut out = Vec::with_capacity(lengths.len());
        let mut previous = 0_u32;
        for &len in lengths {
            // SEAM-03 INV-MD-34: ONE key's ancestors, shortest first, each once (so never an enumeration)
            if len <= previous {
                return Err(reject("folder_lengths are not strictly increasing"));
            }
            let end = usize::try_from(len).map_err(|_| reject("a folder length past the key"))?;
            match key.get(end.saturating_sub(1)) {
                Some(&FOLDER_SEPARATOR) if end <= key.len() => {}
                Some(_) => return Err(reject("a folder length does not end at a '/'")),
                None => return Err(reject("a folder length past the key")),
            }
            out.push(u16::try_from(len).map_err(|_| reject("a folder length past the key"))?);
            previous = len;
        }
        Ok(Self {
            key,
            lengths: out,
            container: false,
        })
    }

    /// The number of ancestors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lengths.len()
    }

    /// Whether no ancestor is asked for.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lengths.is_empty()
    }

    /// Field 6: the key (empty when no ancestor is asked for).
    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Field 7: each ancestor's length, shortest first.
    #[must_use]
    pub fn lengths(&self) -> &[u16] {
        &self.lengths
    }

    /// Ancestor `i`'s bytes, `key[..lengths[i]]`.
    #[must_use]
    pub fn prefix_bytes(&self, i: usize) -> Option<&[u8]> {
        let len = usize::from(*self.lengths.get(i)?);
        self.key.get(..len)
    }

    /// Ancestor `i` as a `FolderPrefix` (every ancestor of a chain is one: 1..=1,024 bytes of UTF-8).
    #[must_use]
    pub fn prefix(&self, i: usize) -> Option<FolderPrefix> {
        FolderPrefix::new(self.prefix_bytes(i)?).ok()
    }

    /// Every ancestor as a `FolderPrefix`, shortest first, one per length.
    #[must_use]
    pub fn prefixes(&self) -> Vec<FolderPrefix> {
        (0..self.len()).filter_map(|i| self.prefix(i)).collect()
    }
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

/// (S4.7 task 3) The owner comparison's rules against its answer: like the caller's mapping, answered only behind an
/// open gate and beside a `Present` folder, `true` and `false` alike. [`check_folders`] has already held the folder
/// rules.
pub(crate) fn check_caller_is_owner(
    bucket_has_folders: bool,
    folders: &[FolderAnswer],
    caller_is_owner: Option<bool>,
) -> Result<(), ShapeReject> {
    if caller_is_owner.is_none() {
        return Ok(());
    }
    // SEAM-03 INV-MD-34: the owner is read only when a folder applies, as the caller's rows are
    if !bucket_has_folders {
        return Err(reject("caller_is_owner behind a closed gate"));
    }
    if !folders
        .iter()
        .any(|f| matches!(f.read, FolderRead::Present { .. }))
    {
        return Err(reject("caller_is_owner with no present folder"));
    }
    Ok(())
}

/// (S4.7 task 3, the M1 pin) The rules of the answer's oneof (field 13 `evaluated_generation`, field 14
/// `evaluated_none`; the reasons name the oneof by field 13) against its answer and request: gated exactly like field 12
/// (an open gate and a `Present` folder), only beside a field 12, and never for a request naming a `Versioned` token
/// (whose generation is already pinned); `NoVersion` only beside `caller_is_owner = false` (no object has no owner).
/// [`check_caller_is_owner`] has already held field 12's rules.
pub(crate) fn check_evaluated_generation(
    bucket_has_folders: bool,
    folders: &[FolderAnswer],
    caller_is_owner: Option<bool>,
    evaluated: Option<super::EvaluatedSelection>,
    version_id: Option<nv_stx_types::PublicVersionId>,
) -> Result<(), ShapeReject> {
    let Some(evaluated) = evaluated else {
        return Ok(());
    };
    // SEAM-03 INV-MD-34: the pin travels only with the owner comparison it records
    if !bucket_has_folders {
        return Err(reject("evaluated_generation behind a closed gate"));
    }
    if !folders
        .iter()
        .any(|f| matches!(f.read, FolderRead::Present { .. }))
    {
        return Err(reject("evaluated_generation with no present folder"));
    }
    if caller_is_owner.is_none() {
        return Err(reject("evaluated_generation without caller_is_owner"));
    }
    if matches!(
        version_id,
        Some(nv_stx_types::PublicVersionId::Versioned(_))
    ) {
        return Err(reject("evaluated_generation for a named version"));
    }
    // SEAM-03 INV-MD-34: (the SEAM-14 "no object is Other" rule) nothing selected has no owner, never the caller
    if evaluated == super::EvaluatedSelection::NoVersion && caller_is_owner == Some(true) {
        return Err(reject("evaluated_none beside caller_is_owner true"));
    }
    Ok(())
}

/// The folder rules of an answer against its request (module docs): the gate, one answer per requested prefix in
/// order, the descriptor on the nearest `Present` only and at its generation, and a caller mapping only beside a
/// `Present` folder.
pub(crate) fn check_folders(
    has_bucket: bool,
    bucket_has_folders: bool,
    folders: &[FolderAnswer],
    caller: Option<&CallerSidMapping>,
    requested: usize,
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
    if folders.len() != requested {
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
