//! SEAM-03 §3.4.4 / §3.6.10 `0x40` and `0x41` / SEAM-14 §3.14 (S4.7, WP-D3-07; the XO's format ruling of 13 November
//! 2026): the namespace FolderSecurity and SecurityDescriptor records, the hand-written prost mirror of
//! `schemas/records/md/folder-security.v1.proto`.
//!
//! - A FolderSecurity row (`bucket_id`, `exact_prefix:esc`) holds [`FolderSecurity`] (`schema_id` 0x032A, a pilot
//!   allocation in MD's `0x03xx` range): the descriptor it names, that descriptor's generation, and the folder's own
//!   `Folder` guard generation. Exact prefixes `a`, `a/` and `a/b` are distinct records (MVP §13 L985).
//! - A SecurityDescriptor row (`descriptor_id`) holds [`SecurityDescriptorBody`] (`schema_id` 0x032B): the SEAM-14 0.23
//!   canonical self-relative descriptor bytes, exactly as `nv_stx_auth::windows::SecurityDescriptor::from_self_relative`
//!   accepted them (binary, never SDDL), at most [`MAX_DESCRIPTOR_BYTES`]. MD never interprets ACEs (MVP §20 L1440):
//!   the PUT path validates the bytes before they reach CP-019; here they are only bounded.
//!
//! The lifecycle is decided here, pure, from the rows read for update ([`plan_put`], [`plan_delete`]); CP-019 writes
//! the plan, the (b2) guard bump and the `NsPolicy` guard bump in one namespace transaction:
//! - **Create** (no record at the prefix): a new descriptor record (the caller's storage-minted `DescriptorId`,
//!   generation 1) and a folder record at descriptor generation 1, guard generation 1.
//! - **Replace** (a record at the prefix, other bytes): the same `DescriptorId`, its generation + 1, and the folder
//!   record's `descriptor_generation` + 1 and `guard_generation` + 1. The bytes equal to the stored ones change nothing.
//! - **Delete**: both records go.
//! - **(b2)** (SEAM-03 §3.8 "Guarding absence"): a create or a delete also bumps the `guard_generation` of the nearest
//!   explicit ancestor's FolderSecurity record read in the same transaction or, with none, `BucketPolicy(bucket)` on
//!   all S stripes ([`AncestorBump`]). A replace bumps only its own record (SEAM-14 §3.12).
//! - **Ancestors** ([`ancestor_candidates`]): with the folder separator `/` (SEAM-14 §3.14), the candidate explicit
//!   ancestors of an exact prefix are its strict prefixes that end in `/`, nearest first (`a/b/c` has `a/b/` and `a/`;
//!   `a/` and `a` have none). The walk is bounded at [`MAX_EXPLICIT_ANCESTORS`] candidates: a prefix with more is
//!   refused, never truncated (SEAM-14 §3.14 "≤ 64 explicit ancestors"; the candidate bound is stricter and keeps the
//!   reads one transaction bounds).
//!
//! The tenant and namespace are the value header's (INV-MD-05): another namespace's record of the same bucket ID and
//! prefix is another key, so it is never read under this scope (SEAM-14 INV-AUZ-26).

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the FolderSecurity body (pilot allocation; 0x0329 is the SID lookup row's).
pub const FOLDER_SECURITY_SCHEMA_ID: u16 = 0x032A;
/// `schema_id` of the SecurityDescriptor body (pilot allocation).
pub const SECURITY_DESCRIPTOR_SCHEMA_ID: u16 = 0x032B;
/// `schema_version` of both bodies.
pub const FOLDER_SECURITY_SCHEMA_VERSION: u16 = 1;
/// The largest canonical descriptor a SecurityDescriptor `0x41` body holds: 60 KiB, SEAM-03 §3.6.10's bound. SEAM-14
/// §3.14 says 64 KiB for `SecurityDescriptor.canonical`; the daily docs PR settles the number, and until then the
/// smaller one is kept (fail closed). Enforced at decode ([`SecurityDescriptorBody`]'s `check`) and on the PUT path.
pub const MAX_DESCRIPTOR_BYTES: usize = 61_440;
/// The longest exact prefix: an S3 object key's bound (SEAM-07 INV-S3-10, 1,024 bytes).
pub const MAX_PREFIX_BYTES: usize = 1_024;
/// The most candidate explicit ancestors one folder-security write walks (SEAM-14 §3.14, ≤ 64).
pub const MAX_EXPLICIT_ANCESTORS: usize = 64;
/// The folder separator (SEAM-14 §3.14).
pub const FOLDER_SEPARATOR: u8 = b'/';

/// Whether `prefix` can name a FolderSecurity record: 1..=[`MAX_PREFIX_BYTES`] bytes.
#[must_use]
pub fn is_exact_prefix(prefix: &[u8]) -> bool {
    (1..=MAX_PREFIX_BYTES).contains(&prefix.len())
}

/// The ancestor walk would pass [`MAX_EXPLICIT_ANCESTORS`] (`MD_BOUND_EXCEEDED`), or the prefix names no record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AncestorRefused {
    /// The prefix is empty or over [`MAX_PREFIX_BYTES`].
    Prefix,
    /// More than [`MAX_EXPLICIT_ANCESTORS`] candidate ancestors.
    TooDeep,
}

/// The candidate explicit ancestors of `prefix`, nearest first: every strict prefix ending in [`FOLDER_SEPARATOR`]
/// (module docs).
///
/// # Errors
/// [`AncestorRefused::Prefix`] for a prefix that names no record; [`AncestorRefused::TooDeep`] for one with more than
/// [`MAX_EXPLICIT_ANCESTORS`] candidates (refused, never truncated).
pub fn ancestor_candidates(prefix: &[u8]) -> Result<Vec<&[u8]>, AncestorRefused> {
    if !is_exact_prefix(prefix) {
        return Err(AncestorRefused::Prefix);
    }
    let last = prefix.len().saturating_sub(1);
    let mut out = Vec::new();
    for (i, b) in prefix.iter().enumerate().rev() {
        // a strict prefix: the separator is not the prefix's own last byte
        if *b == FOLDER_SEPARATOR && i < last {
            // at most 64 explicit ancestors, refused past it, never truncated (SEAM-14 §3.14)
            if out.len() == MAX_EXPLICIT_ANCESTORS {
                return Err(AncestorRefused::TooDeep);
            }
            out.push(prefix.get(..=i).unwrap_or_default());
        }
    }
    Ok(out)
}

/// FolderSecurity body (SEAM-14 `folder-security.v1`, SEAM-03 §3.6.10), family `0x40`, keyed `(bucket_id,
/// exact_prefix)`.
///
/// Tags 4 (`nearest_explicit_ancestor`) and 5 (`inherited_from`) are RESERVED (`reserved 4, 5;` in
/// `folder-security.v1.proto`): this release never writes them, and a body carrying either is not canonical here and is
/// refused at decode (R4), never stripped.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FolderSecurity {
    /// The SecurityDescriptor `0x41` record this folder names, a `DescriptorId` (SEAM-02 0x00D7), 16 B, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub descriptor_id: Vec<u8>,
    /// That descriptor record's `generation`, >= 1.
    #[prost(uint64, tag = "2")]
    pub descriptor_generation: u64,
    /// The folder's `Folder(ns, bucket, prefix)` guard generation (SEAM-14 §3.12), >= 1; + 1 on every change and on
    /// every (b2) bump a descendant's create or delete makes.
    #[prost(uint64, tag = "3")]
    pub guard_generation: u64,
}

impl Body for FolderSecurity {
    const SCHEMA_ID: u16 = FOLDER_SECURITY_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.descriptor_id,
            "folder descriptor_id is not a 16-byte non-zero id",
        )?;
        if self.descriptor_generation == 0 {
            return Err(bad("folder descriptor_generation is 0"));
        }
        if self.guard_generation == 0 {
            return Err(bad("folder guard_generation is 0"));
        }
        Ok(())
    }
}

/// SecurityDescriptor body (SEAM-14 `security-descriptor.v1`, SEAM-03 §3.6.10), family `0x41`, keyed
/// `(descriptor_id)`.
///
/// Tags 4-9 are RESERVED (`reserved 4 to 9;`: owner, digest, descriptor_version, inherited_from, inherited_generation,
/// materialization_state): never written, and refused at decode (R4).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct SecurityDescriptorBody {
    /// The `DescriptorId` (SEAM-02 0x00D7), 16 B, never all-zero; equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub descriptor_id: Vec<u8>,
    /// 1 on create, + 1 on every replace.
    #[prost(uint64, tag = "2")]
    pub generation: u64,
    /// The SEAM-14 0.23 canonical self-relative descriptor, 1..=[`MAX_DESCRIPTOR_BYTES`] bytes; MD never parses it.
    #[prost(bytes = "vec", tag = "3")]
    pub canonical: Vec<u8>,
}

impl core::fmt::Debug for SecurityDescriptorBody {
    // SEAM-18 INV-TEL-10: a descriptor's SIDs are tenant data; only its length shows
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecurityDescriptorBody")
            .field("generation", &self.generation)
            .field("canonical_len", &self.canonical.len())
            .finish_non_exhaustive()
    }
}

impl Body for SecurityDescriptorBody {
    const SCHEMA_ID: u16 = SECURITY_DESCRIPTOR_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.descriptor_id,
            "descriptor descriptor_id is not a 16-byte non-zero id",
        )?;
        if self.generation == 0 {
            return Err(bad("descriptor generation is 0"));
        }
        // SEAM-03 INV-MD-38: the §3.6.10 bound holds at decode too, so a stored body past it is never read
        if self.canonical.is_empty() || self.canonical.len() > MAX_DESCRIPTOR_BYTES {
            return Err(bad("descriptor canonical is not 1..=61440 bytes"));
        }
        Ok(())
    }
}

/// Why a folder-security write is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderRefused {
    /// A delete of a prefix with no record (the concealed not found).
    NotFound,
    /// A stored row breaks the lifecycle (a folder whose descriptor record is missing or at another generation).
    Inconsistent,
    /// A generation would pass `u64::MAX`.
    Exhausted,
}

/// The second guard a create or delete bumps (SEAM-03 §3.8 (b2)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AncestorBump {
    /// A replace: no second guard.
    None,
    /// The nearest explicit ancestor's FolderSecurity record at `prefix`, rewritten as `record` (its guard + 1).
    Folder {
        /// The ancestor's exact prefix.
        prefix: Vec<u8>,
        /// The ancestor's record after the bump.
        record: FolderSecurity,
    },
    /// No explicit ancestor: `BucketPolicy(bucket)` on all S stripes.
    BucketPolicy,
}

/// The rows one folder-security write puts, decided from the rows read for update: everything a commit writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderPlan {
    /// The folder row to put, or `None` to delete it.
    pub folder: Option<FolderSecurity>,
    /// The descriptor row to put (create or replace); `None` on a delete.
    pub descriptor: Option<SecurityDescriptorBody>,
    /// On a delete, the descriptor row to delete (the folder's `descriptor_id`).
    pub delete_descriptor: Option<[u8; 16]>,
    /// The (b2) bump.
    pub bump: AncestorBump,
}

fn check_current(
    folder: Option<&FolderSecurity>,
    descriptor: Option<&SecurityDescriptorBody>,
) -> Result<(), FolderRefused> {
    // a folder row's descriptor row exists at the generation it names (both are written in one transaction)
    match (folder, descriptor) {
        (None, _) => Ok(()),
        (Some(f), Some(d))
            if d.descriptor_id == f.descriptor_id && d.generation == f.descriptor_generation =>
        {
            Ok(())
        }
        (Some(_), _) => Err(FolderRefused::Inconsistent),
    }
}

fn bump_of(ancestor: Option<(&[u8], &FolderSecurity)>) -> Result<AncestorBump, FolderRefused> {
    Ok(match ancestor {
        // SEAM-03 INV-MD-16: (b2), the nearest explicit ancestor's guard, read in this transaction
        Some((prefix, a)) => AncestorBump::Folder {
            prefix: prefix.to_vec(),
            record: FolderSecurity {
                guard_generation: a
                    .guard_generation
                    .checked_add(1)
                    .ok_or(FolderRefused::Exhausted)?,
                ..a.clone()
            },
        },
        None => AncestorBump::BucketPolicy,
    })
}

/// The plan of a create or replace. `folder` is the prefix's row and `descriptor` its descriptor row (when `folder`
/// is some), both read for update; `ancestor` the nearest explicit ancestor's row and prefix, read for update in the
/// same transaction (consulted on a create only); `new_descriptor` the storage-minted `DescriptorId` a create uses;
/// `canonical` the validated canonical bytes.
///
/// `Ok(None)`: the stored descriptor already holds exactly `canonical`, so nothing is written.
///
/// # Errors
/// [`FolderRefused::Inconsistent`] for a broken stored pair; [`FolderRefused::Exhausted`] for a generation at its end.
pub fn plan_put(
    folder: Option<&FolderSecurity>,
    descriptor: Option<&SecurityDescriptorBody>,
    ancestor: Option<(&[u8], &FolderSecurity)>,
    new_descriptor: [u8; 16],
    canonical: &[u8],
) -> Result<Option<FolderPlan>, FolderRefused> {
    check_current(folder, descriptor)?;
    match (folder, descriptor) {
        (Some(f), Some(d)) => {
            if d.canonical == canonical {
                return Ok(None);
            }
            let generation = d
                .generation
                .checked_add(1)
                .ok_or(FolderRefused::Exhausted)?;
            let guard_generation = f
                .guard_generation
                .checked_add(1)
                .ok_or(FolderRefused::Exhausted)?;
            Ok(Some(FolderPlan {
                folder: Some(FolderSecurity {
                    descriptor_id: f.descriptor_id.clone(),
                    descriptor_generation: generation,
                    guard_generation,
                }),
                descriptor: Some(SecurityDescriptorBody {
                    descriptor_id: d.descriptor_id.clone(),
                    generation,
                    canonical: canonical.to_vec(),
                }),
                delete_descriptor: None,
                bump: AncestorBump::None,
            }))
        }
        // check_current refused a folder without its descriptor
        (Some(_), None) => Err(FolderRefused::Inconsistent),
        (None, _) => Ok(Some(FolderPlan {
            folder: Some(FolderSecurity {
                descriptor_id: new_descriptor.to_vec(),
                descriptor_generation: 1,
                guard_generation: 1,
            }),
            descriptor: Some(SecurityDescriptorBody {
                descriptor_id: new_descriptor.to_vec(),
                generation: 1,
                canonical: canonical.to_vec(),
            }),
            delete_descriptor: None,
            bump: bump_of(ancestor)?,
        })),
    }
}

/// The plan of a delete: the folder row and its descriptor row go, with the (b2) bump.
///
/// # Errors
/// [`FolderRefused::NotFound`] when the prefix has no record; [`FolderRefused::Inconsistent`] for a broken pair;
/// [`FolderRefused::Exhausted`] for an ancestor guard at its end.
pub fn plan_delete(
    folder: Option<&FolderSecurity>,
    descriptor: Option<&SecurityDescriptorBody>,
    ancestor: Option<(&[u8], &FolderSecurity)>,
) -> Result<FolderPlan, FolderRefused> {
    let Some(f) = folder else {
        return Err(FolderRefused::NotFound);
    };
    check_current(folder, descriptor)?;
    let id: [u8; 16] = f
        .descriptor_id
        .as_slice()
        .try_into()
        .map_err(|_| FolderRefused::Inconsistent)?;
    Ok(FolderPlan {
        folder: None,
        descriptor: None,
        delete_descriptor: Some(id),
        bump: bump_of(ancestor)?,
    })
}

#[cfg(test)]
#[path = "folder_security_tests.rs"]
mod tests;
