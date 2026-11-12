//! SEAM-03 §3.4.4 `0x07` / SEAM-14 §3.14 (S4.7, WP-D3-07 task 2): the namespace IdentityMapping rows. A subject row
//! (`subject_kind`, `subject_id`) holds [`IdentityMapping`] (`schema_id` 0x0328, a pilot allocation in MD's `0x03xx`
//! range); a SID lookup row (`0xFF`, the SID's MS-DTYP binary form) holds [`SidLookup`] (`schema_id` 0x0329).
//!
//! The lifecycle is decided here, pure, from the rows read for update ([`plan_put`], [`plan_delete`]); CP-019 writes
//! the plan with the `NsPolicy` guard bump in one namespace transaction:
//! - within a namespace a SID names at most one subject: a write whose SID row names another subject, `Active` or
//!   `Retired`, is [`MappingRefused::SidInUse`] (`AUZ_SID_IN_USE`);
//! - when a mapping is deleted or moves to another SID, the old SID row stays `Retired`: it is never deleted and never
//!   names another subject while the namespace exists, and it may return to `Active` only for the subject it names. An
//!   ACE naming a former subject's SID therefore never matches a new subject (ADMIN §3.1 L116).
//!
//! The tenant and namespace are the value header's (INV-MD-05): another namespace's rows are never read under this
//! scope, so the same SID in two namespaces is two keys (CT-AUZ-24).

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the subject-row body (pilot allocation).
pub const IDENTITY_MAPPING_SCHEMA_ID: u16 = 0x0328;
/// `schema_id` of the SID lookup row body (pilot allocation).
pub const SID_LOOKUP_SCHEMA_ID: u16 = 0x0329;
/// `schema_version` of both bodies.
pub const IDENTITY_MAPPING_SCHEMA_VERSION: u16 = 1;
/// The longest SID: revision, count, authority (8 bytes) and 15 sub-authorities (SEAM-14 `Sid`).
pub const MAX_SID_BYTES: usize = 68;
/// The most sub-authorities a SID carries (MS-DTYP §2.4.2.2).
pub const MAX_SUB_AUTHORITIES: u8 = 15;

/// A mapped subject's kind (SEAM-03 §3.4.4 `subject_kind`; append-only, an unknown code never decodes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum SubjectKind {
    /// A SEAM-02 `PrincipalId`.
    Principal = 1,
    /// A SEAM-02 `GroupId`.
    Group = 2,
}

impl SubjectKind {
    /// The kind of `code`; `None` for any other code.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Principal),
            2 => Some(Self::Group),
            _ => None,
        }
    }

    /// The wire code.
    #[must_use]
    pub fn code(self) -> u8 {
        self as u8
    }
}

/// A SID row's state (SEAM-03 §3.4.4; `0x00` invalid).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SidState {
    Active = 1,
    Retired = 2,
}

impl SidState {
    /// The state of `code`; `None` for any other code.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Active),
            2 => Some(Self::Retired),
            _ => None,
        }
    }
}

/// Whether `sid` is a SID in its MS-DTYP binary form: revision 1, 1..=15 sub-authorities, exactly `8 + 4n` bytes.
#[must_use]
pub fn is_binary_sid(sid: &[u8]) -> bool {
    match sid {
        // n ≤ 15, so 8 + 4n never overflows; checked anyway rather than trusted
        [1, n, ..] if (1..=MAX_SUB_AUTHORITIES).contains(n) => usize::from(*n)
            .checked_mul(4)
            .and_then(|b| b.checked_add(8))
            .is_some_and(|len| sid.len() == len),
        _ => false,
    }
}

/// IdentityMapping subject-row body (SEAM-14 `identity-mapping.v1`), family `0x07`, keyed `(subject_kind, subject_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IdentityMapping {
    /// A [`SubjectKind`] code; equal to the key's.
    #[prost(uint32, tag = "1")]
    pub subject_kind: u32,
    /// The PrincipalId or GroupId, 16 B; equal to the key's.
    #[prost(bytes = "vec", tag = "2")]
    pub subject_id: Vec<u8>,
    /// The mapped SID, MS-DTYP binary form ([`is_binary_sid`]).
    #[prost(bytes = "vec", tag = "3")]
    pub sid: Vec<u8>,
    #[prost(uint64, tag = "4")]
    pub valid_from_ms: u64,
    /// 0 = no end.
    #[prost(uint64, tag = "5")]
    pub valid_until_ms: u64,
    /// The administrator who wrote the mapping (provenance `Admin`), PrincipalId 16 B.
    #[prost(bytes = "vec", tag = "6")]
    pub admin: Vec<u8>,
    /// 1 on create, +1 on every change.
    #[prost(uint64, tag = "7")]
    pub generation: u64,
}

impl IdentityMapping {
    /// The body's [`SubjectKind`] (`check` has refused every other code).
    #[must_use]
    pub fn kind(&self) -> Option<SubjectKind> {
        SubjectKind::from_code(self.subject_kind)
    }
}

impl Body for IdentityMapping {
    const SCHEMA_ID: u16 = IDENTITY_MAPPING_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.kind().is_none() {
            return Err(bad("mapping subject_kind is not a SubjectKind code"));
        }
        id(
            &self.subject_id,
            "mapping subject_id is not a 16-byte non-zero id",
        )?;
        if !is_binary_sid(&self.sid) {
            return Err(bad("mapping sid is not a binary SID"));
        }
        if self.valid_from_ms == 0 {
            return Err(bad("mapping valid_from_ms is 0"));
        }
        if self.valid_until_ms != 0 && self.valid_until_ms <= self.valid_from_ms {
            return Err(bad("mapping valid_until_ms is not after valid_from_ms"));
        }
        id(&self.admin, "mapping admin is not a 16-byte non-zero id")?;
        if self.generation == 0 {
            return Err(bad("mapping generation is 0"));
        }
        Ok(())
    }
}

/// SID lookup row body, family `0x07`, keyed `(0xFF, sid)`: the subject the SID names, the generation of the mapping
/// that last wrote the row, and its state.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SidLookup {
    /// A [`SubjectKind`] code.
    #[prost(uint32, tag = "1")]
    pub subject_kind: u32,
    /// The PrincipalId or GroupId, 16 B.
    #[prost(bytes = "vec", tag = "2")]
    pub subject_id: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub mapping_generation: u64,
    /// A [`SidState`] code.
    #[prost(uint32, tag = "4")]
    pub state: u32,
}

impl SidLookup {
    /// The row's [`SidState`] (`check` has refused every other code).
    #[must_use]
    pub fn sid_state(&self) -> Option<SidState> {
        SidState::from_code(self.state)
    }

    /// Whether the row names `(kind, subject)`.
    #[must_use]
    pub fn names(&self, kind: SubjectKind, subject: &[u8; 16]) -> bool {
        self.subject_kind == u32::from(kind.code()) && self.subject_id.as_slice() == subject
    }
}

impl Body for SidLookup {
    const SCHEMA_ID: u16 = SID_LOOKUP_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if SubjectKind::from_code(self.subject_kind).is_none() {
            return Err(bad("sid row subject_kind is not a SubjectKind code"));
        }
        id(
            &self.subject_id,
            "sid row subject_id is not a 16-byte non-zero id",
        )?;
        if self.mapping_generation == 0 {
            return Err(bad("sid row mapping_generation is 0"));
        }
        if self.sid_state().is_none() {
            return Err(bad("sid row state is not a SidState code"));
        }
        Ok(())
    }
}

/// Why a mapping write is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingRefused {
    /// The SID names, or once named, another subject in this namespace (`AUZ_SID_IN_USE`).
    SidInUse,
    /// A delete of a subject with no mapping (concealed not found).
    NotFound,
    /// A stored row breaks the lifecycle (a subject row whose SID row is missing or names another subject).
    Inconsistent,
}

/// The rows one mapping write puts, decided from the rows read for update: everything a commit writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappingPlan {
    /// The subject row to put, or `None` to delete it.
    pub subject_row: Option<IdentityMapping>,
    /// `(sid, row)` SID rows to put, in order. Empty: nothing changes.
    pub sid_rows: Vec<(Vec<u8>, SidLookup)>,
}

/// A mapping request: subject, SID, validity and the administrator.
#[derive(Clone, Copy, Debug)]
pub struct MappingRequest<'a> {
    pub kind: SubjectKind,
    pub subject: [u8; 16],
    pub sid: &'a [u8],
    pub valid_from_ms: u64,
    pub valid_until_ms: u64,
    pub admin: [u8; 16],
}

fn check_current(
    current: Option<&IdentityMapping>,
    current_sid_row: Option<&SidLookup>,
    kind: SubjectKind,
    subject: &[u8; 16],
) -> Result<(), MappingRefused> {
    // a subject row's SID row exists and names the subject (both are written in one transaction)
    match (current, current_sid_row) {
        (None, _) => Ok(()),
        (Some(_), Some(r)) if r.names(kind, subject) => Ok(()),
        (Some(_), _) => Err(MappingRefused::Inconsistent),
    }
}

/// The plan of a create or change. `current` is the subject row, `current_sid_row` its SID's row (when `current` is
/// some), and `target_sid_row` the requested SID's row, all read for update in the same transaction.
///
/// # Errors
/// [`MappingRefused::SidInUse`] when the requested SID's row names another subject, `Active` or `Retired`;
/// [`MappingRefused::Inconsistent`] for a broken stored pair. A request that changes nothing yields a plan with no SID
/// rows and the current subject row.
pub fn plan_put(
    req: &MappingRequest<'_>,
    current: Option<&IdentityMapping>,
    current_sid_row: Option<&SidLookup>,
    target_sid_row: Option<&SidLookup>,
) -> Result<MappingPlan, MappingRefused> {
    check_current(current, current_sid_row, req.kind, &req.subject)?;
    // per SEAM-14 §3.14, a SID names at most one subject, ever, within the namespace
    if target_sid_row.is_some_and(|r| !r.names(req.kind, &req.subject)) {
        return Err(MappingRefused::SidInUse);
    }
    let unchanged = current.is_some_and(|c| {
        c.sid == req.sid
            && c.valid_from_ms == req.valid_from_ms
            && c.valid_until_ms == req.valid_until_ms
    }) && target_sid_row.is_some_and(|r| r.sid_state() == Some(SidState::Active));
    if unchanged {
        return Ok(MappingPlan {
            subject_row: current.cloned(),
            sid_rows: Vec::new(),
        });
    }
    let generation = current.map_or(1, |c| c.generation.saturating_add(1));
    let row = |state: SidState| SidLookup {
        subject_kind: u32::from(req.kind.code()),
        subject_id: req.subject.to_vec(),
        mapping_generation: generation,
        state: state as u32,
    };
    let mut sid_rows = vec![(req.sid.to_vec(), row(SidState::Active))];
    if let Some(c) = current.filter(|c| c.sid != req.sid) {
        // the old SID stays, retired, naming this subject only
        sid_rows.push((c.sid.clone(), row(SidState::Retired)));
    }
    Ok(MappingPlan {
        subject_row: Some(IdentityMapping {
            subject_kind: u32::from(req.kind.code()),
            subject_id: req.subject.to_vec(),
            sid: req.sid.to_vec(),
            valid_from_ms: req.valid_from_ms,
            valid_until_ms: req.valid_until_ms,
            admin: req.admin.to_vec(),
            generation,
        }),
        sid_rows,
    })
}

/// The plan of a delete: the subject row goes, its SID row stays `Retired`.
///
/// # Errors
/// [`MappingRefused::NotFound`] when the subject has no mapping; [`MappingRefused::Inconsistent`] for a broken pair.
pub fn plan_delete(
    kind: SubjectKind,
    subject: &[u8; 16],
    current: Option<&IdentityMapping>,
    current_sid_row: Option<&SidLookup>,
) -> Result<MappingPlan, MappingRefused> {
    let Some(c) = current else {
        return Err(MappingRefused::NotFound);
    };
    check_current(current, current_sid_row, kind, subject)?;
    Ok(MappingPlan {
        subject_row: None,
        sid_rows: vec![(
            c.sid.clone(),
            SidLookup {
                subject_kind: u32::from(kind.code()),
                subject_id: subject.to_vec(),
                mapping_generation: c.generation.saturating_add(1),
                state: SidState::Retired as u32,
            },
        )],
    })
}

#[cfg(test)]
#[path = "identity_mapping_tests.rs"]
mod tests;
