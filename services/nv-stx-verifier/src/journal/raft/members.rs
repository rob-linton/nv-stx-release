//! Verifier members in the replicated journal (SEAM-13 INV-ID-40, CT-ID-29/30's code half, OD-ID-03 (a); S5.4 P1,
//! WP-D4-04 task 0).
//!
//! **Records.** Beside the revocation entries (slice 1's single-entry feed payloads, CBOR maps) the journal carries
//! member records, told apart by their magic (a feed payload starts with a CBOR map head, `0xA0..=0xBF`, never `V`).
//! Every member record is `"VJM1"` ‖ version (1) ‖ kind ‖ body ‖ the first 16 bytes of SHA-256 over everything
//! before it; integers are big-endian and each kind has one exact length. An unknown magic, version, kind or reason,
//! a check that does not verify, a truncated record or trailing bytes are refused, never guessed.
//!
//! | Kind | Body |
//! |---|---|
//! | 1 `MemberFounded` | `member_id` (16) ‖ `raft_node` (u64) ‖ `member_key_spki_sha256` (32) |
//! | 2 `MemberAdmitted` | `member_id` (16) ‖ `raft_node` (u64) ‖ `member_key_spki_sha256` (32) ‖ `sponsor_member_id` (16) ‖ `approval_digest` (32) |
//! | 3 `MemberRemoved` | `member_id` (16) ‖ `reason` (u8: 1 replaced, 2 retired) |
//!
//! **The registry** is the fold of the member records in commit order: the current members, the removed ones (an ID,
//! raft node or key once removed is never admitted again) and the approvals applied. Each journal member keeps it
//! beside the applied records and rebuilds it from them at open and on a snapshot install.
//!
//! **Rules at apply** (the journal-state half of INV-ID-40; every member re-checks them in commit order, so a record
//! that breaks one is refused alike everywhere and never enters the registry):
//! * `MemberFounded` only into a group with no member record yet, whose voters are exactly the founder's node (the
//!   first member; its root-signed bootstrap artefacts are WP-D4-04 task 2's, INV-ID-41).
//! * `MemberAdmitted` ([`check_admission`]): the sponsor is a current member **and** a voter of the applied
//!   membership before this record (so a member admitted but not yet promoted sponsors nobody: two new members cannot
//!   admit each other, CT-ID-30); the candidate is not its sponsor, not a current or removed member ID, not a current
//!   or removed raft node, and its key is no current or removed member's; the approval was not applied before.
//! * `MemberRemoved`: the member is current and is not the last one.
//!
//! The approval's signature, domain, cluster and window are checked by the leader before it proposes the record
//! (`nv_stx_identity::member_approval`): they need the administrator key and a clock, which apply must not read.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest;
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::member_approval::MemberApproval;

/// Magic of every member record.
pub(crate) const MAGIC: [u8; 4] = *b"VJM1";
/// The only version this build writes and reads.
pub(crate) const VERSION: u8 = 1;
const KIND_FOUNDED: u8 = 1;
const KIND_ADMITTED: u8 = 2;
const KIND_REMOVED: u8 = 3;
/// The trailing check's length.
const CHECK_LEN: usize = 16;
/// `MemberRemoved` reasons.
pub(crate) const REASON_REPLACED: u8 = 1;
pub(crate) const REASON_RETIRED: u8 = 2;

/// One member record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberRecord {
    /// The group's first member.
    Founded {
        member_id: [u8; 16],
        raft_node: u64,
        key: [u8; 32],
    },
    /// A member admitted by `sponsor` under the administrator approval whose payload digest is `approval`.
    Admitted {
        member_id: [u8; 16],
        raft_node: u64,
        key: [u8; 32],
        sponsor: [u8; 16],
        approval: [u8; 32],
    },
    /// A member removed for `reason`.
    Removed { member_id: [u8; 16], reason: u8 },
}

/// Why a member record did not decode. Carries no record bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordError {
    BadMagic,
    UnknownVersion(u8),
    UnknownKind(u8),
    UnknownReason(u8),
    BadCheck,
    /// Not the kind's exact length (truncated or trailing bytes).
    Length,
}

/// Whether `rec` is a member record (by its magic) rather than a revocation entry.
pub(crate) fn is_member_record(rec: &[u8]) -> bool {
    rec.starts_with(&MAGIC)
}

fn check(b: &[u8]) -> [u8; CHECK_LEN] {
    let d = digest::digest(&digest::SHA256, b);
    let mut out = [0u8; CHECK_LEN];
    out.copy_from_slice(d.as_ref().get(..CHECK_LEN).unwrap_or(&[0; CHECK_LEN]));
    out
}

impl MemberRecord {
    /// The record's bytes (module docs, "Records").
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(128);
        v.extend_from_slice(&MAGIC);
        v.push(VERSION);
        match self {
            MemberRecord::Founded {
                member_id,
                raft_node,
                key,
            } => {
                v.push(KIND_FOUNDED);
                v.extend_from_slice(member_id);
                v.extend_from_slice(&raft_node.to_be_bytes());
                v.extend_from_slice(key);
            }
            MemberRecord::Admitted {
                member_id,
                raft_node,
                key,
                sponsor,
                approval,
            } => {
                v.push(KIND_ADMITTED);
                v.extend_from_slice(member_id);
                v.extend_from_slice(&raft_node.to_be_bytes());
                v.extend_from_slice(key);
                v.extend_from_slice(sponsor);
                v.extend_from_slice(approval);
            }
            MemberRecord::Removed { member_id, reason } => {
                v.push(KIND_REMOVED);
                v.extend_from_slice(member_id);
                v.push(*reason);
            }
        }
        let c = check(&v);
        v.extend_from_slice(&c);
        v
    }

    /// Decodes a member record (module docs, "Records").
    pub(crate) fn decode(b: &[u8]) -> Result<MemberRecord, RecordError> {
        if !is_member_record(b) {
            return Err(RecordError::BadMagic);
        }
        let version = *b.get(4).ok_or(RecordError::Length)?;
        if version != VERSION {
            return Err(RecordError::UnknownVersion(version));
        }
        let kind = *b.get(5).ok_or(RecordError::Length)?;
        let body_len = match kind {
            KIND_FOUNDED => 16 + 8 + 32,
            KIND_ADMITTED => 16 + 8 + 32 + 16 + 32,
            KIND_REMOVED => 16 + 1,
            k => return Err(RecordError::UnknownKind(k)),
        };
        if b.len() != 6 + body_len + CHECK_LEN {
            return Err(RecordError::Length);
        }
        let (head, tail) = b.split_at(6 + body_len);
        if check(head).as_slice() != tail {
            return Err(RecordError::BadCheck);
        }
        let body = head.get(6..).ok_or(RecordError::Length)?;
        let a16 = |at: usize| -> Result<[u8; 16], RecordError> {
            body.get(at..at + 16)
                .and_then(|s| s.try_into().ok())
                .ok_or(RecordError::Length)
        };
        let a32 = |at: usize| -> Result<[u8; 32], RecordError> {
            body.get(at..at + 32)
                .and_then(|s| s.try_into().ok())
                .ok_or(RecordError::Length)
        };
        let u64_at = |at: usize| -> Result<u64, RecordError> {
            body.get(at..at + 8)
                .and_then(|s| s.try_into().ok())
                .map(u64::from_be_bytes)
                .ok_or(RecordError::Length)
        };
        Ok(match kind {
            KIND_FOUNDED => MemberRecord::Founded {
                member_id: a16(0)?,
                raft_node: u64_at(16)?,
                key: a32(24)?,
            },
            KIND_ADMITTED => MemberRecord::Admitted {
                member_id: a16(0)?,
                raft_node: u64_at(16)?,
                key: a32(24)?,
                sponsor: a16(56)?,
                approval: a32(72)?,
            },
            _ => {
                let reason = *body.get(16).ok_or(RecordError::Length)?;
                if reason != REASON_REPLACED && reason != REASON_RETIRED {
                    return Err(RecordError::UnknownReason(reason));
                }
                MemberRecord::Removed {
                    member_id: a16(0)?,
                    reason,
                }
            }
        })
    }
}

impl core::fmt::Display for RecordError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RecordError::BadMagic => f.write_str("VJM1: bad magic"),
            RecordError::UnknownVersion(v) => write!(f, "VJM1: unknown version {v}"),
            RecordError::UnknownKind(k) => write!(f, "VJM1: unknown kind {k}"),
            RecordError::UnknownReason(r) => write!(f, "VJM1: unknown removal reason {r}"),
            RecordError::BadCheck => f.write_str("VJM1: check does not verify"),
            RecordError::Length => f.write_str("VJM1: not the kind's exact length"),
        }
    }
}

/// Why a member admission, founding or removal was refused. Each maps to an existing §6.1 code ([`Refusal::code`]).
/// The approval's own refusals (signature, domain, cluster, window) are `MemberApprovalError`s, raised before the
/// journal sees anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The sponsor is not a current member that is a voter (unknown, removed, a learner or newly admitted).
    SponsorNotVoter,
    /// The candidate is its own sponsor.
    SelfSponsored,
    /// The candidate's member ID or raft node is a current member's.
    AlreadyMember,
    /// The candidate's member ID or raft node was removed (never reused).
    RemovedMember,
    /// The candidate's key is a current member's.
    KeyInUse,
    /// The candidate's key is a removed member's.
    KeyRemoved,
    /// The approval was applied before.
    ApprovalReused,
    /// A founding into a group that already has members, or whose voters are not the founder alone.
    NotFounding,
    /// A removal of a member that is not current.
    NotAMember,
    /// A removal of the last current member.
    LastMember,
    /// (XO ruling on #3143) An admission into a group with a peer transport or another member: refused until the v2
    /// `MemberAdmitted` record (S5.4 P3) lets every member check the approval at apply.
    MultiMemberNeedsVerifiedRecord,
}

impl Refusal {
    /// The §6.1 code.
    pub(crate) fn code(self) -> IdCode {
        match self {
            Refusal::SponsorNotVoter | Refusal::LastMember => IdCode::RoleMismatch,
            Refusal::SelfSponsored => IdCode::SelfApprovalForbidden,
            Refusal::AlreadyMember | Refusal::KeyInUse => IdCode::DeviceAssociationMismatch,
            Refusal::RemovedMember | Refusal::KeyRemoved => IdCode::AdmissionRevoked,
            Refusal::ApprovalReused => IdCode::EvidenceReplay,
            Refusal::NotFounding | Refusal::MultiMemberNeedsVerifiedRecord => {
                IdCode::PolicyUnauthorized
            }
            Refusal::NotAMember => IdCode::AdmissionMissing,
        }
    }
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({self:?})", self.code())
    }
}

/// One member as the registry holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MemberInfo {
    pub(crate) raft_node: u64,
    pub(crate) key: [u8; 32],
}

/// The fold of the member records (module docs, "The registry").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Registry {
    pub(crate) current: BTreeMap<[u8; 16], MemberInfo>,
    pub(crate) removed: BTreeMap<[u8; 16], MemberInfo>,
    pub(crate) approvals: BTreeSet<[u8; 32]>,
}

impl Registry {
    /// Whether any member record was applied.
    pub(crate) fn founded(&self) -> bool {
        !self.current.is_empty() || !self.removed.is_empty()
    }

    /// The current member at raft node `node`.
    pub(crate) fn member_at(&self, node: u64) -> Option<[u8; 16]> {
        self.current
            .iter()
            .find_map(|(id, m)| (m.raft_node == node).then_some(*id))
    }

    /// Whether `node` is a removed member's raft node: its votes and appends are refused (CT-ID-29).
    pub(crate) fn is_removed_node(&self, node: u64) -> bool {
        self.removed.values().any(|m| m.raft_node == node)
    }

    /// Applies `rec`. With `voters` (the applied membership before `rec`) every rule of the module docs is checked;
    /// without (a rebuild from records that were each checked when they applied) only the registry's own consistency
    /// is, the voter rules excepted. On a refusal nothing changed.
    pub(crate) fn apply(
        &mut self,
        rec: &MemberRecord,
        voters: Option<&BTreeSet<u64>>,
    ) -> Result<(), Refusal> {
        match *rec {
            MemberRecord::Founded {
                member_id,
                raft_node,
                key,
            } => {
                if self.founded() {
                    return Err(Refusal::NotFounding);
                }
                if let Some(v) = voters
                    && *v != BTreeSet::from([raft_node])
                {
                    return Err(Refusal::NotFounding);
                }
                self.current
                    .insert(member_id, MemberInfo { raft_node, key });
            }
            MemberRecord::Admitted {
                member_id,
                raft_node,
                key,
                sponsor,
                approval,
            } => {
                check_candidate(self, member_id, raft_node, &key, sponsor, &approval, voters)?;
                self.current
                    .insert(member_id, MemberInfo { raft_node, key });
                self.approvals.insert(approval);
            }
            MemberRecord::Removed { member_id, .. } => {
                if !self.current.contains_key(&member_id) {
                    return Err(Refusal::NotAMember);
                }
                if self.current.len() == 1 {
                    return Err(Refusal::LastMember);
                }
                if let Some(m) = self.current.remove(&member_id) {
                    self.removed.insert(member_id, m);
                }
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn check_candidate(
    reg: &Registry,
    member_id: [u8; 16],
    raft_node: u64,
    key: &[u8; 32],
    sponsor: [u8; 16],
    approval: &[u8; 32],
    voters: Option<&BTreeSet<u64>>,
) -> Result<(), Refusal> {
    if reg.approvals.contains(approval) {
        return Err(Refusal::ApprovalReused);
    }
    // SEAM-13 INV-ID-40: a requester never approves itself
    if member_id == sponsor {
        return Err(Refusal::SelfSponsored);
    }
    // SEAM-13 INV-ID-40: the sponsor is an already trusted peer: a current member that was a voter before this
    // admission, so a member admitted but not yet promoted sponsors nobody (two new members cannot admit each other)
    let Some(s) = reg.current.get(&sponsor) else {
        return Err(Refusal::SponsorNotVoter);
    };
    if let Some(v) = voters
        && !v.contains(&s.raft_node)
    {
        return Err(Refusal::SponsorNotVoter);
    }
    // SEAM-13 INV-ID-13: a replacement is a new member; a removed ID, node or key never returns (CT-ID-29)
    if reg.removed.contains_key(&member_id) || reg.is_removed_node(raft_node) {
        return Err(Refusal::RemovedMember);
    }
    if reg.current.contains_key(&member_id) || reg.member_at(raft_node).is_some() {
        return Err(Refusal::AlreadyMember);
    }
    if reg.removed.values().any(|m| m.key == *key) {
        return Err(Refusal::KeyRemoved);
    }
    if reg.current.values().any(|m| m.key == *key) {
        return Err(Refusal::KeyInUse);
    }
    Ok(())
}

/// The journal-state half of INV-ID-40 for a verified `approval` with payload digest `digest`, against `reg` and the
/// applied membership's `voters`: the rules `MemberAdmitted` re-checks at apply, plus that the member a replacement
/// names is current and is not the candidate. A pure function: the leader runs it before proposing.
pub(crate) fn check_admission(
    approval: &MemberApproval,
    digest: &[u8; 32],
    reg: &Registry,
    voters: &BTreeSet<u64>,
) -> Result<(), Refusal> {
    check_candidate(
        reg,
        approval.member_id,
        approval.raft_node,
        &approval.member_key_spki_sha256,
        approval.sponsor_member_id,
        digest,
        Some(voters),
    )?;
    if let Some(old) = approval.replaces
        && (old == approval.member_id || !reg.current.contains_key(&old))
    {
        return Err(Refusal::NotAMember);
    }
    Ok(())
}
