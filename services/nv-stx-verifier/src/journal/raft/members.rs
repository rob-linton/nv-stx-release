//! Verifier members in the replicated journal (SEAM-13 INV-ID-40, INV-ID-41, CT-ID-29/30's code half, OD-ID-03 (a);
//! S5.4 P1, WP-D4-04 task 0; S5.4 P3, WP-D4-04 task 2).
//!
//! **Records.** Beside the revocation entries (slice 1's single-entry feed payloads, CBOR maps) the journal carries
//! member records, told apart by their magic (a feed payload starts with a CBOR map head, `0xA0..=0xBF`, never `V`).
//! Every member record is `"VJM1"` ‖ version (1) ‖ kind ‖ body ‖ the first 16 bytes of SHA-256 over everything
//! before it; integers are big-endian. Kinds 1-3 have one exact length each; kinds 4 and 5 end in one length-prefixed
//! byte string (u16 length, at least 1 and at most the cap), so their exact length is the fixed part plus that length.
//! An unknown magic, version, kind or reason, a check that does not verify, a length outside the cap, a truncated
//! record or trailing bytes are refused, never guessed.
//!
//! | Kind | Body |
//! |---|---|
//! | 1 `MemberFounded` | `member_id` (16) ‖ `raft_node` (u64) ‖ `member_key_spki_sha256` (32) |
//! | 2 `MemberAdmitted` (v1) | `member_id` (16) ‖ `raft_node` (u64) ‖ `member_key_spki_sha256` (32) ‖ `sponsor_member_id` (16) ‖ `approval_digest` (32) |
//! | 3 `MemberRemoved` | `member_id` (16) ‖ `reason` (u8: 1 replaced, 2 retired) |
//! | 4 `CeremonyRecorded` (P3) | `root_pin` (32) ‖ length (u16, 1..=4096) ‖ the root-signed bootstrap artefact (COSE_Sign1) |
//! | 5 `MemberAdmitted` v2 (P3) | `approval_digest` (32) ‖ length (u16, 1..=2048) ‖ the approval's COSE_Sign1 |
//!
//! **The registry** is the fold of the member records in commit order: the current members, the removed ones (an ID,
//! raft node or key once removed is never admitted again), the approvals applied and (P3) the ceremony. Each journal
//! member keeps it beside the applied records and rebuilds it from them at open and on a snapshot install; the
//! rebuild runs every check below that needs no membership, the signatures included, so a snapshot carrying a forged
//! record is damage on every member.
//!
//! **Rules at apply** (the journal-state half of INV-ID-40; every member re-checks them in commit order, from the
//! record's bytes and the journal's own state alone, never from its command line or a clock, so a record that breaks
//! one is refused alike everywhere and never enters the registry):
//! * `MemberFounded` only into a group with no member record yet, whose voters are exactly the founder's node.
//! * `CeremonyRecorded` (P3, the bootstrap ceremony of SEAM-13 §3.17): the artefact verifies under the record's root
//!   pin for this journal's trust domain and cluster (`nv_stx_identity::verifier_bootstrap`, every check but the
//!   window), the journal has no ceremony yet and the voters are exactly the artefact's node. Into an empty registry
//!   it founds it; otherwise the registry holds exactly the artefact's member (ID, node, key), no removed member and no
//!   approval. It pins the artefact's member-approval key in the journal (the key and its SPKI digest).
//! * `MemberAdmitted` v2 (P3): a ceremony is recorded; the COSE bytes verify under the journal-pinned approval key for
//!   this trust domain and cluster (every check but the window, which the proposer checked at its own time) and their
//!   payload digest is the record's; then [`check_candidate`] on the approval's fields, and a replacement names a
//!   current member other than the candidate. The first one after the ceremony is the second member: the registry
//!   records it as the member due to issue the founder's replacement artefacts (INV-ID-41).
//! * `MemberAdmitted` v1 (P1's, digest only, so no member can check its approval): only where it could have been
//!   written, the pre-ceremony one-member case: no ceremony, the sponsor the only current member, and (at apply) the
//!   applied membership exactly the sponsor's node (no other voter or learner): a record that every member would have
//!   to take on the leader's word is refused, never trusted with peers. Then [`check_candidate`].
//!   [`check_candidate`]: the sponsor is a current member **and** a voter of the applied membership before this record
//!   (so a member admitted but not yet promoted sponsors nobody: two new members cannot admit each other, CT-ID-30);
//!   the candidate is not its sponsor, not a current or removed member ID, not a current or removed raft node, and its
//!   key is no current or removed member's; the approval was not applied before.
//! * `MemberRemoved`: the member is current and is not the last one.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest;
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::member_approval::{
    APPROVAL_CAP, MemberApproval, verify_member_approval_record,
};
use nv_stx_identity::verifier_bootstrap::{BOOTSTRAP_CAP, verify_verifier_bootstrap_record};

/// Magic of every member record.
pub(crate) const MAGIC: [u8; 4] = *b"VJM1";
/// The only version this build writes and reads.
pub(crate) const VERSION: u8 = 1;
const KIND_FOUNDED: u8 = 1;
const KIND_ADMITTED: u8 = 2;
const KIND_REMOVED: u8 = 3;
const KIND_CEREMONY: u8 = 4;
const KIND_ADMITTED_V2: u8 = 5;
/// The trailing check's length.
const CHECK_LEN: usize = 16;
/// `MemberRemoved` reasons.
pub(crate) const REASON_REPLACED: u8 = 1;
pub(crate) const REASON_RETIRED: u8 = 2;

/// One member record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MemberRecord {
    /// The group's first member.
    Founded {
        member_id: [u8; 16],
        raft_node: u64,
        key: [u8; 32],
    },
    /// (P1, v1) A member admitted by `sponsor` under the administrator approval whose payload digest is `approval`.
    Admitted {
        member_id: [u8; 16],
        raft_node: u64,
        key: [u8; 32],
        sponsor: [u8; 16],
        approval: [u8; 32],
    },
    /// A member removed for `reason`.
    Removed { member_id: [u8; 16], reason: u8 },
    /// (P3) The bootstrap ceremony: the root-signed artefact and the root pin it verifies under.
    Ceremony {
        root_pin: [u8; 32],
        artefact: Vec<u8>,
    },
    /// (P3, v2) A member admitted under the approval `cose` (COSE_Sign1 bytes) whose payload digest is `approval`.
    AdmittedV2 { approval: [u8; 32], cose: Vec<u8> },
}

/// Why a member record did not decode. Carries no record bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordError {
    BadMagic,
    UnknownVersion(u8),
    UnknownKind(u8),
    UnknownReason(u8),
    BadCheck,
    /// Not the kind's exact length (truncated or trailing bytes), or a byte string outside its cap.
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

/// The cap of kind `kind`'s trailing byte string, for kinds 4 and 5.
fn tail_cap(kind: u8) -> usize {
    if kind == KIND_CEREMONY {
        BOOTSTRAP_CAP
    } else {
        APPROVAL_CAP
    }
}

fn push_tail(v: &mut Vec<u8>, b: &[u8]) {
    // the caps are below u16::MAX; a longer string writes a length that decode refuses
    v.extend_from_slice(&u16::try_from(b.len()).unwrap_or(0).to_be_bytes());
    v.extend_from_slice(b);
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
            MemberRecord::Ceremony { root_pin, artefact } => {
                v.push(KIND_CEREMONY);
                v.extend_from_slice(root_pin);
                push_tail(&mut v, artefact);
            }
            MemberRecord::AdmittedV2 { approval, cose } => {
                v.push(KIND_ADMITTED_V2);
                v.extend_from_slice(approval);
                push_tail(&mut v, cose);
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
            KIND_CEREMONY | KIND_ADMITTED_V2 => {
                let len = b
                    .get(6 + 32..6 + 34)
                    .and_then(|s| s.try_into().ok())
                    .map(u16::from_be_bytes)
                    .ok_or(RecordError::Length)?;
                let len = usize::from(len);
                if len == 0 || len > tail_cap(kind) {
                    return Err(RecordError::Length);
                }
                32 + 2 + len
            }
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
        let tail_bytes = || {
            body.get(34..)
                .map(<[u8]>::to_vec)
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
            KIND_CEREMONY => MemberRecord::Ceremony {
                root_pin: a32(0)?,
                artefact: tail_bytes()?,
            },
            KIND_ADMITTED_V2 => MemberRecord::AdmittedV2 {
                approval: a32(0)?,
                cose: tail_bytes()?,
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

/// Why a member admission, founding, ceremony or removal was refused. Each maps to an existing §6.1 code
/// ([`Refusal::code`]). The approval's and the artefact's own refusals at the proposer (signature, domain, cluster,
/// window) are `MemberApprovalError`s and `VerifierBootstrapError`s, raised before the journal sees anything.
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
    /// A founding into a group that already has members, or whose voters are not the founder alone; (P3) a ceremony
    /// into a journal that already has one, or whose registry is not the artefact's member alone.
    NotFounding,
    /// A removal of a member that is not current.
    NotAMember,
    /// A removal of the last current member.
    LastMember,
    /// (P3) A v2 admission, or an admission with peers, before the ceremony record pinned an approval key.
    NoCeremony,
    /// (P3) A v2 admission whose COSE bytes do not verify under the journal-pinned approval key for this trust domain
    /// and cluster, or whose payload digest is not the record's.
    ApprovalUnverified,
    /// (P3) A v1 admission (digest only) outside the pre-ceremony one-member case it could have been written in.
    V1AdmissionUnverifiable,
    /// (P3) A ceremony record whose artefact does not verify under its root pin for this trust domain and cluster.
    CeremonyUnverified,
    /// (P3) A ceremony artefact naming another member, member key or raft node than the one proposing it.
    CeremonyForAnotherMember,
}

impl Refusal {
    /// The §6.1 code.
    pub(crate) fn code(self) -> IdCode {
        match self {
            Refusal::SponsorNotVoter | Refusal::LastMember => IdCode::RoleMismatch,
            Refusal::SelfSponsored => IdCode::SelfApprovalForbidden,
            Refusal::AlreadyMember | Refusal::KeyInUse | Refusal::CeremonyForAnotherMember => {
                IdCode::DeviceAssociationMismatch
            }
            Refusal::RemovedMember | Refusal::KeyRemoved => IdCode::AdmissionRevoked,
            Refusal::ApprovalReused => IdCode::EvidenceReplay,
            Refusal::NotFounding
            | Refusal::NoCeremony
            | Refusal::ApprovalUnverified
            | Refusal::V1AdmissionUnverifiable
            | Refusal::CeremonyUnverified => IdCode::PolicyUnauthorized,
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

/// (P3) The bootstrap ceremony as the registry holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ceremony {
    /// The cluster identity root pin the artefact verified under.
    pub(crate) root_pin: [u8; 32],
    /// The artefact's payload digest.
    pub(crate) artefact_digest: [u8; 32],
    /// The pinned member-approval key (uncompressed P-256 point) and its SPKI digest.
    pub(crate) admin_key: [u8; 65],
    pub(crate) admin_key_spki_sha256: [u8; 32],
    /// The first member: its member ID and card.
    pub(crate) founder: [u8; 16],
    pub(crate) founder_node_id: [u8; 16],
    /// The bootstrap listener leaf's SPKI digest the first member serves with.
    pub(crate) listener_leaf_spki_sha256: [u8; 32],
    /// The end of the artefact's window, Unix ms.
    pub(crate) not_after_ms: u64,
    /// The second member, once admitted: the bootstrap artefacts are then due to be replaced by artefacts it issues
    /// (INV-ID-41); `None` while the founder is the only member admitted on the ceremony.
    pub(crate) replacement_issuer: Option<[u8; 16]>,
}

/// The journal a record applies in: its trust domain and cluster.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Scope<'a> {
    pub(crate) trust_domain: &'a str,
    pub(crate) cluster_id: [u8; 16],
}

/// The applied membership before a record: its voters, and every node (voters and learners).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Membership<'a> {
    pub(crate) voters: &'a BTreeSet<u64>,
    pub(crate) nodes: &'a BTreeSet<u64>,
}

/// The fold of the member records (module docs, "The registry").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Registry {
    pub(crate) current: BTreeMap<[u8; 16], MemberInfo>,
    pub(crate) removed: BTreeMap<[u8; 16], MemberInfo>,
    pub(crate) approvals: BTreeSet<[u8; 32]>,
    /// (P3) The ceremony, once recorded.
    pub(crate) ceremony: Option<Ceremony>,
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

    /// Applies `rec` in the journal `scope`. With `members` (the applied membership before `rec`) every rule of the
    /// module docs is checked; without (a rebuild from stored records, or a snapshot's) every rule but the membership
    /// ones is, the signature checks included. On a refusal nothing changed.
    pub(crate) fn apply(
        &mut self,
        rec: &MemberRecord,
        scope: &Scope<'_>,
        members: Option<&Membership<'_>>,
    ) -> Result<(), Refusal> {
        let voters = members.map(|m| m.voters);
        match rec {
            MemberRecord::Founded {
                member_id,
                raft_node,
                key,
            } => {
                if self.founded() {
                    return Err(Refusal::NotFounding);
                }
                if let Some(v) = voters
                    && *v != BTreeSet::from([*raft_node])
                {
                    return Err(Refusal::NotFounding);
                }
                self.current.insert(
                    *member_id,
                    MemberInfo {
                        raft_node: *raft_node,
                        key: *key,
                    },
                );
            }
            MemberRecord::Admitted {
                member_id,
                raft_node,
                key,
                sponsor,
                approval,
            } => {
                check_candidate(
                    self, *member_id, *raft_node, key, *sponsor, approval, voters,
                )?;
                // SEAM-13 INV-ID-40: a v1 record carries no approval a member can check, so it applies only where the
                // leader was the whole group: never on the leader's word with peers
                let only_sponsor = self.current.len() == 1 && self.current.contains_key(sponsor);
                let alone = members.is_none_or(|m| {
                    self.current
                        .get(sponsor)
                        .is_some_and(|s| *m.nodes == BTreeSet::from([s.raft_node]))
                });
                if self.ceremony.is_some() || !only_sponsor || !alone {
                    return Err(Refusal::V1AdmissionUnverifiable);
                }
                self.current.insert(
                    *member_id,
                    MemberInfo {
                        raft_node: *raft_node,
                        key: *key,
                    },
                );
                self.approvals.insert(*approval);
            }
            MemberRecord::Removed { member_id, .. } => {
                if !self.current.contains_key(member_id) {
                    return Err(Refusal::NotAMember);
                }
                if self.current.len() == 1 {
                    return Err(Refusal::LastMember);
                }
                if let Some(m) = self.current.remove(member_id) {
                    self.removed.insert(*member_id, m);
                }
            }
            MemberRecord::Ceremony { root_pin, artefact } => {
                // SEAM-13 INV-ID-40: the first member's admission is the security administrator's root signature,
                // re-verified from the record's bytes on every member
                let v = verify_verifier_bootstrap_record(
                    artefact,
                    root_pin,
                    scope.trust_domain,
                    scope.cluster_id,
                )
                .map_err(|_| Refusal::CeremonyUnverified)?;
                if self.ceremony.is_some() {
                    return Err(Refusal::NotFounding);
                }
                let b = v.bootstrap();
                let founder = MemberInfo {
                    raft_node: b.raft_node,
                    key: b.member_key_spki_sha256,
                };
                if self.founded() {
                    let only =
                        self.current.len() == 1 && self.current.get(&b.member_id) == Some(&founder);
                    if !only || !self.removed.is_empty() || !self.approvals.is_empty() {
                        return Err(Refusal::NotFounding);
                    }
                }
                if let Some(v) = voters
                    && *v != BTreeSet::from([b.raft_node])
                {
                    return Err(Refusal::NotFounding);
                }
                self.current.insert(b.member_id, founder);
                self.ceremony = Some(Ceremony {
                    root_pin: *root_pin,
                    artefact_digest: v.payload_digest(),
                    admin_key: b.admin_approval_key,
                    admin_key_spki_sha256: b.admin_approval_key_spki_sha256(),
                    founder: b.member_id,
                    founder_node_id: b.node_id,
                    listener_leaf_spki_sha256: b.listener_leaf_spki_sha256,
                    not_after_ms: b.not_after_ms,
                    replacement_issuer: None,
                });
            }
            MemberRecord::AdmittedV2 { approval, cose } => {
                let Some(c) = self.ceremony else {
                    return Err(Refusal::NoCeremony);
                };
                // SEAM-13 INV-ID-40: every member verifies the administrator's approval itself, under the key the
                // ceremony pinned in the journal (never a member's command line), for this domain and cluster
                let v = verify_member_approval_record(
                    cose,
                    &c.admin_key,
                    scope.trust_domain,
                    scope.cluster_id,
                )
                .map_err(|_| Refusal::ApprovalUnverified)?;
                if v.payload_digest() != *approval {
                    return Err(Refusal::ApprovalUnverified);
                }
                let a = v.approval();
                check_approval(self, a, approval, voters)?;
                self.current.insert(
                    a.member_id,
                    MemberInfo {
                        raft_node: a.raft_node,
                        key: a.member_key_spki_sha256,
                    },
                );
                self.approvals.insert(*approval);
                if let Some(c) = self.ceremony.as_mut()
                    && c.replacement_issuer.is_none()
                {
                    // SEAM-13 INV-ID-41: the second member issues the founder's replacements for its root-signed
                    // bootstrap artefacts; the transition is recorded here
                    c.replacement_issuer = Some(a.member_id);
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

/// [`check_candidate`] on an approval's fields, plus that the member a replacement names is current and is not the
/// candidate.
fn check_approval(
    reg: &Registry,
    approval: &MemberApproval,
    digest: &[u8; 32],
    voters: Option<&BTreeSet<u64>>,
) -> Result<(), Refusal> {
    check_candidate(
        reg,
        approval.member_id,
        approval.raft_node,
        &approval.member_key_spki_sha256,
        approval.sponsor_member_id,
        digest,
        voters,
    )?;
    if let Some(old) = approval.replaces
        && (old == approval.member_id || !reg.current.contains_key(&old))
    {
        return Err(Refusal::NotAMember);
    }
    Ok(())
}

/// The journal-state half of INV-ID-40 for a verified `approval` with payload digest `digest`, against `reg` and the
/// applied membership's `voters`: the rules an admission record re-checks at apply, plus that the member a replacement
/// names is current and is not the candidate. A pure function: the leader runs it before proposing.
pub(crate) fn check_admission(
    approval: &MemberApproval,
    digest: &[u8; 32],
    reg: &Registry,
    voters: &BTreeSet<u64>,
) -> Result<(), Refusal> {
    check_approval(reg, approval, digest, Some(voters))
}
